from __future__ import annotations

import asyncio
from dataclasses import replace
from pathlib import Path
from queue import Empty, Queue
from threading import Lock, RLock, Timer

from prompt_toolkit.application import Application
from prompt_toolkit.buffer import Buffer
from prompt_toolkit.data_structures import Point
from prompt_toolkit.filters import Condition
from prompt_toolkit.key_binding import KeyBindings
from prompt_toolkit.keys import Keys
from prompt_toolkit.layout import ConditionalContainer, Dimension, DynamicContainer, HSplit, Layout, VSplit, Window
from prompt_toolkit.layout.controls import BufferControl, FormattedTextControl
from prompt_toolkit.layout.processors import PasswordProcessor

from ..application.folders import FolderManagementOperation
from ..application.session import AppSession
from ..mailbox import MessageSort
from ..progress_store import MessageCheckSummary, account_identity_key
from .actions import ACTION_SPECS, action_for_key, resolve_key
from .components.command_palette import matching_actions
from .components.config_ledger_view import config_ledger_rows
from .components.confirm import confirm_fragments
from .components.detail_view import detail_cursor_row, detail_rows
from .components.editor import editor_prompt
from .components.footer import footer_fragments
from .components.help import help_fragments
from .components.jobs_view import jobs_rows, visible_result_capacity
from .components.list_view import folder_rows, message_rows
from .components.menu import menu_fragments
from .components.rule_run_form import rule_run_form_fragments
from .components.rules_view import rule_list_rows, rules_detail_rows
from .components.status import notice_line, status_line
from .components.system_view import system_rows
from .effects import Effect, EffectEvent, EffectRunner
from .events import (
    ApplyOutcome,
    EvaluationOutcome,
    ImageAnalysisOutcome,
    JobProgressBatch,
    ProgressErrorsOutcome,
    ProgressInspectOutcome,
    ProgressPageRequest,
    ProgressResetOutcome,
    ProgressRunsOutcome,
    RuleDiscoveryReviewOutcome,
    RuleDiscoveryReviewRequest,
    RuleDiscoverySuggestionsOutcome,
    RuleDiscoverySuggestionsRequest,
    RuleHistoryOutcome,
    RuleLearningOutcome,
    RuleLearningSaveOutcome,
    RuleMigrationApplyOutcome,
    RuleMigrationOutcome,
    RuleMutationOutcome,
    RuleRunEffectRequest,
    RuleRunExecutionOutcome,
    RuleRunPreflightOutcome,
    RuleTestOutcome,
)
from .folder_form import folder_form_prefix, folder_form_suffix
from .jobs import (
    JOB_STREAM_BATCH_ROWS,
    JOB_STREAM_FLUSH_SECONDS,
    JOB_STREAM_QUEUE_SIZE,
    PROGRESS_RESULT_PAGE_SIZE,
    result_row,
)
from .reducer import reduce, reduce_event
from .render import workspace_header
from .selectors import visible_messages
from .state import (
    ConfirmOverlay,
    EditorOverlay,
    FolderCreateOverlay,
    FolderRenameOverlay,
    MailPanel,
    MenuOverlay,
    MessageRef,
    PaletteOverlay,
    RuleRunOverlay,
    UiMode,
    Workspace,
    initial_state,
)
from .system import system_info
from .theme import build_style, color_enabled_from_environment


def _mail_panel_content_width(width: int, panel: MailPanel) -> int:
    if width < 90:
        return width
    if panel is MailPanel.FOLDERS:
        return 26
    if width < 140:
        return max(width - 27, 10)
    remaining_width = max(width - 28, 10)
    message_width = max(round(remaining_width * 0.45), 10)
    return message_width if panel is MailPanel.MESSAGES else max(remaining_width - message_width, 10)


class _JobResultBridge:
    def __init__(self, runtime: TerminalRuntime, effect: Effect, request: RuleRunEffectRequest) -> None:
        self.runtime = runtime
        self.effect = effect
        self.request = request
        self._queue: Queue[JobProgressBatch] = Queue(maxsize=JOB_STREAM_QUEUE_SIZE)
        self._rows = []
        self._progress: dict[str, object] = {}
        self._lock = Lock()
        self._publish_lock = Lock()
        self._flush_timer: Timer | None = None
        self._published_once = False

    def add(self, folder: str, message: object, progress: object) -> None:
        row = result_row(folder, message, self.request.rules)
        timer_to_start = None
        timer_to_cancel = None
        with self._lock:
            self._rows.append(row)
            self._progress[folder] = progress
            publish = not self._published_once or len(self._rows) >= JOB_STREAM_BATCH_ROWS
            if publish:
                self._published_once = True
                timer_to_cancel, self._flush_timer = self._flush_timer, None
            elif self._flush_timer is None:
                timer_to_start = Timer(JOB_STREAM_FLUSH_SECONDS, self._timed_flush)
                timer_to_start.daemon = True
                self._flush_timer = timer_to_start
        if timer_to_cancel is not None:
            timer_to_cancel.cancel()
        if publish:
            self._publish_pending()
        elif timer_to_start is not None:
            timer_to_start.start()

    def finish(self) -> None:
        with self._lock:
            timer, self._flush_timer = self._flush_timer, None
        if timer is not None:
            timer.cancel()
        self._publish_pending()

    def _timed_flush(self) -> None:
        self._publish_pending()

    def _publish_pending(self) -> None:
        loop = self.runtime._event_loop
        if loop is None:
            raise RuntimeError("terminal event loop is unavailable")
        with self._publish_lock:
            with self._lock:
                timer, self._flush_timer = self._flush_timer, None
                rows = tuple(self._rows)
                progress = tuple(self._progress.items())
                self._rows.clear()
                self._progress.clear()
            if timer is not None:
                timer.cancel()
            if not rows:
                return
            batch = JobProgressBatch(self.request.job_id or "", rows, progress)
            self._queue.put(batch)
            loop.call_soon_threadsafe(self._drain)

    def _drain(self) -> None:
        while True:
            try:
                batch = self._queue.get_nowait()
            except Empty:
                return
            self.runtime._dispatch_effect_event(
                EffectEvent("jobs.rule-run.progress", self.request, self.effect.token, result=batch)
            )


class TerminalRuntime:
    def __init__(
        self,
        session: AppSession,
        *,
        input=None,
        output=None,
        image_analysis_service=None,
        remote_image_loader=None,
    ) -> None:
        self.session = session
        self._event_loop = None
        self._key_sequence_timer: asyncio.TimerHandle | None = None
        self._key_sequence_timeout = 1.0
        self._config_ledger_lock = Lock()
        self._system_lock = RLock()
        self.image_analysis_service = image_analysis_service
        self.remote_image_loader = remote_image_loader
        self._initial_width = output.get_size().columns if output is not None else 80
        snapshot = session.snapshot()
        self.state = replace(
            initial_state(snapshot.status.value, account_key=snapshot.account_key),
            routing_rules=snapshot.routing_rules,
            rules_error=snapshot.rules_error_type,
            config_store_folder=snapshot.config_store_folder,
            rule_service_available=snapshot.rule_service_available,
            system_info=system_info(session),
        )
        self.actions = ACTION_SPECS
        self._credential_wizard_secrets: dict[str, str] = {}
        self._vault_wizard_secrets: dict[str, str] = {}
        self._query_buffer = Buffer(history=None, multiline=False, on_text_changed=self._buffer_changed)
        self._editor_buffer = Buffer(
            history=None,
            multiline=True,
            on_text_changed=self._buffer_changed,
            read_only=Condition(lambda: isinstance(self.state.overlay, EditorOverlay) and self.state.overlay.read_only),
        )
        self._query_control = BufferControl(self._query_buffer, focusable=True)
        self._query_window = Window(self._query_control, height=1)
        self._editor_control = BufferControl(self._editor_buffer, focusable=True)
        self._editor_window = Window(self._editor_control, height=Dimension(min=1, max=6))
        self._secret_buffer = Buffer(history=None, multiline=False, on_text_changed=self._buffer_changed)
        self._secret_control = BufferControl(
            self._secret_buffer,
            input_processors=[PasswordProcessor()],
            focusable=True,
        )
        self._secret_window = Window(self._secret_control, height=Dimension(min=1, max=6))
        self._header_window = Window(FormattedTextControl(self._header, focusable=True), height=1)
        self._notice_window = Window(FormattedTextControl(self._notice), height=1)
        self._notice_container = ConditionalContainer(
            self._notice_window,
            filter=Condition(lambda: self.state.notice is not None or bool(self.state.status)),
        )
        self._status_window = Window(FormattedTextControl(self._status), height=1)
        self._folder_control = FormattedTextControl(
            self._folder_rows,
            focusable=True,
            show_cursor=False,
            get_cursor_position=self._folder_cursor,
        )
        self._message_control = FormattedTextControl(
            self._message_rows,
            focusable=True,
            show_cursor=False,
            get_cursor_position=self._message_cursor,
        )
        self._detail_control = FormattedTextControl(
            self._detail_rows,
            focusable=True,
            show_cursor=False,
            get_cursor_position=self._detail_cursor,
        )
        self._rules_list_control = FormattedTextControl(
            self._rules_list_rows,
            focusable=True,
            show_cursor=False,
            get_cursor_position=self._rule_cursor,
        )
        self._rules_detail_control = FormattedTextControl(self._rules_detail_rows, focusable=True, show_cursor=False)
        self._jobs_control = FormattedTextControl(self._jobs_rows, focusable=True, show_cursor=False)
        self._config_ledger_control = FormattedTextControl(self._config_ledger_rows, focusable=True, show_cursor=False)
        self._system_control = FormattedTextControl(self._system_rows, focusable=True, show_cursor=False)
        self._folder_window = Window(self._folder_control, wrap_lines=False)
        self._message_window = Window(self._message_control, wrap_lines=False)
        self._jobs_window = Window(self._jobs_control, wrap_lines=False)
        self._config_ledger_window = Window(self._config_ledger_control, wrap_lines=True)
        self._system_window = Window(self._system_control, wrap_lines=True)
        self._detail_window = Window(self._detail_control, wrap_lines=True)
        self._rules_list_window = Window(
            self._rules_list_control,
            wrap_lines=False,
            height=Dimension(min=3, preferred=8, max=12),
        )
        self._rules_detail_window = Window(self._rules_detail_control, wrap_lines=True)
        self._footer_window = Window(FormattedTextControl(self._footer), height=1)
        self._body = DynamicContainer(self._body_container)
        self._root = HSplit(
            [self._header_window, self._body, self._notice_container, self._status_window, self._footer_window]
        )
        self.effects = EffectRunner(self._execute_effect, self._dispatch_effect_event)
        self.key_bindings = self._build_key_bindings()
        self.application = Application(
            layout=Layout(self._root, focused_element=self._header_window),
            key_bindings=self.key_bindings,
            style=build_style(color=color_enabled_from_environment()),
            full_screen=True,
            mouse_support=False,
            enable_page_navigation_bindings=False,
            min_redraw_interval=0.01,
            input=input,
            output=output,
        )

    def _buffer_changed(self, _buffer: Buffer) -> None:
        if (
            hasattr(self, "_editor_buffer")
            and _buffer is self._editor_buffer
            and self.state.mode is UiMode.FORM
            and isinstance(self.state.overlay, (FolderCreateOverlay, FolderRenameOverlay))
        ):
            self.state = reduce(self.state, "folder-form.name-changed", _buffer.text).state
        if (
            hasattr(self, "_editor_buffer")
            and _buffer is self._editor_buffer
            and self.state.mode is UiMode.EDIT
            and isinstance(self.state.overlay, EditorOverlay)
            and not self.state.overlay.secret
        ):
            overlay = self.state.overlay
            updated = replace(
                overlay,
                dirty=_buffer.text != overlay.initial_value,
                validation_error=None,
            )
            if updated != overlay:
                self.state = replace(self.state, overlay=updated, status="")
        if (
            hasattr(self, "_query_buffer")
            and _buffer is self._query_buffer
            and isinstance(self.state.overlay, PaletteOverlay)
        ):
            self.state = replace(self.state, overlay=replace(self.state.overlay, selected_index=0))
        if hasattr(self, "application"):
            self.application.invalidate()

    def _terminal_width(self) -> int:
        if hasattr(self, "application"):
            return self.application.output.get_size().columns
        return self._initial_width

    def _terminal_height(self) -> int:
        if hasattr(self, "application"):
            return self.application.output.get_size().rows
        return 24

    def _header(self):
        return workspace_header(self.state, width=self._terminal_width())

    def _folder_rows(self):
        width = self._terminal_width()
        panel_width = _mail_panel_content_width(width, MailPanel.FOLDERS)
        return folder_rows(
            self.state,
            width=max(panel_width, 10),
            focused=self.state.mail_panel is MailPanel.FOLDERS,
        )

    def _message_rows(self):
        width = self._terminal_width()
        panel_width = _mail_panel_content_width(width, MailPanel.MESSAGES)
        return message_rows(
            self.state,
            width=max(panel_width, 10),
            focused=self.state.mail_panel is MailPanel.MESSAGES,
        )

    def _detail_rows(self):
        width = self._terminal_width()
        panel_width = _mail_panel_content_width(width, MailPanel.DETAIL)
        return detail_rows(self.state, width=max(panel_width, 10))

    def _rules_list_rows(self):
        width = self._terminal_width()
        panel_width = width // 2 if width >= 100 else width
        return rule_list_rows(self.state, width=max(panel_width, 10), focused=self.state.rules_panel == "list")

    def _rules_detail_rows(self):
        width = self._terminal_width()
        panel_width = width // 2 if width >= 100 else width
        return rules_detail_rows(
            self.state,
            width=max(panel_width, 10),
            visible_lines=max(self._terminal_height() - 6, 1),
        )

    def _jobs_rows(self):
        return jobs_rows(
            self.state,
            width=max(self._terminal_width(), 10),
            height=max(self._terminal_height(), 8),
        )

    def _config_ledger_rows(self):
        return config_ledger_rows(self.state, width=max(self._terminal_width(), 10))

    def _system_rows(self):
        return system_rows(self.state)

    def _rule_cursor(self):
        return Point(0, self.state.rule_index + 1)

    def _folder_cursor(self):
        return Point(0, self.state.folder_index + 1)

    def _message_cursor(self):
        return Point(0, self.state.message_index + 1)

    def _detail_cursor(self):
        width = self._terminal_width()
        panel_width = _mail_panel_content_width(width, MailPanel.DETAIL)
        return Point(0, detail_cursor_row(self.state, width=max(panel_width, 10)))

    def _normal_focus(self):
        if self.state.workspace is Workspace.RULES:
            return (
                self._rules_detail_window
                if self.state.rules_view != "list" or self.state.rules_panel == "detail"
                else self._rules_list_window
            )
        if self.state.workspace is Workspace.JOBS:
            return self._jobs_window
        if self.state.workspace is not Workspace.MAIL:
            return self._header_window
        return {
            MailPanel.FOLDERS: self._folder_window,
            MailPanel.MESSAGES: self._message_window,
            MailPanel.DETAIL: self._detail_window,
        }[self.state.mail_panel]

    def _notice(self):
        width = self._terminal_width()
        return notice_line(self.state, width=width)

    def _status(self):
        width = self._terminal_width()
        return status_line(self.state, width=width)

    def _footer(self):
        width = self._terminal_width()
        return footer_fragments(self.state, width=width)

    def _build_key_bindings(self) -> KeyBindings:
        bindings = KeyBindings()
        keys = dict.fromkeys(key for spec in self.actions for key in spec.keys if key != "g")
        for key in keys:
            active = Condition(
                lambda key=key: bool(self.state.pending_key_sequence) or action_for_key(key, self.state) is not None
            )
            bindings.add(key, eager=True, filter=active)(self._handler_for(key))
        bindings.add("g", eager=True, filter=Condition(self._can_start_key_sequence))(self._handler_for("g"))
        bindings.add(
            Keys.Any,
            filter=Condition(lambda: bool(self.state.pending_key_sequence)),
        )(self._handle_pending_any)
        return bindings

    def _can_start_key_sequence(self) -> bool:
        if self.state.pending_key_sequence or self.state.mode is UiMode.NORMAL:
            return True
        return action_for_key("gg", self.state) is not None

    def _begin_key_sequence(self) -> None:
        self._clear_pending_key_sequence()
        self.state = replace(self.state, pending_key_sequence=("g",))
        if self._event_loop is not None:
            self._key_sequence_timer = self._event_loop.call_later(
                self._key_sequence_timeout,
                self._expire_key_sequence,
            )
        self.application.invalidate()

    def _clear_pending_key_sequence(self) -> None:
        if self._key_sequence_timer is not None:
            self._key_sequence_timer.cancel()
            self._key_sequence_timer = None
        if self.state.pending_key_sequence:
            self.state = replace(self.state, pending_key_sequence=())
            self.application.invalidate()

    def _expire_key_sequence(self) -> None:
        self._key_sequence_timer = None
        if self.state.pending_key_sequence:
            self.state = replace(self.state, pending_key_sequence=())
            self.application.invalidate()

    def _handle_pending_any(self, event) -> None:
        key_press = event.key_sequence[-1]
        key = key_press.key
        if key == Keys.Escape:
            key = "escape"
        elif not isinstance(key, str):
            key = key_press.data
        self._handle_key_sequence(key)

    def _handle_key_sequence(self, key: str) -> None:
        if key == "escape":
            self._clear_pending_key_sequence()
            return
        sequence = (*self.state.pending_key_sequence, key)
        resolution = resolve_key(" ".join(sequence), self.state)
        self._clear_pending_key_sequence()
        if resolution is None:
            self.state = replace(self.state, status=f"Unknown key sequence: {' '.join(sequence)}.")
            self.application.invalidate()
            return
        self._dispatch_resolution(resolution)

    def _handler_for(self, key: str):
        def handle(event) -> None:
            if self.state.pending_key_sequence:
                self._handle_key_sequence(key)
                return
            if key == "g":
                self._begin_key_sequence()
                return
            resolution = resolve_key(key, self.state)
            if resolution is not None:
                self._dispatch_resolution(resolution)

        return handle

    def _dispatch_resolution(self, resolution) -> None:
        if not resolution.enabled:
            self.state = replace(self.state, status=resolution.reason or "Action is unavailable.")
            self.application.invalidate()
            return
        spec = resolution.spec
        if spec.id == "palette.select":
            self._select_palette_action()
            return
        if spec.id == "editor.submit":
            self._submit_editor()
            return
        if spec.id == "editor.save":
            self._dispatch_action("editor.submit", self._active_editor_text())
            return
        if spec.id in {"jobs.detail.down", "jobs.detail.up"}:
            self._dispatch_action(
                spec.id,
                visible_result_capacity(self.state, max(self._terminal_height(), 8)),
            )
            return
        if spec.id in {
            "mail.detail.page-up",
            "mail.detail.page-down",
            "list.page-up",
            "list.page-down",
            "rules.detail.page-down",
            "rules.detail.page-up",
        }:
            self._dispatch_action(spec.id, max(1, self._terminal_height() - 3))
            return
        self._dispatch_action(spec.id)

    def _active_editor_text(self) -> str:
        overlay = self.state.overlay
        if isinstance(overlay, EditorOverlay) and overlay.secret:
            return self._secret_buffer.text
        return self._editor_buffer.text

    def _submit_editor(self) -> None:
        overlay = self.state.overlay
        value = self._active_editor_text()
        if isinstance(overlay, EditorOverlay) and overlay.secret:
            self._secret_buffer.text = ""
        if isinstance(overlay, EditorOverlay) and overlay.kind == "system.credentials.wizard":
            self._advance_credential_wizard(overlay, value)
            return
        if isinstance(overlay, EditorOverlay) and overlay.kind == "system.vault.wizard":
            self._advance_vault_wizard(overlay, value)
            return
        self._dispatch_action("editor.submit", value)

    def _wizard_field(self, kind: str, target: str, label: str, *, secret: bool) -> None:
        title = "Credential setup" if kind == "system.credentials.wizard" else "Change vault passphrase"
        overlay = EditorOverlay(kind, title, secret=secret, target=target, field_label=label)
        self.state = replace(self.state, mode=UiMode.EDIT, overlay=overlay, status="")
        if secret:
            self._secret_buffer.text = ""
            self._editor_buffer.text = ""
            self.application.layout.focus(self._secret_window)
        else:
            self._editor_buffer.text = ""
            self._secret_buffer.text = ""
            self.application.layout.focus(self._editor_window)
        self.application.invalidate()

    def _advance_credential_wizard(self, overlay: EditorOverlay, value: str) -> None:
        step, storage = (overlay.target or "password:auto").split(":", 1)
        if step == "password":
            if not value:
                self.state = replace(self.state, status="IMAP password must not be empty.")
                return
            self._credential_wizard_secrets["password"] = value
            if storage == "vault":
                self._wizard_field("system.credentials.wizard", "passphrase:vault", "Vault passphrase", secret=True)
            else:
                self._wizard_field(
                    "system.credentials.wizard", f"replace:{storage}", "Replace existing credential? y/N", secret=False
                )
        elif step == "passphrase":
            minimum = getattr(self.state.system_info, "vault_min_passphrase_length", 1)
            if len(value) < minimum:
                self._credential_wizard_secrets.clear()
                self._wizard_field("system.credentials.wizard", f"password:{storage}", "IMAP password", secret=True)
                self.state = replace(self.state, status="Vault passphrase is too short. Start credential setup again.")
                return
            self._credential_wizard_secrets["passphrase"] = value
            self._wizard_field(
                "system.credentials.wizard", "confirmation:vault", "Confirm vault passphrase", secret=True
            )
        elif step == "confirmation":
            if value != self._credential_wizard_secrets.get("passphrase"):
                self._credential_wizard_secrets.clear()
                self._wizard_field("system.credentials.wizard", f"password:{storage}", "IMAP password", secret=True)
                self.state = replace(
                    self.state, status="Vault passphrases did not match. Start credential setup again."
                )
                return
            self._wizard_field(
                "system.credentials.wizard", f"replace:{storage}", "Replace existing credential? y/N", secret=False
            )
        else:
            if value.strip().casefold() not in {"", "y", "yes", "n", "no"}:
                self.state = replace(self.state, status="Answer y or n, or press Enter for no.")
                return
            from .system import CredentialSetRequest

            request = CredentialSetRequest(
                storage,
                self._credential_wizard_secrets.pop("password"),
                self._credential_wizard_secrets.pop("passphrase", None),
                value.strip().casefold() in {"y", "yes"},
            )
            self._credential_wizard_secrets.clear()
            self._dispatch_action("system.credentials.wizard.complete", request)

    def _advance_vault_wizard(self, overlay: EditorOverlay, value: str) -> None:
        step = overlay.target or "current"
        if not value:
            self.state = replace(self.state, status=f"{overlay.field_label} must not be empty.")
            return
        if step == "current":
            self._vault_wizard_secrets["current"] = value
            self._wizard_field("system.vault.wizard", "new", "New passphrase", secret=True)
        elif step == "new":
            minimum = getattr(self.state.system_info, "vault_min_passphrase_length", 1)
            if len(value) < minimum:
                self._vault_wizard_secrets.clear()
                self._wizard_field("system.vault.wizard", "current", "Current passphrase", secret=True)
                self.state = replace(self.state, status="New passphrase is too short. Start again.")
                return
            self._vault_wizard_secrets["new"] = value
            self._wizard_field("system.vault.wizard", "confirmation", "Confirm new passphrase", secret=True)
        elif value != self._vault_wizard_secrets.get("new"):
            self._vault_wizard_secrets.clear()
            self._wizard_field("system.vault.wizard", "current", "Current passphrase", secret=True)
            self.state = replace(self.state, status="New passphrases did not match. Start again.")
        else:
            from .system import VaultPassphraseRequest

            request = VaultPassphraseRequest(
                self._vault_wizard_secrets.pop("current"), self._vault_wizard_secrets.pop("new")
            )
            self._vault_wizard_secrets.clear()
            self._dispatch_action("system.vault.wizard.complete", request)

    def _dispatch_action(self, action_id: str, value: object = None) -> None:
        was_mode = self.state.mode
        previous_overlay = self.state.overlay
        discard_confirmation = (
            isinstance(previous_overlay, ConfirmOverlay) and previous_overlay.confirm_kind == "editor.discard"
        )
        if action_id == "mail.evaluate" and (
            self.session.settings is None or self.session.analysis_service is None or not self.session.connected
        ):
            self.state = replace(self.state, status="Connect to IMAP before evaluating rules.")
            self.application.invalidate()
            return
        if action_id == "mail.apply" and self.session.action_service is None:
            self.state = replace(self.state, status="The message action service is unavailable.")
            self.application.invalidate()
            return
        if action_id == "mail.open" and self.state.mail_panel is MailPanel.MESSAGES:
            self.state = replace(self.state, highlighted_message=self._highlighted_ref())
        transition = reduce(self.state, action_id, value)
        self.state = transition.state
        if action_id == "confirm.yes" and discard_confirmation:
            self._editor_buffer.text = ""
            self._secret_buffer.text = ""
        if isinstance(self.state.overlay, MenuOverlay) and self.state.overlay.kind == "system.credentials.storage":
            self._credential_wizard_secrets.clear()
        if self.state.mode is UiMode.NORMAL and isinstance(previous_overlay, EditorOverlay):
            if previous_overlay.kind in {"system.credentials.wizard", "system.vault.wizard"}:
                self._credential_wizard_secrets.clear()
                self._vault_wizard_secrets.clear()
        if was_mode is UiMode.EDIT and action_id == "editor.submit" and self.state.mode is not UiMode.EDIT:
            self._secret_buffer.text = ""
        self._start_effects(transition.effects)
        if transition.next_action:
            self._dispatch_action(transition.next_action)
        returning_to_editor = was_mode is UiMode.CONFIRM and discard_confirmation and self.state.mode is UiMode.EDIT
        if was_mode is not UiMode.EDIT and self.state.mode is UiMode.EDIT:
            overlay = self.state.overlay
            if not returning_to_editor:
                if isinstance(overlay, EditorOverlay) and overlay.secret:
                    self._secret_buffer.text = overlay.initial_value
                    self._editor_buffer.text = ""
                else:
                    self._editor_buffer.text = overlay.initial_value if isinstance(overlay, EditorOverlay) else ""
                    self._secret_buffer.text = ""
            focus = self._editor_window
            if isinstance(overlay, EditorOverlay) and overlay.secret and not returning_to_editor:
                focus = self._secret_window
            self.application.layout.focus(focus)
        elif was_mode is UiMode.NORMAL and self.state.mode is UiMode.SEARCH:
            self._query_buffer.text = ""
            self.application.layout.focus(self._query_window)
        elif self.state.mode is UiMode.NORMAL:
            if was_mode is UiMode.EDIT:
                self._editor_buffer.text = ""
                self._secret_buffer.text = ""
            elif was_mode is UiMode.FORM and isinstance(previous_overlay, (FolderCreateOverlay, FolderRenameOverlay)):
                self._editor_buffer.text = ""
            elif was_mode is UiMode.SEARCH:
                self._query_buffer.text = ""
            self.application.layout.focus(self._normal_focus())
        elif self.state.mode in {UiMode.HELP, UiMode.MENU, UiMode.CONFIRM}:
            self.application.layout.focus(self._header_window)
        elif self.state.mode is UiMode.FORM:
            overlay = self.state.overlay
            if isinstance(overlay, (FolderCreateOverlay, FolderRenameOverlay)):
                if was_mode is not UiMode.FORM:
                    initial_value = (
                        overlay.draft.leaf if isinstance(overlay, FolderCreateOverlay) else overlay.draft.new_leaf
                    )
                    self._editor_buffer.text = initial_value
                    self._secret_buffer.text = ""
                if isinstance(overlay, FolderCreateOverlay) and overlay.draft.field_index == 0:
                    self.application.layout.focus(self._header_window)
                else:
                    self.application.layout.focus(self._editor_window)
            else:
                self.application.layout.focus(self._header_window)
        if self.state.quitting:
            self.application.exit()

    def _highlighted_ref(self):
        state = self.state
        rows = visible_messages(state)
        if not state.page.folder or state.page.uidvalidity is None or not 0 <= state.message_index < len(rows):
            return None
        summary = rows[state.message_index]

        return MessageRef(state.account_key, state.page.folder, state.page.uidvalidity, summary.uid)

    def _start_effects(self, effects: tuple[Effect, ...]) -> None:
        for effect in effects:
            self.effects.start(effect)

    def _execute_effect(self, effect: Effect):
        if effect.kind == "mail.list_folders":
            return self.session.mail_service.list_folders(include_counts=False)
        if effect.kind == "mail.folder_counts":
            folders = tuple(effect.payload or ())
            if not folders:
                return {}
            return self.session.mail_service.refresh_folder_counts(folders)
        if effect.kind in {"mail.list_messages", "mail.refresh_messages"}:
            folder, limit, offset, sort, *query = effect.payload
            if query and query[0]:
                return self.session.mail_service.search_messages(
                    folder,
                    query[0],
                    limit=limit,
                    offset=offset,
                    sort=MessageSort(sort),
                )
            return self.session.mail_service.list_messages(
                folder,
                limit=limit,
                offset=offset,
                sort=MessageSort(sort),
            )
        if effect.kind == "mail.get_message":
            ref = effect.payload
            return self.session.mail_service.get_message(ref.folder, ref.uid)
        if effect.kind == "mail.evaluate":
            request = effect.payload
            if self.session.analysis_service is None:
                raise RuntimeError("rule evaluation service is unavailable")
            message = request.detail.item.message
            if message is None:
                raise RuntimeError("opened message is unavailable")
            plan = self.session.analysis_service.analyze(request.detail.folder, message)
            matcher_origins = tuple(
                (matcher.id, matcher.origin.value)
                for rule in self.session.routing_rules.rules
                for matcher in rule.matchers
            )
            return EvaluationOutcome(request.ref, plan, matcher_origins)
        if effect.kind == "mail.apply":
            request = effect.payload
            if self.session.action_service is None:
                raise RuntimeError("message action service is unavailable")
            receipt = self.session.action_service.apply(
                request.plan,
                uidvalidity=request.uidvalidity,
                confirmed_by_user=True,
                allow_delete=request.allow_delete,
            )
            return ApplyOutcome(request.ref, receipt)
        if effect.kind == "mail.analyze_images":
            request = effect.payload
            message = request.detail.item.message
            if message is None:
                raise RuntimeError("opened message is unavailable")
            report = self._image_service().analyze(message)
            return ImageAnalysisOutcome(request.ref, report)
        if effect.kind == "mail.analyze_remote_images":
            request = effect.payload
            message = request.detail.item.message
            if message is None:
                raise RuntimeError("opened message is unavailable")
            images, fetch_skips = self._remote_loader().fetch_all(message.remote_images)
            report = self._image_service().analyze(replace(message, images=images))
            return ImageAnalysisOutcome(request.ref, report, len(images), tuple(fetch_skips))
        if effect.kind.startswith("config.ledger."):
            return self._execute_config_ledger_effect(effect)
        if effect.kind.startswith("system."):
            return self._execute_system_effect(effect)
        if effect.kind.startswith("rules."):
            return self._execute_rules_effect(effect)
        if effect.kind.startswith("jobs."):
            return self._execute_jobs_effect(effect)
        if effect.kind in {"mail.create_folder", "mail.rename_folder", "mail.delete_folder"}:
            if self.session.settings is None or not self.session.password:
                raise RuntimeError("connected session required")
            operation = FolderManagementOperation(self.session.settings)
            if effect.kind == "mail.create_folder":
                return operation.create(effect.payload, password=self.session.password)
            if effect.kind == "mail.rename_folder":
                return operation.rename(effect.payload, password=self.session.password)
            if effect.kind == "mail.delete_folder":
                return operation.delete_empty(effect.payload, password=self.session.password)
        raise ValueError(f"Unsupported terminal effect: {effect.kind}")

    def _config_ledger_call(self, operation, *, writable: bool = False):
        from ..config_ledger import ConfigLedger
        from ..config_mailbox import ConfigStoreMailbox

        with self._system_lock, self._config_ledger_lock:
            settings = self.session.settings
            if settings is None or settings.config_store is None or not self.session.password:
                raise RuntimeError("connected Config Ledger settings are unavailable")
            store = settings.config_store
            with ConfigStoreMailbox(
                host=settings.imap.host,
                port=settings.imap.port,
                username=settings.imap.username,
                password=self.session.password,
                folder=store.folder,
                max_file_bytes=store.max_file_bytes,
                writable=writable,
            ) as mailbox:
                return operation(ConfigLedger(mailbox, store))

    def _execute_config_ledger_effect(self, effect: Effect):
        with self._system_lock:
            return self._execute_config_ledger_effect_locked(effect)

    def _execute_config_ledger_effect_locked(self, effect: Effect):
        from .config_ledger import (
            ConfigLedgerMutationOutcome,
            ConfigLedgerTextOutcome,
            ConfigLedgerToolsOutcome,
            ConfigLedgerVersionsOutcome,
            ConfigPullApplyRequest,
            ConfigPullPreviewOutcome,
            config_pull_token,
            pull_preview_matches,
            redact_config_diff,
            redact_config_text,
        )

        if effect.kind == "config.ledger.load":
            tools = self._config_ledger_call(lambda ledger: ledger.list_tools())
            return ConfigLedgerToolsOutcome(tools)
        if effect.kind == "config.ledger.versions":
            tool = str(effect.payload)
            versions = self._config_ledger_call(lambda ledger: ledger.list_versions(tool))
            return ConfigLedgerVersionsOutcome(tool, versions)
        if effect.kind == "config.ledger.text":
            tool, version, action = effect.payload
            if action == "view":
                text = self._config_ledger_call(lambda ledger: ledger.cat(tool, version=version))
                text = redact_config_text(text)
                title = f"Snapshot: {tool} {version or 'current'}"
            else:
                text = self._config_ledger_call(lambda ledger: ledger.diff(tool, version=version))
                text = redact_config_diff(text)
                title = f"Diff: {tool} {version or 'current'}"
            return ConfigLedgerTextOutcome(tool, title, text)
        if effect.kind == "config.ledger.pull.preview":
            request = effect.payload
            preview = self._config_ledger_call(
                lambda ledger: ledger.preview_pull(request.tool, version=request.version_id, to=request.target)
            )
            return ConfigPullPreviewOutcome(config_pull_token(preview), redact_config_diff(preview.diff))
        if effect.kind == "config.ledger.push":
            request = effect.payload
            result = self._config_ledger_call(
                lambda ledger: ledger.push(
                    request.tool,
                    request.path,
                    allow_sensitive_plaintext=request.allow_sensitive_plaintext,
                    resolve_conflict=request.resolve_conflict,
                ),
                writable=True,
            )
            tools = self._config_ledger_call(lambda ledger: ledger.list_tools())
            status = (
                "Config Ledger snapshot already current."
                if not result.created
                else f"Pushed snapshot {result.snapshot.version_id}."
            )
            return ConfigLedgerMutationOutcome(tools, status)
        if effect.kind == "config.ledger.pull.apply":
            request = effect.payload
            if not isinstance(request, ConfigPullApplyRequest):
                raise RuntimeError("Config Ledger pull confirmation is invalid")
            token = request.token
            preview = self._config_ledger_call(
                lambda ledger: ledger.preview_pull(token.tool, version=token.version_id, to=token.target)
            )
            if not pull_preview_matches(token, preview):
                raise RuntimeError("Config Ledger target or snapshot changed since preview")
            result = self._config_ledger_call(
                lambda ledger: ledger.apply_pull(preview, confirm_overwrite=True),
                writable=True,
            )
            active = token.target.resolve() == self.session.config_path.expanduser().resolve()
            tools = self._config_ledger_call(lambda ledger: ledger.list_tools())
            if result.written and active:
                with self._system_lock:
                    self.session.reload()
            message = (
                "Config Ledger pull was already up to date."
                if result.already_up_to_date
                else f"Pulled snapshot to {result.target}."
            )
            info = system_info(self.session) if result.written and active else None
            rules = self.session.routing_rules if result.written and active else None
            snapshot = self.session.snapshot() if result.written and active else None
            return ConfigLedgerMutationOutcome(tools, message, info, rules, snapshot)
        raise ValueError(f"Unsupported Config Ledger effect: {effect.kind}")

    def _execute_system_effect(self, effect: Effect):
        from ..application.doctor import DoctorOperation
        from ..config import render_settings, write_settings
        from ..credential_service import configure_stored_credential, remove_stored_credential
        from ..credentials import (
            CredentialRef,
            change_credential_vault_passphrase,
            credential_backend_for,
            credential_backend_for_storage,
        )
        from .system import (
            ConnectRequest,
            CredentialDeleteRequest,
            CredentialSetRequest,
            SetupRequest,
            SystemOutcome,
            VaultPassphraseRequest,
            doctor_row,
            system_info,
        )

        kind = effect.kind.removeprefix("system.")
        request = effect.payload
        if effect.kind == "system.doctor":
            with self._system_lock:
                if self.session.settings is None or not self.session.connected or not self.session.password:
                    raise RuntimeError("connected session required for Doctor")
                operation = DoctorOperation(self.session.settings)
                results = tuple(
                    doctor_row(operation.run(item, password=self.session.password)) for item in effect.payload
                )
            return results
        try:
            with self._system_lock:
                if effect.kind == "system.connect":
                    secret = request.secret if isinstance(request, ConnectRequest) else None
                    self.session.connect(secret)
                    message = "Connected to IMAP."
                elif effect.kind == "system.disconnect":
                    self.session.disconnect()
                    message = "Disconnected from IMAP."
                elif effect.kind == "system.reload":
                    self.session.reload()
                    message = f"Local configuration reloaded: {self.session.status.value}."
                elif effect.kind == "system.setup.save":
                    if not isinstance(request, SetupRequest):
                        raise RuntimeError("configuration setup request is invalid")
                    write_settings(request.settings, request.config_path, overwrite=request.overwrite)
                    self.session.reload(request.config_path)
                    message = f"Configuration saved and reloaded: {self.session.status.value}."
                elif effect.kind == "system.credentials.set":
                    if not isinstance(request, CredentialSetRequest) or self.session.settings is None:
                        raise RuntimeError("credential setup request is invalid")
                    settings = self.session.settings
                    backend = credential_backend_for_storage(
                        request.storage,
                        vault_path=settings.imap.auth.vault_path,
                        vault_min_passphrase_length=settings.imap.auth.vault_min_passphrase_length,
                    )
                    ref = CredentialRef(settings.imap.host, settings.imap.port, settings.imap.username)
                    configure_stored_credential(
                        config_path=self.session.config_path,
                        config=settings,
                        backend=backend,
                        ref=ref,
                        password=request.password,
                        passphrase=request.passphrase,
                        replace=request.replace,
                    )
                    self.session.reload()
                    message = "Credential stored. The session is disconnected and ready to connect."
                elif effect.kind == "system.credentials.delete":
                    if not isinstance(request, CredentialDeleteRequest) or self.session.settings is None:
                        raise RuntimeError("credential deletion request is invalid")
                    settings = self.session.settings
                    auth = settings.imap.auth
                    backend = credential_backend_for(
                        auth.source,
                        vault_path=auth.vault_path,
                        vault_min_passphrase_length=auth.vault_min_passphrase_length,
                    )
                    ref = CredentialRef(settings.imap.host, settings.imap.port, settings.imap.username)
                    deleted = remove_stored_credential(
                        config_path=self.session.config_path,
                        config=settings,
                        backend=backend,
                        ref=ref,
                        passphrase=request.passphrase,
                    )
                    self.session.reload()
                    message = "Stored credential deleted." if deleted else "No stored credential was deleted."
                elif effect.kind == "system.vault.passphrase":
                    if not isinstance(request, VaultPassphraseRequest) or self.session.settings is None:
                        raise RuntimeError("vault passphrase request is invalid")
                    auth = self.session.settings.imap.auth
                    change_credential_vault_passphrase(
                        request.old_passphrase,
                        request.new_passphrase,
                        vault_path=auth.vault_path,
                        min_passphrase_length=auth.vault_min_passphrase_length,
                    )
                    self.session.reload()
                    message = "Vault passphrase changed. The session is disconnected."
                elif effect.kind == "system.effective-config":
                    if self.session.settings is None:
                        raise RuntimeError("configuration is unavailable")
                    return SystemOutcome(
                        kind,
                        True,
                        system_info(self.session),
                        "Effective configuration loaded. Credentials are stored separately.",
                        render_settings(self.session.settings),
                        self.session.routing_rules,
                        self.session.snapshot(),
                    )
                else:
                    raise ValueError(f"Unsupported System effect: {effect.kind}")
            return SystemOutcome(
                kind,
                True,
                system_info(self.session),
                message,
                routing_rules=self.session.routing_rules,
                snapshot=self.session.snapshot(),
            )
        except Exception as exc:
            return SystemOutcome(
                kind,
                False,
                system_info(self.session),
                f"{kind.replace('.', ' ').capitalize()} failed ({type(exc).__name__}).",
                routing_rules=self.session.routing_rules,
                snapshot=self.session.snapshot(),
            )
        finally:
            if hasattr(request, "clear"):
                request.clear()

    def _execute_rules_effect(self, effect: Effect):
        from ..application.rules import (
            LearningHistoryOperation,
            MatcherDiscoveryReviewOperation,
            MatcherManagementOperation,
            RuleLearningOperation,
            RuleMigrationOperation,
        )

        service = self.session.routing_rule_service
        if service is None:
            raise RuntimeError("routing rules service is unavailable")
        if effect.kind == "rules.discovery.suggestions":
            request = effect.payload
            if not isinstance(request, RuleDiscoverySuggestionsRequest):
                raise TypeError("discovery suggestions request is invalid")
            account_key = account_identity_key(self.session.settings) if self.session.settings else "default"
            operation = MatcherDiscoveryReviewOperation(service, account_key=account_key)
            return RuleDiscoverySuggestionsOutcome(request.rule_id, operation.list(rule_id=request.rule_id))
        if effect.kind in {"rules.discovery.accept", "rules.discovery.reject"}:
            request = effect.payload
            if not isinstance(request, RuleDiscoveryReviewRequest):
                raise TypeError("discovery review request is invalid")
            account_key = account_identity_key(self.session.settings) if self.session.settings else "default"
            operation = MatcherDiscoveryReviewOperation(service, account_key=account_key)
            if effect.kind == "rules.discovery.accept":
                result = operation.accept(request.proposal_id)
                self._sync_rules(result.rules)
                return RuleDiscoveryReviewOutcome("accept", request.proposal_id, result.rules, result.detail)
            operation.reject(request.proposal_id)
            return RuleDiscoveryReviewOutcome(
                "reject",
                request.proposal_id,
                None,
                f"Discovery suggestion {request.proposal_id} rejected and suppressed.",
            )
        if effect.kind == "rules.mutate":
            request = effect.payload
            operation = request.operation
            if operation == "rule.add":
                result = service.add(request.replacement)
            elif operation == "rule.update":
                result = service.update(request.rule_id, request.replacement)
            elif operation == "rule.toggle":
                rule = next(rule for rule in service.load().rules if rule.id == request.rule_id)
                result = service.set_enabled(rule.id, not rule.enabled)
            elif operation == "rule.move":
                result = service.move(request.rule_id, request.offset)
            elif operation == "rule.remove":
                result = service.remove(request.rule_id)
            else:
                account_key = account_identity_key(self.session.settings) if self.session.settings else "default"
                manager = MatcherManagementOperation(service, account_key=account_key)
                if operation == "matcher.add":
                    result = manager.add(request.rule_id, request.replacement.id, request.replacement.match)
                elif operation == "matcher.update":
                    result = manager.update(
                        request.rule_id,
                        request.matcher_id,
                        request.replacement.id,
                        request.replacement.match,
                        enabled=request.replacement.enabled,
                    )
                elif operation == "matcher.toggle":
                    matcher = next(
                        item.matcher for item in manager.list(request.rule_id) if item.matcher.id == request.matcher_id
                    )
                    result = manager.set_enabled(request.rule_id, request.matcher_id, not matcher.enabled)
                elif operation == "matcher.remove":
                    result = manager.remove(request.rule_id, request.matcher_id, suppress=request.suppress)
                elif operation == "matcher.revalidate":
                    result = manager.revalidate(request.rule_id, request.matcher_id)
                elif operation == "matcher.convert":
                    result = manager.convert_to_manual(request.rule_id, request.matcher_id)
                else:
                    raise ValueError(f"Unsupported rules mutation: {operation}")
            self._sync_rules(result.rules)
            return RuleMutationOutcome(result.rules, result.changed_rule_id, result.detail)
        if effect.kind == "rules.test":
            request = effect.payload
            if self.session.settings is None:
                raise RuntimeError("configuration is unavailable for rule testing")
            message = request.detail.item.message
            if message is None:
                raise RuntimeError("opened message is unavailable")
            from ..application.rule_run import RuleEvaluationOperation

            plan = RuleEvaluationOperation(self.session.settings, request.rules).evaluate(
                request.detail.folder,
                message,
                rule_scope=request.rule_id,
            )
            return RuleTestOutcome(request.ref, plan)
        if effect.kind == "rules.learn.propose":
            request = effect.payload
            message = request.detail.item.message
            if message is None:
                raise RuntimeError("opened message is unavailable")
            preview = RuleLearningOperation().propose(
                message,
                folder=request.detail.folder,
                target_rule_id=request.rule_id,
                existing_rules=request.rules,
            )
            return RuleLearningOutcome(request.ref, preview)
        if effect.kind == "rules.learn.save":
            request = effect.payload
            preview = request.preview
            result = RuleLearningOperation().save(
                preview,
                service,
                accept_review=preview.status == "review",
            )
            self._sync_rules(result.rules)
            return RuleLearningSaveOutcome(request.ref, result.rules, result.changed_rule_id, result.detail)
        if effect.kind == "rules.migration.preview":
            return RuleMigrationOutcome(RuleMigrationOperation(service.path).preview())
        if effect.kind == "rules.migration.apply":
            request = effect.payload
            result = RuleMigrationOperation(service.path).apply(
                request.preview,
                allow_delete=request.allow_delete,
            )
            self._sync_rules(result.rules)
            return RuleMigrationApplyOutcome(result.rules, f"Migrated {len(result.rules.rules)} rule(s).")
        if effect.kind == "rules.history":
            request = effect.payload
            account_key = account_identity_key(self.session.settings) if self.session.settings else "default"
            records = LearningHistoryOperation(account_key).history(request.rule_id, limit=100)
            return RuleHistoryOutcome(request.rule_id, records)
        if effect.kind == "rules.clear-suppression":
            request = effect.payload
            rules = service.load()
            rule = next(rule for rule in rules.rules if rule.id == request.rule_id)
            account_key = account_identity_key(self.session.settings) if self.session.settings else "default"
            operation = LearningHistoryOperation(account_key)
            return operation.clear_suppression(
                rule_id=request.rule_id,
                classification_fingerprint=rule.classification_fingerprint(rules.default_match_at),
                candidate_fingerprint=request.candidate_fingerprint,
            )
        raise ValueError(f"Unsupported rules effect: {effect.kind}")

    def _execute_jobs_effect(self, effect: Effect):
        if effect.kind == "jobs.stop":
            stop_event = effect.payload
            if not hasattr(stop_event, "set"):
                raise RuntimeError("job stop signal is unavailable")
            stop_event.set()
            return None

        if effect.kind == "jobs.rule-run.history":
            from ..application.progress import ProgressOperation
            from .rule_run_form import RuleRunHistoryRequest

            request = effect.payload
            if not isinstance(request, RuleRunHistoryRequest):
                raise RuntimeError("rule-run history request is invalid")
            if self.session.settings is None:
                raise RuntimeError("configuration is unavailable for local history")
            operation = ProgressOperation(self.session.settings)
            summaries = tuple(
                operation.check_summary(
                    folder,
                    current_rules_fingerprint=request.current_rules_fingerprint,
                    rule_scope=request.rule_scope,
                )
                for folder in request.folders
            )
            return MessageCheckSummary(
                checked=sum(summary.checked for summary in summaries),
                pending=sum(summary.pending for summary in summaries),
                errors=sum(summary.errors for summary in summaries),
                outdated=sum(summary.outdated for summary in summaries),
            )

        if effect.kind.startswith("jobs.progress."):
            if self.session.settings is None:
                raise RuntimeError("configuration is unavailable for progress browsing")
            from ..application.progress import ProgressOperation

            operation = ProgressOperation(self.session.settings)
            if effect.kind == "jobs.progress.load":
                runs = operation.list_runs(limit=1000)
                return ProgressRunsOutcome(runs, str(operation.path))
            if effect.kind in {"jobs.progress.inspect", "jobs.progress.errors"}:
                request = effect.payload
                if not isinstance(request, ProgressPageRequest):
                    raise RuntimeError("saved progress page request is invalid")
                is_error_page = effect.kind == "jobs.progress.errors"
                if request.errors != is_error_page:
                    raise RuntimeError("saved progress page kind does not match its effect")
                if is_error_page:
                    errors = operation.errors(
                        request.run_id,
                        limit=PROGRESS_RESULT_PAGE_SIZE,
                        offset=request.offset,
                    )
                    total = operation.error_result_count(request.run_id)
                    return ProgressErrorsOutcome(
                        request.run_id,
                        request.offset,
                        PROGRESS_RESULT_PAGE_SIZE,
                        total,
                        errors,
                    )
                results = operation.results(
                    request.run_id,
                    limit=PROGRESS_RESULT_PAGE_SIZE,
                    offset=request.offset,
                )
                total = operation.result_count(request.run_id)
                return ProgressInspectOutcome(
                    request.run_id,
                    request.offset,
                    PROGRESS_RESULT_PAGE_SIZE,
                    total,
                    results,
                )
            if effect.kind == "jobs.progress.reset":
                folder = str(effect.payload)
                return ProgressResetOutcome(folder, operation.reset_folder(folder))

        if effect.kind == "jobs.rule-run.preflight":
            payload = effect.payload
            if not isinstance(payload, RuleRunEffectRequest):
                raise RuntimeError("rule-run preflight request is invalid")
            if self.session.settings is None or not self.session.connected or not self.session.password:
                raise RuntimeError("connected session required for rule-run preflight")
            from ..application.rule_run import RuleRunOperation
            from ..mailbox import ProcessingMailbox
            from ..preflight import preflight_source

            operation = RuleRunOperation(self.session.settings, payload.rules)
            preflight = operation.preflight(payload.request)
            delete_required = any(folder.requires_delete for folder in preflight.folders)
            summary = tuple(
                f"{folder.folder}: destinations {', '.join(folder.destinations) or 'none'}; "
                f"DELETE {'required' if folder.requires_delete else 'not required'}"
                for folder in preflight.folders
            )
            blocked = []
            if getattr(payload.request, "apply", False):
                for folder in preflight.folders:
                    result = preflight_source(
                        self.session.settings,
                        folder.folder,
                        password=self.session.password,
                        destinations=folder.destinations,
                        requires_delete=folder.requires_delete,
                        deep_probe=False,
                        mailbox_factory=ProcessingMailbox,
                    )
                    if result.ok:
                        continue
                    if not result.opened:
                        reason = "could not open the source read-only"
                    elif result.missing_capabilities:
                        capabilities = ", ".join(
                            item.decode("ascii", errors="replace") for item in result.missing_capabilities
                        )
                        reason = f"missing required IMAP capabilities: {capabilities}"
                    elif any(exists is not True for _destination, exists in result.destinations):
                        reason = "one or more move destinations do not exist or could not be verified"
                    else:
                        reason = "read-only mailbox preflight failed"
                    blocked.append(f"{folder.folder}: {reason}")
            return RuleRunPreflightOutcome(
                payload.request_id,
                preflight.destinations,
                delete_required,
                summary,
                "; ".join(blocked) or None,
            )

        if effect.kind == "jobs.rule-run.execute":
            payload = effect.payload
            if not isinstance(payload, RuleRunEffectRequest) or payload.job_id is None or payload.cancel_event is None:
                raise RuntimeError("rule-run job request is invalid")
            if self.session.settings is None or not self.session.connected or not self.session.password:
                raise RuntimeError("connected session required for rule run")
            if self._event_loop is None:
                raise RuntimeError("terminal event loop is unavailable")
            from ..application.rule_run import RuleRunOperation

            operation = RuleRunOperation(self.session.settings, payload.rules)
            bridge = _JobResultBridge(self, effect, payload)
            try:
                result = operation.run(
                    payload.request,
                    password=self.session.password,
                    on_result=bridge.add,
                    should_stop=payload.cancel_event.is_set,
                )
            finally:
                bridge.finish()
            return RuleRunExecutionOutcome(payload.job_id, result)

        raise ValueError(f"Unsupported Jobs effect: {effect.kind}")

    def _sync_rules(self, rules) -> None:
        self.session.routing_rules = rules
        if self.session.analysis_service is not None:
            self.session.analysis_service.set_rules(rules)
        if self.session.action_service is not None:
            self.session.action_service.set_rules(rules)

    def _image_service(self):
        if self.image_analysis_service is None:
            from ..image_analysis import ImageAnalysisService

            self.image_analysis_service = ImageAnalysisService()
        return self.image_analysis_service

    def _remote_loader(self):
        if self.remote_image_loader is None:
            from ..remote_images import RemoteImageLoader

            self.remote_image_loader = RemoteImageLoader()
        return self.remote_image_loader

    def _dispatch_effect_event(self, event: EffectEvent) -> None:
        transition = reduce_event(self.state, event)
        self.state = transition.state
        self._start_effects(transition.effects)
        self.application.invalidate()

    def _body_container(self):
        width = self._terminal_width()
        if self.state.mode is UiMode.HELP:
            return Window(FormattedTextControl(lambda: help_fragments(self.state)), wrap_lines=False)
        if self.state.mode is UiMode.SEARCH:
            return HSplit(
                [
                    Window(FormattedTextControl(self._palette_rows), wrap_lines=False),
                    Window(FormattedTextControl(lambda: [("class:header", " : ")]), height=1),
                    self._query_window,
                ]
            )
        if self.state.mode is UiMode.EDIT:
            overlay = self.state.overlay
            if not isinstance(overlay, EditorOverlay):
                return self._workspace_container(width)
            prompt_height = 2 if overlay.field_label else 1
            if overlay.multiline:
                maximum = max(min(self._terminal_height() - prompt_height - 3, 20), 1)
                minimum = min(4, maximum)
                preferred = min(10, maximum)
                self._editor_window.height = Dimension(
                    min=minimum,
                    preferred=preferred,
                    max=maximum,
                )
            else:
                self._editor_window.height = Dimension.exact(1)
            self._secret_window.height = Dimension.exact(1)
            return HSplit(
                [
                    Window(
                        FormattedTextControl(lambda: editor_prompt(overlay)),
                        height=Dimension.exact(prompt_height),
                    ),
                    self._secret_window if overlay.secret else self._editor_window,
                ]
            )
        if self.state.mode is UiMode.FORM and isinstance(
            self.state.overlay, (FolderCreateOverlay, FolderRenameOverlay)
        ):
            overlay = self.state.overlay
            self._editor_window.height = Dimension.exact(1)
            prefix_height = 3 if isinstance(overlay, FolderCreateOverlay) else 4
            return HSplit(
                [
                    Window(
                        FormattedTextControl(lambda: folder_form_prefix(self.state.overlay)),
                        height=Dimension.exact(prefix_height),
                        wrap_lines=False,
                    ),
                    self._editor_window,
                    Window(
                        FormattedTextControl(
                            lambda: folder_form_suffix(self.state.overlay, width=max(self._terminal_width(), 10))
                        ),
                        wrap_lines=False,
                    ),
                ]
            )
        if self.state.mode is UiMode.FORM and isinstance(self.state.overlay, RuleRunOverlay):
            return Window(
                FormattedTextControl(
                    lambda: rule_run_form_fragments(
                        self.state.overlay,
                        width=max(width, 10),
                        height=max(self._terminal_height() - 6, 3),
                    )
                ),
                wrap_lines=False,
            )
        if self.state.mode is UiMode.MENU and isinstance(self.state.overlay, MenuOverlay):
            return Window(FormattedTextControl(lambda: menu_fragments(self.state.overlay)), wrap_lines=False)
        if self.state.mode is UiMode.CONFIRM and isinstance(self.state.overlay, ConfirmOverlay):
            return Window(FormattedTextControl(lambda: confirm_fragments(self.state.overlay)), wrap_lines=False)
        return self._workspace_container(width)

    def _palette_rows(self):
        actions = matching_actions(self._query_buffer.text, self.state)
        overlay = self.state.overlay
        selected = overlay.selected_index if isinstance(overlay, PaletteOverlay) else 0
        fragments = [("class:header", " COMMAND PALETTE\n")]
        for index, action in enumerate(actions):
            spec = action.spec
            style = "class:list.selected" if index == selected else ""
            if not action.enabled:
                style = "class:muted"
            fragments.append(
                (
                    style,
                    f"{'>' if index == selected else ' '} {spec.label}  [{', '.join(spec.display_keys)}]  {spec.id}\n",
                )
            )
            if action.reason:
                fragments.append(("class:muted", f"    unavailable: {action.reason}\n"))
        if not actions:
            fragments.append(("class:muted", " No matching actions.\n"))
        fragments.append(("class:muted", "\n Type to search · ↑/↓ move · Enter run · Esc close"))
        return fragments

    def _select_palette_action(self) -> None:
        actions = matching_actions(self._query_buffer.text, self.state)
        if not actions:
            self.state = replace(self.state, status="No matching command.")
            self.application.invalidate()
            return
        overlay = self.state.overlay
        selected = overlay.selected_index if isinstance(overlay, PaletteOverlay) else 0
        selected = min(selected, len(actions) - 1)
        resolution = actions[selected]
        if not resolution.enabled:
            self.state = replace(
                self.state,
                mode=UiMode.NORMAL,
                overlay=None,
                status=resolution.reason or "Action unavailable.",
            )
            self._query_buffer.text = ""
            self.application.invalidate()
            self.application.layout.focus(self._normal_focus())
            return
        self.state = replace(self.state, mode=UiMode.NORMAL, overlay=None)
        self._query_buffer.text = ""
        self._dispatch_action(resolution.spec.id)

    def _workspace_container(self, width: int):
        if self.state.workspace is Workspace.MAIL:
            if width < 90:
                if self.state.mail_panel is MailPanel.FOLDERS:
                    return self._folder_window
                if self.state.mail_panel is MailPanel.MESSAGES:
                    return self._message_window
                return self._detail_window

            folder_column = HSplit(
                [self._folder_window],
                width=Dimension(min=22, preferred=26, max=28),
            )
            if width >= 140:
                return VSplit(
                    [
                        folder_column,
                        HSplit([self._message_window], width=Dimension(weight=45)),
                        HSplit([self._detail_window], width=Dimension(weight=55)),
                    ],
                    padding=1,
                    padding_char="│",
                    padding_style="class:panel.separator",
                )

            active_content = self._detail_window if self.state.mail_panel is MailPanel.DETAIL else self._message_window
            return VSplit(
                [folder_column, HSplit([active_content], width=Dimension(weight=1))],
                padding=1,
                padding_char="│",
                padding_style="class:panel.separator",
            )
        if self.state.workspace is Workspace.RULES:
            if self.state.rules_view != "list":
                return self._rules_detail_window
            if width >= 100:
                return VSplit(
                    [self._rules_list_window, self._rules_detail_window],
                    padding=1,
                    padding_char="│",
                    padding_style="class:panel.separator",
                )
            return HSplit([self._rules_list_window, self._rules_detail_window])
        if self.state.workspace is Workspace.JOBS:
            return self._jobs_window
        if self.state.workspace is Workspace.CONFIG_LEDGER:
            return self._config_ledger_window
        if self.state.workspace is Workspace.SYSTEM:
            return self._system_window
        raise ValueError(f"Unsupported terminal workspace: {self.state.workspace}")

    async def run_async(self):
        self._event_loop = asyncio.get_running_loop()
        self.application.layout.focus(self._normal_focus())
        if self.session.connected:
            self._dispatch_action("mail.refresh")
        try:
            return await self.application.run_async()
        finally:
            self._clear_pending_key_sequence()
            self._secret_buffer.text = ""
            await self.effects.close()

    def run(self) -> None:
        asyncio.run(self.run_async())

    def close(self) -> None:
        self._secret_buffer.text = ""
        self.session.close()


def run(config: Path) -> None:
    session = AppSession(config)
    session.load_local()
    runtime = TerminalRuntime(session)
    try:
        runtime.run()
    finally:
        runtime.close()
