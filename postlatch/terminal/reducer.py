from __future__ import annotations

from dataclasses import dataclass, replace
from pathlib import Path
from uuid import uuid4

from ..application.folders import FolderCreateRequest, FolderDeleteRequest, FolderRenameRequest
from ..mail_service import MessagePage
from ..mailbox import FolderInfo, UnsafeMailboxOperation
from ..progress_store import MessageCheckSummary
from ..routing_actions import RuleAction
from ..routing_config import render_routing_rules, rules_content_fingerprint
from ..routing_models import (
    MatcherOrigin,
    RoutingAction,
    RoutingPlan,
    RoutingRule,
    RuleMatcher,
    RuleType,
    rule_supports_learning,
)
from ..rule_recipes import get_recipe, list_recipes, materialize_recipe
from .actions import _SESSION_ACTIONS, active_rule_job
from .effects import Effect, EffectEvent
from .events import (
    ApplyOutcome,
    ApplyRequest,
    ClearLearningSuppressionRequest,
    EvaluationOutcome,
    EvaluationRequest,
    ImageAnalysisOutcome,
    ImageAnalysisRequest,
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
    RuleHistoryRequest,
    RuleLearningOutcome,
    RuleLearningRequest,
    RuleLearningSaveOutcome,
    RuleLearningSaveRequest,
    RuleMigrationApplyOutcome,
    RuleMigrationApplyRequest,
    RuleMigrationOutcome,
    RuleMutationOutcome,
    RuleMutationRequest,
    RuleRunEffectRequest,
    RuleRunExecutionOutcome,
    RuleRunPreflightOutcome,
    RuleTestOutcome,
    RuleTestRequest,
)
from .folder_form import (
    FolderCreateOverlay,
    FolderRenameOverlay,
    create_folder_overlay,
    folder_form_request,
    rename_folder_overlay,
)
from .jobs import (
    JOB_LIVE_VISIBLE_ROWS,
    PROGRESS_RESULT_PAGE_SIZE,
    JobState,
    job_items,
    selected_job_item,
    timestamp_now,
)
from .rule_editor import matcher_editor_text, parse_matcher_editor, parse_rule_editor, rule_editor_text
from .rule_run_form import RULE_RUN_FIELDS, RuleRunDraft, RuleRunHistoryRequest, RuleRunOverlay
from .selectors import apply_unavailable_reason, visible_messages
from .state import (
    ConfirmOverlay,
    EditorOverlay,
    MailPanel,
    MenuOverlay,
    MessageRef,
    MessageSection,
    PageState,
    PaletteOverlay,
    RequestToken,
    UiMode,
    WorkbenchState,
    Workspace,
)
from .viewports import Viewport


@dataclass(frozen=True, slots=True)
class Transition:
    state: WorkbenchState
    effects: tuple[Effect, ...] = ()
    next_action: str | None = None


_WORKSPACES = {
    "workspace.mail": Workspace.MAIL,
    "workspace.rules": Workspace.RULES,
    "workspace.rules.jump": Workspace.RULES,
    "workspace.jobs": Workspace.JOBS,
    "workspace.config-ledger": Workspace.CONFIG_LEDGER,
    "workspace.system": Workspace.SYSTEM,
}
_MAIL_PANELS = tuple(MailPanel)


def _token(
    state: WorkbenchState,
    *,
    folder: int | None = None,
    message: int | None = None,
) -> RequestToken:
    return RequestToken(
        session_generation=state.session_generation,
        folder_generation=state.folder_generation if folder is None else folder,
        message_generation=state.message_generation if message is None else message,
        evaluation_generation=state.evaluation_generation,
        rules_generation=state.rules_generation,
        image_generation=state.image_generation,
    )


def _load_page(
    state: WorkbenchState,
    page: PageState,
    *,
    server_search_query: str | None = None,
) -> Transition:
    if state.connection_status != "CONNECTED" or not page.folder:
        return Transition(replace(state, status="Connect to IMAP and select a folder first."))
    server_search_query = state.server_search_query if server_search_query is None else server_search_query
    folder_generation = state.folder_generation + 1
    message_generation = state.message_generation + 1
    evaluation_generation = state.evaluation_generation + 1
    image_generation = state.image_generation + 1
    page = replace(page, uidvalidity=None, total=0, has_previous=False, has_next=False)
    next_state = replace(
        state,
        mode=UiMode.NORMAL,
        overlay=None,
        mail_panel=MailPanel.MESSAGES,
        selected_folder=page.folder,
        page=page,
        server_search_query=server_search_query,
        folder_generation=folder_generation,
        message_generation=message_generation,
        evaluation_generation=evaluation_generation,
        image_generation=image_generation,
        evaluation_origins=(),
        evaluation_running=False,
        evaluation_read_only=False,
        image_report=None,
        remote_image_report=None,
        remote_image_skips=(),
        images_loaded=None,
        image_running=False,
        rows=(),
        message_index=0,
        highlighted_message=None,
        opened_message=None,
        opened_detail=None,
        detail_view=MessageSection.BODY,
        expanded_detail_sections=frozenset({MessageSection.BODY}),
        detail_scroll=0,
        evaluation_ref=None,
        evaluation=None,
        status=f"Searching {page.folder}…" if server_search_query else f"Loading {page.folder}…",
    )
    request = _message_page_request(page.folder, page, server_search_query)
    return Transition(next_state, (Effect("mail.list_messages", request, _token(next_state)),))


def _message_page_request(folder: str | None, page: PageState, query: str) -> tuple[object, ...]:
    request = (folder, page.limit, page.offset, page.sort)
    return request + (query,) if query else request


def _apply_message_page(state: WorkbenchState, page: MessagePage, *, preserve_status: bool) -> Transition:
    if page.folder != state.selected_folder:
        return Transition(state)
    page_state = PageState(
        folder=page.folder,
        uidvalidity=page.uidvalidity,
        offset=page.offset,
        limit=page.limit,
        sort=page.sort.value,
        total=page.total,
        has_previous=page.has_previous,
        has_next=page.has_next,
    )
    visible_rows = visible_messages(replace(state, rows=page.items, message_index=0))
    selected = visible_rows[0] if visible_rows else None
    highlighted = (
        MessageRef(state.account_key, page.folder, page.uidvalidity, selected.uid) if selected is not None else None
    )
    status = (
        state.status
        if preserve_status
        else f"{page.folder}: {len(page.items)} messages loaded, page {page.offset // page.limit + 1}."
    )
    return Transition(
        replace(
            state,
            page=page_state,
            rows=page.items,
            message_index=0,
            highlighted_message=highlighted,
            status=status,
        )
    )


def _refresh_mail_after_mutation(
    state: WorkbenchState,
    *,
    touched_folders: tuple[str, ...],
    close_open_message: bool,
) -> Transition:
    folders = tuple(dict.fromkeys(folder.strip() for folder in touched_folders if folder.strip()))
    next_state = replace(state, folder_generation=state.folder_generation + 1)
    if close_open_message:
        next_state = replace(
            next_state,
            mail_panel=MailPanel.MESSAGES,
            highlighted_message=None,
            opened_message=None,
            opened_detail=None,
            evaluation_ref=None,
            evaluation=None,
            evaluation_origins=(),
            evaluation_running=False,
            evaluation_read_only=False,
            image_report=None,
            remote_image_report=None,
            remote_image_skips=(),
            images_loaded=None,
            image_running=False,
            detail_scroll=0,
            detail_view=MessageSection.BODY,
            expanded_detail_sections=frozenset({MessageSection.BODY}),
            message_generation=next_state.message_generation + 1,
            evaluation_generation=next_state.evaluation_generation + 1,
            image_generation=next_state.image_generation + 1,
        )

    selectable_folders = {folder.name for folder in state.folders if folder.selectable}
    count_folders = tuple(folder for folder in folders if folder in selectable_folders)
    effects: list[Effect] = []
    if count_folders:
        effects.append(Effect("mail.folder_counts", count_folders, _token(next_state)))
    if state.selected_folder in folders:
        effects.append(
            Effect(
                "mail.refresh_messages",
                _message_page_request(state.selected_folder, state.page, state.server_search_query),
                _token(next_state),
            )
        )
    return Transition(next_state, tuple(effects))


def _rule_run_potential_touched_folders(payload: object, request: object) -> tuple[str, ...]:
    sources = tuple(getattr(request, "folders", ()))
    touched = list(sources)
    rules = payload.rules if isinstance(payload, RuleRunEffectRequest) else None
    rule_scope = getattr(request, "rule_scope", None)
    if rules is not None:
        for source in sources:
            for rule in rules.enabled_rules(source):
                if rule_scope is not None and rule.id != rule_scope:
                    continue
                if rule.action is RuleAction.MOVE and rule.destination:
                    touched.append(rule.destination)
    return tuple(dict.fromkeys(touched))


def reduce(state: WorkbenchState, action_id: str, value: object = None) -> Transition:
    if active_rule_job(state):
        confirmation = state.overlay if action_id == "confirm.yes" else None
        blocked_confirmation = isinstance(confirmation, ConfirmOverlay) and (
            confirmation.confirm_kind.startswith("system.") or confirmation.confirm_kind == "config.pull.apply"
        )
        if action_id in _SESSION_ACTIONS or action_id == "global.quit" or blocked_confirmation:
            return Transition(
                replace(state, status="A rule job is still running. Press 3 to open Jobs, then s to stop it.")
            )
    if state.folder_mutation_running or state.action_running or active_rule_job(state):
        if action_id in {"mail.folder.create", "mail.folder.rename", "mail.folder.delete", "mail.apply"}:
            return Transition(replace(state, status="A mailbox mutation or rule job is already running."))
        if action_id == "confirm.yes" and isinstance(state.overlay, ConfirmOverlay):
            if state.overlay.confirm_kind in {"mail.folder.delete", "mail.apply"}:
                return Transition(replace(state, status="A mailbox mutation or rule job is already running."))
    if state.folder_mutation_running or state.action_running:
        if action_id in _SESSION_ACTIONS or action_id == "global.quit":
            return Transition(replace(state, status="A mailbox mutation is still running."))
        if action_id == "confirm.yes" and isinstance(state.overlay, ConfirmOverlay):
            if state.overlay.confirm_kind in {
                "mail.folder.delete",
                "mail.apply",
                "jobs.rule-run.apply",
                "config.pull.apply",
            }:
                return Transition(replace(state, status="A mailbox mutation is still running."))
    if state.config_ledger_mutation_running:
        if action_id in _SESSION_ACTIONS or action_id == "global.quit":
            return Transition(replace(state, status="A Config Ledger mutation is still running."))
        if action_id == "confirm.yes" and isinstance(state.overlay, ConfirmOverlay):
            if state.overlay.confirm_kind in {"config.push.apply", "config.pull.apply"}:
                return Transition(replace(state, status="A Config Ledger mutation is still running."))
    if state.system_operation_running and action_id in {
        "mail.folder.create",
        "mail.folder.rename",
        "mail.folder.delete",
        "mail.apply",
        "mail.rule-run",
        "mail.preview-rules",
    }:
        return Transition(replace(state, status="A session operation is still running."))
    if action_id.startswith("folder-form."):
        return _reduce_folder_form(state, action_id, value)
    if action_id.startswith("rule-run-form."):
        return _reduce_rule_run_form(state, action_id)
    if action_id == "workspace.config-ledger":
        next_state = replace(
            state,
            workspace=Workspace.CONFIG_LEDGER,
            mode=UiMode.NORMAL,
            overlay=None,
            config_ledger_view="list",
            config_ledger_loading=state.connection_status == "CONNECTED",
            status=(
                "Loading Config Ledger…"
                if state.connection_status == "CONNECTED"
                else "Connect from System to browse Config Ledger."
            ),
        )
        effects = (
            (Effect("config.ledger.load", None, _token(next_state)),) if state.connection_status == "CONNECTED" else ()
        )
        return Transition(next_state, effects)
    if action_id == "workspace.system":
        return Transition(replace(state, workspace=Workspace.SYSTEM, mode=UiMode.NORMAL, overlay=None))
    if action_id == "workspace.jobs":
        next_state = replace(
            state,
            workspace=Workspace.JOBS,
            mode=UiMode.NORMAL,
            overlay=None,
            jobs_view="list",
            selected_progress_run_id=None,
            jobs_loading=True,
            status="Loading saved progress…",
        )
        return Transition(next_state, (Effect("jobs.progress.load", None, _token(next_state)),))
    if action_id in _WORKSPACES:
        return Transition(replace(state, workspace=_WORKSPACES[action_id], mode=UiMode.NORMAL, overlay=None))
    if action_id == "global.quit":
        return Transition(replace(state, quitting=True))
    if action_id == "global.help":
        return Transition(replace(state, mode=UiMode.HELP, overlay=None))
    if action_id == "global.palette":
        return Transition(replace(state, mode=UiMode.SEARCH, overlay=PaletteOverlay()))
    if action_id == "global.close":
        if (
            state.mode is UiMode.CONFIRM
            and isinstance(state.overlay, ConfirmOverlay)
            and state.overlay.confirm_kind == "editor.discard"
            and isinstance(state.overlay.payload, EditorOverlay)
        ):
            return Transition(replace(state, mode=UiMode.EDIT, overlay=state.overlay.payload, status=""))
        if (
            state.mode is UiMode.EDIT
            and isinstance(state.overlay, EditorOverlay)
            and state.overlay.multiline
            and state.overlay.dirty
        ):
            confirmation = ConfirmOverlay(
                "Discard unsaved changes?",
                ("The editor contains unsaved changes.",),
                "editor.discard",
                state.overlay,
            )
            return Transition(replace(state, mode=UiMode.CONFIRM, overlay=confirmation, status=""))
        if state.mode is not UiMode.NORMAL:
            return Transition(
                replace(
                    state,
                    mode=UiMode.NORMAL,
                    overlay=None,
                    config_ledger_pending_pull=None,
                    status="Cancelled.",
                )
            )
        if state.workspace is Workspace.MAIL and state.discovery_suggestion_return_state is not None:
            origin = state.discovery_suggestion_return_state
            return Transition(
                replace(
                    state,
                    workspace=origin.workspace,
                    mail_panel=origin.mail_panel,
                    message_generation=state.message_generation + 1,
                    evaluation_generation=state.evaluation_generation + 1,
                    image_generation=state.image_generation + 1,
                    evaluation_origins=origin.evaluation_origins,
                    evaluation_running=origin.evaluation_running,
                    evaluation_read_only=origin.evaluation_read_only,
                    image_report=origin.image_report,
                    remote_image_report=origin.remote_image_report,
                    images_loaded=origin.images_loaded,
                    remote_image_skips=origin.remote_image_skips,
                    image_running=origin.image_running,
                    highlighted_message=origin.highlighted_message,
                    opened_message=origin.opened_message,
                    opened_detail=origin.opened_detail,
                    detail_view=origin.detail_view,
                    expanded_detail_sections=origin.expanded_detail_sections,
                    detail_scroll=origin.detail_scroll,
                    evaluation_ref=origin.evaluation_ref,
                    evaluation=origin.evaluation,
                    discovery_suggestion_return_state=None,
                    status="Returned to Matcher suggestion.",
                )
            )
        if state.workspace is Workspace.RULES and state.rules_view == "suggestion-detail":
            return Transition(replace(state, rules_view="suggestions", rules_scroll=0))
        if state.workspace is Workspace.RULES and state.rules_view == "suggestions":
            return Transition(
                replace(
                    state,
                    rules_view="list",
                    rules_panel="list",
                    rules_scroll=0,
                    discovery_suggestion_rule_filter=None,
                    discovery_suggestion_index=0,
                    discovery_example_index=0,
                )
            )
        if state.workspace is Workspace.RULES and state.rules_view != "list":
            return Transition(
                replace(
                    state,
                    rules_view="list",
                    rules_panel="list",
                    rules_scroll=0,
                    learning_preview=None,
                    learning_preview_ref=None,
                    migration_preview=None,
                    rule_test_plan=None,
                )
            )
        if state.workspace is Workspace.JOBS and state.jobs_view != "list":
            return Transition(
                replace(
                    state,
                    jobs_view="list",
                    selected_progress_run_id=None,
                    progress_results=(),
                    progress_results_offset=0,
                    progress_results_total=0,
                    progress_errors=(),
                    progress_errors_offset=0,
                    progress_errors_total=0,
                    job_detail_loading=False,
                )
            )
        if state.workspace is Workspace.CONFIG_LEDGER and state.config_ledger_view != "list":
            return Transition(
                replace(
                    state,
                    config_ledger_view="list",
                    config_ledger_text="",
                    config_ledger_text_title="",
                    config_ledger_scroll=0,
                    config_ledger_pending_pull=None,
                )
            )
        if state.workspace is Workspace.SYSTEM and (state.system_doctor_rows or state.system_effective_config):
            return Transition(replace(state, system_doctor_rows=(), system_effective_config=""))
        return Transition(state)
    if state.workspace is Workspace.CONFIG_LEDGER and action_id.startswith("config."):
        return _reduce_config_system(state, action_id, value)
    if state.workspace is Workspace.SYSTEM and action_id.startswith("system."):
        return _reduce_config_system(state, action_id, value)
    if action_id == "system.connect":
        return _reduce_config_system(state, action_id, value)
    if state.workspace is Workspace.JOBS and action_id.startswith("jobs."):
        return _reduce_jobs(state, action_id, value)
    if state.workspace is Workspace.RULES and action_id.startswith("rules."):
        transition = _reduce_rules(state, action_id, value)
        if transition.state.rules_view != state.rules_view:
            transition = replace(
                transition,
                state=replace(transition.state, rules_panel="list", rules_scroll=0),
            )
        return transition
    if action_id in {"global.refresh", "mail.refresh"}:
        if state.workspace is Workspace.MAIL and state.connection_status == "CONNECTED":
            generation = state.folder_generation + 1
            next_state = replace(state, folder_generation=generation, status="Refreshing folders…")
            return Transition(next_state, (Effect("mail.list_folders", None, _token(next_state)),))
        return Transition(replace(state, status="Refresh is unavailable while disconnected."))
    if action_id == "panel.next":
        index = (_MAIL_PANELS.index(state.mail_panel) + 1) % len(_MAIL_PANELS)
        return Transition(replace(state, mail_panel=_MAIL_PANELS[index]))
    if action_id == "panel.previous":
        index = (_MAIL_PANELS.index(state.mail_panel) - 1) % len(_MAIL_PANELS)
        return Transition(replace(state, mail_panel=_MAIL_PANELS[index]))
    if action_id in {
        "list.next",
        "list.previous",
        "list.first",
        "list.last",
        "list.page-down",
        "list.page-up",
    }:
        return _move_list(state, action_id, value)
    if action_id == "mail.open":
        if state.mail_panel is MailPanel.FOLDERS:
            folder = _selected_folder(state)
            if folder is None:
                return Transition(replace(state, status="No selectable folder is highlighted."))
            return _load_page(state, replace(state.page, folder=folder.name, offset=0), server_search_query="")
        if state.mail_panel is MailPanel.MESSAGES:
            summary = _selected_message(state)
            if summary is None or state.page.uidvalidity is None or state.page.folder is None:
                return Transition(replace(state, status="No message is available to open."))
            ref = MessageRef(state.account_key, state.page.folder, state.page.uidvalidity, summary.uid)
            message_generation = state.message_generation + 1
            evaluation_generation = state.evaluation_generation + 1
            image_generation = state.image_generation + 1
            next_state = replace(
                state,
                mail_panel=MailPanel.DETAIL,
                message_generation=message_generation,
                evaluation_generation=evaluation_generation,
                image_generation=image_generation,
                evaluation_origins=(),
                evaluation_running=False,
                evaluation_read_only=False,
                image_report=None,
                remote_image_report=None,
                images_loaded=None,
                remote_image_skips=(),
                image_running=False,
                highlighted_message=ref,
                opened_message=ref,
                opened_detail=None,
                detail_view=MessageSection.BODY,
                expanded_detail_sections=frozenset({MessageSection.BODY}),
                detail_scroll=0,
                evaluation_ref=None,
                evaluation=None,
                status="Opening message…",
            )
            return Transition(next_state, (Effect("mail.get_message", ref, _token(next_state)),))
        return Transition(replace(state, mail_panel=MailPanel.MESSAGES))
    if action_id == "mail.filter":
        overlay = EditorOverlay("mail.filter", "Filter loaded messages", initial_value=state.message_filter)
        return Transition(replace(state, mode=UiMode.EDIT, overlay=overlay, status=""))
    if action_id == "mail.search":
        if state.connection_status != "CONNECTED" or not state.page.folder:
            return Transition(replace(state, status="Connect to IMAP and select a folder before searching."))
        overlay = EditorOverlay(
            "mail.search",
            "Search current mailbox",
            initial_value=state.server_search_query,
            field_label="IMAP TEXT query",
        )
        return Transition(replace(state, mode=UiMode.EDIT, overlay=overlay, status=""))
    if action_id.startswith("mail.detail."):
        return _change_detail(state, action_id, value)
    if action_id == "mail.page.previous":
        if not state.page.has_previous:
            return Transition(replace(state, status="There is no previous server page."))
        return _load_page(state, replace(state.page, offset=max(0, state.page.offset - state.page.limit)))
    if action_id == "mail.page.next":
        if not state.page.has_next:
            return Transition(replace(state, status="There is no next server page."))
        return _load_page(state, replace(state.page, offset=state.page.offset + state.page.limit))
    if action_id == "mail.sort":
        return Transition(
            replace(
                state,
                mode=UiMode.MENU,
                overlay=MenuOverlay("sort", "Sort order", ("newest", "oldest")),
            )
        )
    if action_id == "mail.page-size":
        return Transition(
            replace(
                state,
                mode=UiMode.MENU,
                overlay=MenuOverlay("page-size", "Messages per page", ("25", "50", "100")),
            )
        )
    if action_id == "mail.folder.create":
        if not _can_mutate_folders(state):
            return Transition(replace(state, status="Folder management requires a connected IMAP session."))
        selected_folder = _selected_folder(state)
        overlay = create_folder_overlay(state.folders, selected_folder.name if selected_folder else None)
        return Transition(replace(state, mode=UiMode.FORM, overlay=overlay, status=""))
    if action_id == "mail.folder.rename":
        folder = _selected_folder(state)
        if folder is None or not _can_mutate_folders(state):
            return Transition(replace(state, status="Select a folder in a connected session to rename it."))
        if folder.name.casefold() == "inbox":
            return Transition(replace(state, status="INBOX cannot be renamed."))
        overlay = rename_folder_overlay(state.folders, folder)
        return Transition(replace(state, mode=UiMode.FORM, overlay=overlay, status=""))
    if action_id == "mail.folder.delete":
        folder = _selected_folder(state)
        if folder is None or not _can_mutate_folders(state):
            return Transition(replace(state, status="Select a folder in a connected session to delete it."))
        if folder.name.casefold() == "inbox":
            return Transition(replace(state, status="INBOX cannot be deleted."))
        overlay = ConfirmOverlay(
            "Delete empty folder",
            (f"Folder: {folder.name}", "The server will verify emptiness and child folders."),
            "mail.folder.delete",
            FolderDeleteRequest(folder.name),
            destructive=True,
        )
        return Transition(replace(state, mode=UiMode.CONFIRM, overlay=overlay))
    if action_id == "editor.submit":
        if state.workspace in {Workspace.CONFIG_LEDGER, Workspace.SYSTEM} or (
            isinstance(state.overlay, EditorOverlay) and state.overlay.kind == "system.connect"
        ):
            return _reduce_config_system(state, action_id, value)
        return _submit_editor(state, value)
    if action_id == "overlay.next":
        if isinstance(state.overlay, MenuOverlay):
            index = min(state.overlay.selected_index + 1, len(state.overlay.choices) - 1)
            return Transition(replace(state, overlay=replace(state.overlay, selected_index=index)))
        return Transition(state)
    if action_id == "overlay.previous":
        if isinstance(state.overlay, MenuOverlay):
            index = max(state.overlay.selected_index - 1, 0)
            return Transition(replace(state, overlay=replace(state.overlay, selected_index=index)))
        return Transition(state)
    if action_id == "overlay.select":
        return _select_menu(state)
    if action_id in {"confirm.no", "editor.cancel"}:
        overlay = state.overlay
        if (
            isinstance(overlay, ConfirmOverlay)
            and overlay.confirm_kind == "editor.discard"
            and isinstance(overlay.payload, EditorOverlay)
        ):
            return Transition(replace(state, mode=UiMode.EDIT, overlay=overlay.payload, status=""))
        status = (
            "Remote image analysis cancelled; no remote request was made."
            if isinstance(overlay, ConfirmOverlay) and overlay.confirm_kind == "mail.images.remote"
            else "Cancelled."
        )
        clear_pending_run = isinstance(overlay, ConfirmOverlay) and overlay.confirm_kind == "jobs.rule-run.apply"
        return Transition(
            replace(
                state,
                mode=UiMode.NORMAL,
                overlay=None,
                status=status,
                pending_rule_run=None if clear_pending_run else state.pending_rule_run,
                pending_rule_run_id=None if clear_pending_run else state.pending_rule_run_id,
                config_ledger_pending_pull=(
                    None
                    if isinstance(overlay, ConfirmOverlay) and overlay.confirm_kind == "config.pull.apply"
                    else state.config_ledger_pending_pull
                ),
            )
        )
    if action_id == "confirm.authorize-delete":
        if not isinstance(state.overlay, ConfirmOverlay):
            return Transition(state)
        overlay = state.overlay
        if overlay.confirm_kind == "mail.apply":
            request = overlay.payload
            if not isinstance(request, ApplyRequest) or request.plan.action.value != "delete":
                return Transition(state)
        elif overlay.confirm_kind == "rules.migration.apply" and _migration_has_delete(overlay.payload):
            pass
        elif overlay.confirm_kind == "jobs.rule-run.apply" and overlay.destructive:
            pass
        else:
            return Transition(state)
        authorized = not overlay.delete_authorized
        overlay = replace(overlay, delete_authorized=authorized)
        status = "DELETE authorized for this confirmation." if authorized else "DELETE authorization removed."
        return Transition(replace(state, overlay=overlay, status=status))
    if action_id == "confirm.yes":
        if not isinstance(state.overlay, ConfirmOverlay):
            return Transition(state)
        overlay = state.overlay
        if overlay.confirm_kind == "editor.discard":
            return Transition(replace(state, mode=UiMode.NORMAL, overlay=None, status="Editor changes discarded."))
        if overlay.confirm_kind.startswith(("config.", "system.")):
            return _confirm_config_system(state, overlay)
        if overlay.confirm_kind == "jobs.rule-run.apply":
            payload = overlay.payload
            if not isinstance(payload, RuleRunEffectRequest):
                return Transition(
                    replace(state, mode=UiMode.NORMAL, overlay=None, status="Rule run request is invalid.")
                )
            if overlay.destructive and not overlay.delete_authorized:
                return Transition(
                    replace(
                        state,
                        status="Authorize configured DELETE actions with d before confirming with y.",
                    )
                )
            if payload.request_id != state.pending_rule_run_id:
                return Transition(
                    replace(
                        state,
                        mode=UiMode.NORMAL,
                        overlay=None,
                        pending_rule_run=None,
                        pending_rule_run_id=None,
                        status="The rule run request changed; start preflight again.",
                    )
                )
            request = replace(payload.request, allow_delete=overlay.delete_authorized)
            return _start_rule_job(state, replace(payload, request=request))
        if overlay.confirm_kind == "jobs.progress.reset":
            folder, _run_count = overlay.payload
            next_state = replace(
                state,
                mode=UiMode.NORMAL,
                overlay=None,
                jobs_loading=True,
                status=f"Resetting progress for {folder}…",
            )
            return Transition(next_state, (Effect("jobs.progress.reset", folder, _token(next_state)),))
        if overlay.confirm_kind == "mail.folder.delete":
            next_state = replace(
                state, mode=UiMode.NORMAL, overlay=None, folder_mutation_running=True, status="Deleting folder…"
            )
            return Transition(next_state, (Effect("mail.delete_folder", overlay.payload, _token(next_state)),))
        if overlay.confirm_kind == "rules.mutate":
            if not isinstance(overlay.payload, RuleMutationRequest):
                return Transition(
                    replace(state, mode=UiMode.NORMAL, overlay=None, status="Rules change request is invalid.")
                )
            return _start_rule_mutation(state, overlay.payload, "Applying the confirmed rules change…")
        if overlay.confirm_kind == "rules.migration.apply":
            if state.rule_operation_running:
                return Transition(replace(state, status="A rules operation is already running."))
            if _migration_has_delete(overlay.payload) and not overlay.delete_authorized:
                return Transition(replace(state, status="Authorize DELETE with d before confirming migration with y."))
            request = RuleMigrationApplyRequest(overlay.payload, allow_delete=overlay.delete_authorized)
            next_state = replace(
                state,
                mode=UiMode.NORMAL,
                overlay=None,
                rule_operation_running=True,
                status="Applying the verified migration preview…",
            )
            return Transition(next_state, (Effect("rules.migration.apply", request, _token(next_state)),))
        if overlay.confirm_kind == "mail.apply":
            request = overlay.payload
            if not isinstance(request, ApplyRequest):
                return Transition(replace(state, mode=UiMode.NORMAL, overlay=None, status="Apply request is invalid."))
            if request.plan.action.value == "delete" and not overlay.delete_authorized:
                return Transition(replace(state, status="Authorize hard DELETE with d before confirming with y."))
            if (
                state.opened_message != request.ref
                or state.evaluation_ref != request.ref
                or state.evaluation != request.plan
            ):
                return Transition(
                    replace(
                        state,
                        mode=UiMode.NORMAL,
                        overlay=None,
                        status="The opened message or evaluation changed. No action was sent; evaluate again.",
                    )
                )
            if state.action_running:
                return Transition(replace(state, status="A message action is already running."))
            request = replace(request, allow_delete=overlay.delete_authorized)
            next_state = replace(
                state,
                mode=UiMode.NORMAL,
                overlay=None,
                action_running=True,
                status=f"Applying {request.plan.action.value.upper()} to {request.ref.folder} UID {request.ref.uid}…",
            )
            return Transition(next_state, (Effect("mail.apply", request, _token(next_state)),))
        if overlay.confirm_kind == "mail.images.remote":
            request = overlay.payload
            if not isinstance(request, ImageAnalysisRequest) or not request.remote:
                return Transition(
                    replace(state, mode=UiMode.NORMAL, overlay=None, status="Remote image request is invalid.")
                )
            if state.opened_message != request.ref or state.opened_detail != request.detail:
                return Transition(
                    replace(
                        state,
                        mode=UiMode.NORMAL,
                        overlay=None,
                        status="The opened message changed. No remote image request was made.",
                    )
                )
            if state.image_running:
                return Transition(replace(state, status="Image analysis is already running."))
            image_generation = state.image_generation + 1
            next_state = replace(
                state,
                mode=UiMode.NORMAL,
                overlay=None,
                mail_panel=MailPanel.DETAIL,
                detail_view=MessageSection.IMAGES,
                expanded_detail_sections=state.expanded_detail_sections | {MessageSection.IMAGES},
                detail_scroll=0,
                image_generation=image_generation,
                image_running=True,
                remote_image_report=None,
                images_loaded=None,
                remote_image_skips=(),
                status="Loading remote images after explicit confirmation…",
            )
            return Transition(
                next_state,
                (Effect("mail.analyze_remote_images", request, _token(next_state)),),
            )
        return Transition(replace(state, mode=UiMode.NORMAL, overlay=None))
    if action_id == "palette.next":
        if isinstance(state.overlay, PaletteOverlay):
            index = state.overlay.selected_index + 1
            return Transition(replace(state, overlay=replace(state.overlay, selected_index=index)))
        return Transition(state)
    if action_id == "palette.previous":
        if isinstance(state.overlay, PaletteOverlay):
            index = max(0, state.overlay.selected_index - 1)
            return Transition(replace(state, overlay=replace(state.overlay, selected_index=index)))
        return Transition(state)
    if action_id == "mail.evaluate":
        if state.connection_status != "CONNECTED":
            return Transition(replace(state, status="Connect to IMAP before evaluating rules."))
        if not _opened_detail_matches(state):
            return Transition(replace(state, status="Open an available message before evaluating rules."))
        if state.evaluation_running or state.action_running:
            return Transition(replace(state, status="A message evaluation or action is already running."))
        ref = state.opened_message
        detail = state.opened_detail
        assert ref is not None and detail is not None
        evaluation_generation = state.evaluation_generation + 1
        next_state = replace(
            state,
            mode=UiMode.NORMAL,
            overlay=None,
            mail_panel=MailPanel.DETAIL,
            detail_view=MessageSection.DECISION,
            expanded_detail_sections=state.expanded_detail_sections | {MessageSection.DECISION},
            detail_scroll=0,
            evaluation_generation=evaluation_generation,
            evaluation_ref=None,
            evaluation=None,
            evaluation_origins=(),
            evaluation_read_only=False,
            evaluation_running=True,
            status=f"Evaluating rules for {ref.folder} UID {ref.uid}…",
        )
        request = EvaluationRequest(ref, detail)
        return Transition(next_state, (Effect("mail.evaluate", request, _token(next_state)),))
    if action_id == "mail.explain":
        if state.evaluation is None or state.evaluation_ref != state.opened_message:
            return Transition(
                replace(
                    state,
                    mail_panel=MailPanel.DETAIL,
                    detail_view=MessageSection.DECISION,
                    expanded_detail_sections=state.expanded_detail_sections | {MessageSection.DECISION},
                    status="No rule evaluation yet. Press c to evaluate this message.",
                )
            )
        return Transition(
            replace(
                state,
                mail_panel=MailPanel.DETAIL,
                detail_view=MessageSection.DECISION,
                expanded_detail_sections=state.expanded_detail_sections | {MessageSection.DECISION},
                detail_scroll=0,
                status="Showing the existing evaluation. No new analysis was run.",
            )
        )
    if action_id == "mail.apply":
        reason = apply_unavailable_reason(state)
        if reason is not None:
            return Transition(replace(state, status=reason))
        plan = state.evaluation
        ref = state.evaluation_ref
        assert isinstance(plan, RoutingPlan) and ref is not None
        request = ApplyRequest(ref, plan, ref.uidvalidity)
        lines = (
            f"Folder: {ref.folder}",
            f"UIDVALIDITY: {ref.uidvalidity}",
            f"Exact UID: {ref.uid}",
            f"Configured action: {plan.configured_action.value if plan.configured_action else 'none'}",
            f"Destination: {plan.destination or 'none'}",
            "The backend will revalidate the rules and exact message before acting.",
        )
        if plan.action.value == "delete":
            lines += ("Hard DELETE requires separate authorization with d, then confirmation with y.",)
        overlay = ConfirmOverlay(
            "Confirm rule action",
            lines,
            "mail.apply",
            request,
            destructive=plan.action.value == "delete",
        )
        return Transition(replace(state, mode=UiMode.CONFIRM, overlay=overlay, status=""))
    if action_id == "mail.images.embedded":
        if not _opened_detail_matches(state):
            return Transition(replace(state, status="Open an available message before analyzing images."))
        if state.image_running:
            return Transition(replace(state, status="Image analysis is already running."))
        ref = state.opened_message
        detail = state.opened_detail
        assert ref is not None and detail is not None and detail.item.message is not None
        if not detail.item.message.images:
            return Transition(
                replace(
                    state,
                    mail_panel=MailPanel.DETAIL,
                    detail_view=MessageSection.IMAGES,
                    expanded_detail_sections=state.expanded_detail_sections | {MessageSection.IMAGES},
                    status="No embedded images to analyze.",
                )
            )
        image_generation = state.image_generation + 1
        next_state = replace(
            state,
            mail_panel=MailPanel.DETAIL,
            detail_view=MessageSection.IMAGES,
            expanded_detail_sections=state.expanded_detail_sections | {MessageSection.IMAGES},
            detail_scroll=0,
            image_generation=image_generation,
            image_report=None,
            image_running=True,
            status="Analyzing embedded images…",
        )
        request = ImageAnalysisRequest(ref, detail)
        return Transition(next_state, (Effect("mail.analyze_images", request, _token(next_state)),))
    if action_id == "mail.images.remote":
        if not _opened_detail_matches(state):
            return Transition(replace(state, status="Open an available message before reviewing remote images."))
        if state.image_running:
            return Transition(replace(state, status="Image analysis is already running."))
        ref = state.opened_message
        detail = state.opened_detail
        assert ref is not None and detail is not None and detail.item.message is not None
        remote_images = detail.item.message.remote_images
        if not remote_images:
            return Transition(replace(state, status="The opened message has no remote image references."))
        hosts = tuple(dict.fromkeys(image.host for image in remote_images))
        host_line = ", ".join(hosts[:5])
        if len(hosts) > 5:
            host_line += ", …"
        request = ImageAnalysisRequest(ref, detail, remote=True)
        overlay = ConfirmOverlay(
            "Review remote images",
            (
                f"Message: {ref.folder} UID {ref.uid}",
                f"Remote image references: {len(remote_images)}",
                f"Hosts: {host_line}",
                "Fetching may reveal that this message was opened.",
                "Only bounded HTTPS image responses are accepted. No cookies or credentials are sent.",
                "Fetched images are analyzed for information only; they never trigger a mail action.",
            ),
            "mail.images.remote",
            request,
        )
        return Transition(replace(state, mode=UiMode.CONFIRM, overlay=overlay, status=""))
    if action_id == "mail.learn":
        return _open_learning_target(state)
    if action_id == "mail.preview-rules":
        folder = _selected_folder(state)
        if folder is None:
            return Transition(replace(state, status="Select a mailbox folder before starting a rule run."))
        from ..application.rule_run import RuleRunRequest

        return _begin_rule_run(state, RuleRunRequest(folders=(folder.name,), limit=10))
    if action_id == "mail.rule-run":
        folder = _selected_folder(state)
        if folder is None:
            return Transition(replace(state, status="Select a mailbox folder before configuring a rule run."))
        available_folders = tuple(
            item.name for item in state.folders if item.selectable and item.name != state.config_store_folder
        )
        folder_index = available_folders.index(folder.name) if folder.name in available_folders else 0
        selected = (folder.name,) if folder.name in available_folders else ()
        available_rules = tuple(rule.id for rule in state.routing_rules.rules if rule.enabled)
        draft = RuleRunDraft(folders=selected, folder_index=folder_index)
        request = _rule_run_history_request(state, draft)
        overlay = RuleRunOverlay(
            draft,
            available_folders,
            available_rules,
            history_request=request,
            history_loading=request is not None,
        )
        effects = (Effect("jobs.rule-run.history", request, _token(state)),) if request is not None else ()
        return Transition(replace(state, mode=UiMode.FORM, overlay=overlay, status=""), effects)
    return Transition(state)


def _reduce_rule_run_form(state: WorkbenchState, action_id: str) -> Transition:
    overlay = state.overlay
    if state.mode is not UiMode.FORM or not isinstance(overlay, RuleRunOverlay):
        return Transition(state)
    draft = overlay.draft
    if action_id == "rule-run-form.cancel":
        return Transition(replace(state, mode=UiMode.NORMAL, overlay=None, status="Cancelled."))
    if action_id == "rule-run-form.close-folders":
        draft = replace(draft, folder_picker_open=False)
    elif action_id == "rule-run-form.open-folders":
        draft = replace(draft, folder_picker_open=True)
    elif action_id == "rule-run-form.accept-folders":
        draft = replace(draft, folder_picker_open=False)
    elif action_id == "rule-run-form.next-field":
        draft = draft.move_folder(1, overlay.available_folders) if draft.folder_picker_open else draft.move_field(1)
    elif action_id == "rule-run-form.previous-field":
        draft = draft.move_folder(-1, overlay.available_folders) if draft.folder_picker_open else draft.move_field(-1)
    elif action_id == "rule-run-form.next-value":
        if not draft.folder_picker_open:
            draft = draft.cycle_value(1, rule_ids=overlay.available_rules)
    elif action_id == "rule-run-form.previous-value":
        if not draft.folder_picker_open:
            draft = draft.cycle_value(-1, rule_ids=overlay.available_rules)
    elif action_id == "rule-run-form.toggle":
        if draft.folder_picker_open:
            draft = draft.toggle_selected_folder(overlay.available_folders)
        elif draft.field_index == 0:
            draft = draft.toggle_folder_picker()
        elif draft.field_index in {1, 5}:
            draft = draft.cycle_value(1, rule_ids=overlay.available_rules)
    elif action_id == "rule-run-form.first":
        draft = replace(draft, folder_index=0) if draft.folder_picker_open else replace(draft, field_index=0)
    elif action_id == "rule-run-form.last":
        draft = (
            replace(draft, folder_index=max(len(overlay.available_folders) - 1, 0))
            if draft.folder_picker_open
            else replace(draft, field_index=len(RULE_RUN_FIELDS) - 1)
        )
    elif action_id == "rule-run-form.submit":
        if not draft.folders:
            return Transition(replace(state, status="Select at least one source folder before starting the run."))
        return _begin_rule_run(state, draft.to_request())
    else:
        return Transition(state)
    request = _rule_run_history_request(state, draft)
    effects = ()
    if request != overlay.history_request:
        overlay = replace(
            overlay,
            history_request=request,
            history_summary=None,
            history_loading=request is not None,
        )
        if request is not None:
            effects = (Effect("jobs.rule-run.history", request, _token(state)),)
    return Transition(replace(state, overlay=replace(overlay, draft=draft), status=""), effects)


def _reduce_folder_form(state: WorkbenchState, action_id: str, value: object = None) -> Transition:
    overlay = state.overlay
    if state.mode is not UiMode.FORM or not isinstance(overlay, (FolderCreateOverlay, FolderRenameOverlay)):
        return Transition(state)
    if action_id == "folder-form.cancel":
        return Transition(replace(state, mode=UiMode.NORMAL, overlay=None, status="Cancelled."))
    if action_id == "folder-form.name-changed":
        if isinstance(overlay, FolderCreateOverlay):
            draft = replace(overlay.draft, leaf=str(value))
            overlay = replace(overlay, draft=draft)
        else:
            draft = replace(overlay.draft, new_leaf=str(value))
            overlay = replace(overlay, draft=draft)
        return Transition(replace(state, overlay=overlay, status=""))
    if action_id == "folder-form.submit":
        try:
            request = folder_form_request(overlay)
        except UnsafeMailboxOperation as exc:
            return Transition(replace(state, status=str(exc)))
        kind = "mail.create_folder" if isinstance(request, FolderCreateRequest) else "mail.rename_folder"
        next_state = replace(
            state,
            mode=UiMode.NORMAL,
            overlay=None,
            folder_mutation_running=True,
            status="Saving folder change…",
        )
        return Transition(next_state, (Effect(kind, request, _token(state)),))
    if not isinstance(overlay, FolderCreateOverlay):
        return Transition(state)
    draft = overlay.draft
    if action_id == "folder-form.next-field":
        draft = draft.move_field(1)
    elif action_id == "folder-form.previous-field":
        draft = draft.move_field(-1)
    elif action_id == "folder-form.first-field":
        draft = replace(draft, field_index=0)
    elif action_id == "folder-form.last-field":
        draft = replace(draft, field_index=1)
    elif action_id == "folder-form.next-parent":
        draft = draft.move_parent(1, overlay.parents)
    elif action_id == "folder-form.previous-parent":
        draft = draft.move_parent(-1, overlay.parents)
    else:
        return Transition(state)
    return Transition(replace(state, overlay=replace(overlay, draft=draft), status=""))


def _opened_detail_matches(state: WorkbenchState) -> bool:
    ref = state.opened_message
    detail = state.opened_detail
    return (
        ref is not None
        and detail is not None
        and detail.item.message is not None
        and detail.folder == ref.folder
        and detail.uidvalidity == ref.uidvalidity
        and detail.item.uid == ref.uid
    )


def _move_list(state: WorkbenchState, action_id: str, value: object = None) -> Transition:
    if state.workspace is not Workspace.MAIL:
        return Transition(state)
    if state.mail_panel is MailPanel.FOLDERS:
        selectable = [index for index, folder in enumerate(state.folders) if folder.selectable]
        if not selectable:
            return Transition(state)
        current = state.folder_index
        if action_id in {"list.first", "list.last"}:
            index = selectable[0] if action_id == "list.first" else selectable[-1]
        elif action_id == "list.next":
            index = next((candidate for candidate in selectable if candidate > current), current)
        elif action_id == "list.page-down":
            target = current + max(int(value or 1), 1)
            index = next((candidate for candidate in selectable if candidate >= target), selectable[-1])
        elif action_id == "list.page-up":
            target = current - max(int(value or 1), 1)
            index = next((candidate for candidate in reversed(selectable) if candidate <= target), selectable[0])
        else:
            index = next((candidate for candidate in reversed(selectable) if candidate < current), current)
        return Transition(replace(state, folder_index=index))
    if state.mail_panel is MailPanel.MESSAGES:
        rows = visible_messages(state)
        count = len(rows)
        if count == 0:
            return Transition(state)
        index = state.message_index
        viewport = Viewport(
            cursor=state.message_index,
            start=0,
            height=max(int(value or 1), 1),
            total=count,
        )
        if action_id == "list.next":
            viewport = viewport.move(1)
        elif action_id == "list.previous":
            viewport = viewport.move(-1)
        elif action_id == "list.page-down":
            viewport = viewport.page(1)
        elif action_id == "list.page-up":
            viewport = viewport.page(-1)
        elif action_id == "list.first":
            viewport = viewport.first()
        else:
            viewport = viewport.last()
        index = viewport.cursor
        selected = rows[index]
        highlighted = (
            MessageRef(state.account_key, state.page.folder, state.page.uidvalidity, selected.uid)
            if state.page.folder is not None and state.page.uidvalidity is not None
            else None
        )
        return Transition(replace(state, message_index=index, highlighted_message=highlighted))
    return Transition(state)


def _focus_detail_section(state: WorkbenchState, section: MessageSection) -> WorkbenchState:
    return replace(
        state,
        detail_view=section,
        expanded_detail_sections=state.expanded_detail_sections | {section},
        detail_scroll=0,
    )


def _change_detail(state: WorkbenchState, action_id: str, value: object) -> Transition:
    section = MessageSection(state.detail_view)
    if action_id == "mail.detail.toggle":
        expanded = state.expanded_detail_sections
        if section in expanded:
            expanded = expanded - {section}
        else:
            expanded = expanded | {section}
        return Transition(replace(state, expanded_detail_sections=expanded, detail_scroll=0))
    if action_id in {"mail.detail.section.next", "mail.detail.section.previous"}:
        sections = tuple(MessageSection)
        index = sections.index(section)
        delta = 1 if action_id == "mail.detail.section.next" else -1
        index = min(max(index + delta, 0), len(sections) - 1)
        return Transition(replace(state, detail_view=sections[index], detail_scroll=0))
    if action_id in {
        "mail.detail.body",
        "mail.detail.decision",
        "mail.detail.images",
        "mail.detail.headers",
        "mail.detail.mime",
    }:
        section = MessageSection(action_id.removeprefix("mail.detail."))
        return Transition(_focus_detail_section(state, section))
    amount = max(int(value or 1), 1)
    viewport = Viewport(
        cursor=state.detail_scroll,
        start=0,
        height=amount,
        total=_detail_last_line(state) + 1,
    )
    if action_id == "mail.detail.top":
        viewport = viewport.first()
    elif action_id == "mail.detail.bottom":
        viewport = viewport.last()
    elif action_id == "mail.detail.scroll-down":
        viewport = viewport.move(1)
    elif action_id == "mail.detail.scroll-up":
        viewport = viewport.move(-1)
    elif action_id == "mail.detail.page-down":
        viewport = viewport.page(1)
    elif action_id == "mail.detail.page-up":
        viewport = viewport.page(-1)
    return Transition(replace(state, detail_scroll=viewport.cursor))


def _detail_last_line(state: WorkbenchState) -> int:
    if state.opened_detail is None or state.opened_detail.item.message is None:
        return 0
    message = state.opened_detail.item.message
    section = MessageSection(state.detail_view)
    if section is MessageSection.BODY:
        return max(0, len(message.body.splitlines()) + 1)
    if section is MessageSection.IMAGES:
        return len(message.images) + len(message.remote_images) + 4
    if section is MessageSection.HEADERS:
        return 24
    if section is MessageSection.MIME:
        return len(message.mime_structure) + 1
    return 12


def _selected_folder(state: WorkbenchState) -> FolderInfo | None:
    if not 0 <= state.folder_index < len(state.folders):
        return None
    folder = state.folders[state.folder_index]
    return folder if folder.selectable else None


def _selected_message(state: WorkbenchState):
    rows = visible_messages(state)
    if not 0 <= state.message_index < len(rows):
        return None
    return rows[state.message_index]


def _can_mutate_folders(state: WorkbenchState) -> bool:
    return state.connection_status == "CONNECTED"


def _selected_jobs_item(state: WorkbenchState) -> object | None:
    if state.selected_progress_run_id:
        return next(
            (run for run in state.progress_runs if getattr(run, "id", None) == state.selected_progress_run_id),
            None,
        )
    return selected_job_item(state)


def _load_progress(state: WorkbenchState) -> Transition:
    request_id = uuid4().hex
    next_state = replace(
        state,
        jobs_loading=True,
        progress_load_id=request_id,
        status="Loading saved progress…",
    )
    return Transition(next_state, (Effect("jobs.progress.load", request_id, _token(next_state)),))


def _begin_rule_run(state: WorkbenchState, request: object) -> Transition:
    if state.connection_status != "CONNECTED":
        return Transition(replace(state, status="Connect to IMAP before starting a rule run."))
    if state.rule_run_preflight_running:
        return Transition(replace(state, status="A rule run preflight is already running."))
    if any(job.status in {"running", "stop-requested"} for job in state.jobs):
        return Transition(replace(state, status="Stop or wait for the active rule run before starting another."))
    folders = tuple(getattr(request, "folders", ()))
    selectable = {
        folder.name for folder in state.folders if folder.selectable and folder.name != state.config_store_folder
    }
    if not folders or any(folder not in selectable for folder in folders):
        return Transition(replace(state, status="Choose only selectable mailbox folders, excluding Config Ledger."))
    payload = RuleRunEffectRequest(uuid4().hex, request, state.routing_rules)
    next_state = replace(
        state,
        rule_run_preflight_running=True,
        pending_rule_run=payload,
        pending_rule_run_id=payload.request_id,
        status="Checking rule-run scope and read-only mailbox preflight…",
    )
    return Transition(next_state, (Effect("jobs.rule-run.preflight", payload, _token(next_state)),))


def _rule_run_history_request(
    state: WorkbenchState,
    draft: RuleRunDraft,
) -> RuleRunHistoryRequest | None:
    if not draft.folders:
        return None
    return RuleRunHistoryRequest(
        folders=draft.folders,
        rule_scope=draft.rule_scope,
        current_rules_fingerprint=rules_content_fingerprint(state.routing_rules),
    )


def _start_rule_job(state: WorkbenchState, payload: RuleRunEffectRequest) -> Transition:
    if (
        state.folder_mutation_running
        or state.action_running
        or state.system_operation_running
        or state.config_ledger_mutation_running
    ):
        return Transition(replace(state, status="A conflicting operation is still running."))
    job_id = uuid4().hex
    created_at = timestamp_now()
    job = JobState(
        id=job_id,
        request=payload.request,
        created_at=created_at,
        updated_at=created_at,
    )
    job_payload = replace(payload, job_id=job_id, cancel_event=job.cancel_event)
    next_state = replace(
        state,
        workspace=Workspace.JOBS,
        mode=UiMode.NORMAL,
        overlay=None,
        jobs=(*state.jobs, job),
        jobs_view="detail",
        job_scroll=0,
        job_follow_tail=True,
        job_new_rows_while_paused=0,
        job_index=0,
        selected_progress_run_id=None,
        progress_results=(),
        progress_results_offset=0,
        progress_results_total=0,
        progress_errors=(),
        progress_errors_offset=0,
        progress_errors_total=0,
        job_detail_loading=False,
        rule_run_preflight_running=False,
        pending_rule_run=None,
        pending_rule_run_id=None,
        status=("Applying rules" if getattr(payload.request, "apply", False) else "Previewing rules")
        + f" across {len(getattr(payload.request, 'folders', ()))} folder(s)…",
    )
    return Transition(next_state, (Effect("jobs.rule-run.execute", job_payload, _token(next_state)),))


def _reduce_config_system(state: WorkbenchState, action_id: str, value: object) -> Transition:
    if (
        state.workspace is Workspace.CONFIG_LEDGER
        and action_id != "system.connect"
        and not (
            action_id == "editor.submit"
            and isinstance(state.overlay, EditorOverlay)
            and state.overlay.kind == "system.connect"
        )
    ):
        if action_id in {"config.next", "config.previous"}:
            direction = 1 if action_id == "config.next" else -1
            if state.config_ledger_view == "text":
                maximum = max(len(state.config_ledger_text.splitlines()) - 30, 0)
                return Transition(
                    replace(
                        state,
                        config_ledger_scroll=min(
                            max(state.config_ledger_scroll + direction * 10, 0),
                            maximum,
                        ),
                    )
                )
            if state.config_ledger_view == "versions":
                maximum = max(len(state.config_ledger_versions) - 1, 0)
                index = min(max(state.config_ledger_version_index + direction, 0), maximum)
                version = state.config_ledger_versions[index].meta.version_id if state.config_ledger_versions else None
                return Transition(
                    replace(
                        state,
                        config_ledger_version_index=index,
                        config_ledger_selected_version=version,
                    )
                )
            maximum = max(len(state.config_ledger_tools) - 1, 0)
            index = min(max(state.config_ledger_tool_index + direction, 0), maximum)
            return Transition(replace(state, config_ledger_tool_index=index))
        if action_id == "config.enter":
            if state.config_ledger_view == "versions":
                if not state.config_ledger_versions:
                    return Transition(replace(state, status="No versions are available for this tool."))
                record = state.config_ledger_versions[state.config_ledger_version_index]
                return _config_text(state, record.meta.tool, record.meta.version_id, "view")
            tool = _selected_config_tool(state)
            if tool is not None:
                return _config_text(state, tool, None, "view")
            return Transition(replace(state, status="Select a Config Ledger tool first."))
        if action_id == "config.versions":
            tool = _selected_config_tool(state)
            if tool is None:
                return Transition(replace(state, status="Select a Config Ledger tool first."))
            next_state = replace(
                state,
                config_ledger_selected_tool=tool,
                config_ledger_loading=True,
                status=f"Loading versions for {tool}…",
            )
            return Transition(next_state, (Effect("config.ledger.versions", tool, _token(next_state)),))
        if action_id in {"config.cat", "config.diff"}:
            tool = _selected_config_tool(state)
            if tool is None:
                return Transition(replace(state, status="Select a Config Ledger tool first."))
            version = state.config_ledger_selected_version if state.config_ledger_view == "versions" else None
            return _config_text(state, tool, version, "view" if action_id == "config.cat" else "diff")
        if action_id == "config.push":
            if state.connection_status != "CONNECTED":
                return Transition(replace(state, status="Connect from System before pushing to Config Ledger."))
            if state.config_ledger_mutation_running:
                return Transition(replace(state, status="A Config Ledger mutation is already running."))
            from .config_ledger_editor import push_editor_text

            overlay = EditorOverlay(
                "config.push",
                "Push Config Ledger snapshot",
                push_editor_text(_selected_config_tool(state)),
                multiline=True,
            )
            return Transition(
                replace(
                    state,
                    mode=UiMode.EDIT,
                    overlay=overlay,
                    status="Review the file path and acknowledgements before pushing.",
                )
            )
        if action_id == "config.pull":
            if state.connection_status != "CONNECTED":
                return Transition(replace(state, status="Connect from System before pulling from Config Ledger."))
            if state.config_ledger_mutation_running:
                return Transition(replace(state, status="A Config Ledger mutation is already running."))
            tool = _selected_config_tool(state) or ""
            version = state.config_ledger_selected_version if state.config_ledger_view == "versions" else None
            from .config_ledger_editor import pull_editor_text

            overlay = EditorOverlay(
                "config.pull",
                "Preview Config Ledger pull",
                pull_editor_text(tool, version),
                multiline=True,
            )
            return Transition(
                replace(
                    state,
                    mode=UiMode.EDIT,
                    overlay=overlay,
                    status="Preview before writing any local file.",
                )
            )
        if action_id in {"config.refresh", "config.ledger.load"}:
            if state.connection_status != "CONNECTED":
                return Transition(replace(state, status="Connect from System to browse Config Ledger."))
            next_state = replace(state, config_ledger_loading=True, status="Loading Config Ledger…")
            return Transition(next_state, (Effect("config.ledger.load", None, _token(next_state)),))
        if action_id == "editor.submit" and isinstance(state.overlay, EditorOverlay):
            from .config_ledger_editor import parse_pull_editor, parse_push_editor

            try:
                if state.overlay.kind == "config.push":
                    request = parse_push_editor(str(value or ""))
                    store_folder = state.config_store_folder or "(not configured)"
                    note = (
                        "Sensitive plaintext is explicitly allowed."
                        if request.allow_sensitive_plaintext
                        else "Likely plaintext secrets remain blocked."
                    )
                    lines = (
                        f"Tool: {request.tool}",
                        f"Local file: {request.path}",
                        f"IMAP folder: {store_folder}",
                        note,
                        f"Resolve conflicting current heads: {request.resolve_conflict}",
                        "The local file is read only; this writes one remote snapshot.",
                    )
                    overlay = ConfirmOverlay("Review Config Ledger push", lines, "config.push.apply", request)
                    return Transition(replace(state, mode=UiMode.CONFIRM, overlay=overlay, status=""))
                if state.overlay.kind == "config.pull":
                    request = parse_pull_editor(str(value or ""))
                    next_state = replace(
                        state,
                        mode=UiMode.NORMAL,
                        overlay=None,
                        config_ledger_loading=True,
                        status="Preparing read-only pull preview…",
                    )
                    return Transition(
                        next_state,
                        (Effect("config.ledger.pull.preview", request, _token(next_state)),),
                    )
            except (ValueError, TypeError) as exc:
                return Transition(replace(state, status=f"Invalid Config Ledger options: {exc}"))
        return Transition(state)

    if (
        state.workspace is Workspace.SYSTEM
        or action_id == "system.connect"
        or (
            action_id == "editor.submit"
            and isinstance(state.overlay, EditorOverlay)
            and state.overlay.kind == "system.connect"
        )
    ):
        if action_id.startswith("system.") and (state.system_operation_running or state.system_doctor_loading):
            return Transition(replace(state, status="A System operation is already running."))
        info = state.system_info
        if action_id == "system.credentials.wizard.complete":
            from .system import CredentialSetRequest

            if not isinstance(value, CredentialSetRequest):
                return Transition(replace(state, status="Credential setup is invalid."))
            return _start_system_effect(state, "system.credentials.set", value)
        if action_id == "system.vault.wizard.complete":
            from .system import VaultPassphraseRequest

            if not isinstance(value, VaultPassphraseRequest):
                return Transition(replace(state, status="Vault passphrase setup is invalid."))
            return _start_system_effect(state, "system.vault.passphrase", value)
        if action_id == "system.setup":
            from pathlib import Path

            from .system_editor import setup_editor_text

            settings = getattr(info, "settings", None)
            path = Path(getattr(info, "config_path", "postlatch.toml"))
            overlay = EditorOverlay(
                "system.setup",
                "Set up or edit connection",
                setup_editor_text(path, settings),
                multiline=True,
            )
            return Transition(
                replace(
                    state,
                    mode=UiMode.EDIT,
                    overlay=overlay,
                    status="Passwords are stored separately and never written to config.",
                )
            )
        if action_id == "system.connect":
            if state.connection_status == "CREDENTIAL_MISSING":
                return Transition(
                    replace(state, status="Credential missing. Press 5 then k to configure stored credentials.")
                )
            if info is None or not getattr(info, "host", ""):
                return Transition(replace(state, status="Load a valid configuration before connecting."))
            if state.connection_status == "CONNECTED":
                return Transition(replace(state, status="IMAP is already connected."))
            if getattr(info, "auth_source", "") == "keyring":
                return _start_system_effect(state, "system.connect", None)
            label = "Vault passphrase" if getattr(info, "auth_source", "") == "vault" else "IMAP password"
            overlay = EditorOverlay("system.connect", "Connect to IMAP", secret=True, field_label=label)
            return Transition(
                replace(
                    state,
                    mode=UiMode.EDIT,
                    overlay=overlay,
                    status="Enter the password or vault passphrase. The secret is masked and cleared after use.",
                )
            )
        if action_id == "system.disconnect":
            if state.connection_status != "CONNECTED":
                return Transition(replace(state, status="IMAP is already disconnected."))
            return _start_system_effect(state, action_id, None)
        if action_id == "system.reload":
            if state.connection_status == "CONNECTED":
                overlay = ConfirmOverlay(
                    "Reload local configuration",
                    ("This closes the active IMAP session.", "The session remains disconnected after reload."),
                    "system.reload.confirm",
                    None,
                )
                return Transition(replace(state, mode=UiMode.CONFIRM, overlay=overlay, status=""))
            return _start_system_effect(state, action_id, None)
        if action_id == "system.effective-config":
            if info is None or getattr(info, "settings", None) is None:
                return Transition(replace(state, status="Effective configuration is unavailable."))
            return _start_system_effect(state, action_id, None)
        if action_id == "system.doctor":
            if state.connection_status != "CONNECTED":
                return Transition(replace(state, status="Connect to IMAP before running Doctor."))
            from ..application.doctor import DoctorRequest

            requests = []
            for folder in state.folders:
                if not folder.selectable or folder.name == state.config_store_folder:
                    continue
                rules = state.routing_rules.enabled_rules(folder.name)
                destinations = tuple(
                    dict.fromkeys(
                        rule.destination
                        for rule in rules
                        if rule.action.value == "move" and rule.destination is not None
                    )
                )
                requests.append(
                    DoctorRequest(
                        folder.name,
                        destinations,
                        any(rule.action.value == "delete" for rule in rules),
                        deep_probe=True,
                    )
                )
            if not requests:
                return Transition(replace(state, status="No selectable source folders are available for Doctor."))
            next_state = replace(
                state,
                system_doctor_loading=True,
                system_doctor_rows=(),
                status="Running read-only diagnostics…",
            )
            return Transition(next_state, (Effect("system.doctor", tuple(requests), _token(next_state)),))
        if action_id == "system.credentials.set":
            if info is None or not getattr(info, "host", ""):
                return Transition(replace(state, status="Configure an IMAP account before setting credentials."))
            overlay = ConfirmOverlay(
                "Set or replace credential",
                (
                    "This writes to the selected secure backend.",
                    "The auth source in local configuration is updated.",
                    "The active session is reloaded and disconnected.",
                ),
                "system.credentials.set.confirm",
                None,
            )
            return Transition(replace(state, mode=UiMode.CONFIRM, overlay=overlay, status=""))
        if action_id == "system.credentials.delete":
            if info is None or getattr(info, "auth_source", "") == "prompt":
                return Transition(replace(state, status="There is no stored credential to delete."))
            overlay = ConfirmOverlay(
                "Delete stored credential",
                (
                    "The auth source returns to prompt mode.",
                    "Secure storage is updated and the active session is disconnected.",
                ),
                "system.credentials.delete.confirm",
                info.auth_source,
                destructive=True,
            )
            return Transition(replace(state, mode=UiMode.CONFIRM, overlay=overlay, status=""))
        if action_id == "system.vault.passphrase":
            if info is None or getattr(info, "auth_source", "") != "vault":
                return Transition(replace(state, status="The configured credential source is not the vault."))
            overlay = ConfirmOverlay(
                "Change vault passphrase",
                (
                    "The encrypted credential vault will be re-encrypted.",
                    "The active session is reloaded and disconnected.",
                ),
                "system.vault.passphrase.confirm",
                None,
                destructive=True,
            )
            return Transition(replace(state, mode=UiMode.CONFIRM, overlay=overlay, status=""))
        if action_id == "editor.submit" and isinstance(state.overlay, EditorOverlay):
            from .system_editor import (
                parse_credential_delete,
                parse_credential_set,
                parse_setup_editor,
                parse_vault_passphrase,
            )

            try:
                if state.overlay.kind == "system.setup":
                    request = parse_setup_editor(str(value or ""), getattr(info, "settings", None))
                    overlay = ConfirmOverlay(
                        "Confirm configuration write",
                        (
                            f"Target: {request.config_path}",
                            f"Overwrite existing file: {request.overwrite}",
                            "Passwords are never written to the configuration file.",
                            "Reload will leave the session disconnected.",
                        ),
                        "system.setup.save",
                        request,
                        destructive=request.overwrite,
                    )
                    return Transition(replace(state, mode=UiMode.CONFIRM, overlay=overlay, status=""))
                if state.overlay.kind == "system.connect":
                    from .system import ConnectRequest

                    if not value:
                        return Transition(replace(state, status=f"{state.overlay.field_label} must not be empty."))
                    request = ConnectRequest(str(value or ""))
                    return _start_system_effect(state, "system.connect", request)
                if state.overlay.kind == "system.credentials.set":
                    request = parse_credential_set(
                        str(value or ""),
                        minimum_length=getattr(info, "vault_min_passphrase_length", 1),
                    )
                    return _start_system_effect(state, "system.credentials.set", request)
                if state.overlay.kind == "system.credentials.delete":
                    request = parse_credential_delete(str(value or ""))
                    return _start_system_effect(state, "system.credentials.delete", request)
                if state.overlay.kind == "system.vault.passphrase":
                    request = parse_vault_passphrase(
                        str(value or ""),
                        minimum_length=getattr(info, "vault_min_passphrase_length", 1),
                    )
                    return _start_system_effect(state, "system.vault.passphrase", request)
            except (ValueError, TypeError) as exc:
                return Transition(replace(state, status=f"Invalid input: {exc}"))
    return Transition(state)


def _selected_config_tool(state: WorkbenchState) -> str | None:
    if state.config_ledger_selected_tool:
        return state.config_ledger_selected_tool
    if not state.config_ledger_tools:
        return None
    index = min(max(state.config_ledger_tool_index, 0), len(state.config_ledger_tools) - 1)
    return state.config_ledger_tools[index].tool


def _config_text(state: WorkbenchState, tool: str, version: str | None, action: str) -> Transition:
    if state.connection_status != "CONNECTED":
        return Transition(replace(state, status="Connect from System before browsing Config Ledger."))
    next_state = replace(
        state,
        config_ledger_selected_tool=tool,
        config_ledger_selected_version=version,
        config_ledger_loading=True,
        status=f"Loading {action} for {tool}…",
    )
    return Transition(next_state, (Effect("config.ledger.text", (tool, version, action), _token(next_state)),))


def _start_system_effect(state: WorkbenchState, kind: str, payload: object) -> Transition:
    generation = (
        state.session_generation + 1
        if kind
        in {
            "system.connect",
            "system.disconnect",
            "system.reload",
            "system.setup.save",
            "system.credentials.set",
            "system.credentials.delete",
            "system.vault.passphrase",
        }
        else state.session_generation
    )
    next_state = replace(
        state,
        mode=UiMode.NORMAL,
        overlay=None,
        session_generation=generation,
        system_operation_running=True,
        status=f"Running {kind.removeprefix('system.').replace('.', ' ')}…",
    )
    return Transition(next_state, (Effect(kind, payload, _token(next_state)),))


def _confirm_config_system(state: WorkbenchState, overlay: ConfirmOverlay) -> Transition:
    if overlay.confirm_kind == "config.push.apply":
        next_state = replace(
            state,
            mode=UiMode.NORMAL,
            overlay=None,
            config_ledger_mutation_running=True,
            status="Pushing Config Ledger snapshot…",
        )
        return Transition(next_state, (Effect("config.ledger.push", overlay.payload, _token(next_state)),))
    if overlay.confirm_kind == "config.pull.apply":
        from .config_ledger import ConfigPullApplyRequest, ConfigPullToken

        token = overlay.payload
        if not isinstance(token, ConfigPullToken) or token != state.config_ledger_pending_pull:
            return Transition(
                replace(
                    state,
                    mode=UiMode.NORMAL,
                    overlay=None,
                    status="Config Ledger preview changed; preview the pull again.",
                )
            )
        request = ConfigPullApplyRequest(token)
        active_path = getattr(state.system_info, "config_path", None)
        changes_session = bool(active_path and token.target.resolve() == Path(active_path).expanduser().resolve())
        next_state = replace(
            state,
            mode=UiMode.NORMAL,
            overlay=None,
            config_ledger_pending_pull=None,
            config_ledger_mutation_running=True,
            session_generation=state.session_generation + int(changes_session),
            status="Applying the confirmed Config Ledger pull…",
        )
        return Transition(next_state, (Effect("config.ledger.pull.apply", request, _token(next_state)),))
    if overlay.confirm_kind == "system.credentials.set.confirm":
        return Transition(
            replace(
                state,
                mode=UiMode.MENU,
                overlay=MenuOverlay("system.credentials.storage", "Credential storage", ("auto", "keyring", "vault")),
                status="",
            )
        )
    if overlay.confirm_kind == "system.credentials.delete.confirm":
        if overlay.payload == "vault":
            editor = EditorOverlay(
                "system.credentials.delete",
                "Vault passphrase",
                secret=True,
            )
            return Transition(
                replace(
                    state,
                    mode=UiMode.EDIT,
                    overlay=editor,
                    status="Enter the vault passphrase. The secret is masked and cleared after use.",
                )
            )
        from .system import CredentialDeleteRequest

        return _start_system_effect(state, "system.credentials.delete", CredentialDeleteRequest())
    if overlay.confirm_kind == "system.vault.passphrase.confirm":
        editor = EditorOverlay(
            "system.vault.wizard",
            "Change vault passphrase",
            secret=True,
            target="current",
            field_label="Current passphrase",
        )
        return Transition(
            replace(state, mode=UiMode.EDIT, overlay=editor, status="Enter each passphrase in its labeled field.")
        )
    if overlay.confirm_kind == "system.reload.confirm":
        return _start_system_effect(state, "system.reload", None)
    if overlay.confirm_kind == "system.setup.save":
        return _start_system_effect(state, "system.setup.save", overlay.payload)
    return Transition(state)


def _load_saved_progress_page(state: WorkbenchState, offset: int, *, errors: bool) -> Transition:
    run_id = state.selected_progress_run_id
    if run_id is None:
        return Transition(replace(state, status="Select a saved progress run first."))
    if errors:
        next_state = replace(
            state,
            progress_errors=(),
            progress_errors_offset=offset,
            job_scroll=0,
            job_detail_loading=True,
            status=f"Loading stored error page at row {offset + 1}…",
        )
    else:
        next_state = replace(
            state,
            progress_results=(),
            progress_results_offset=offset,
            job_scroll=0,
            job_detail_loading=True,
            status=f"Loading stored result page at row {offset + 1}…",
        )
    request = ProgressPageRequest(run_id, offset, errors)
    kind = "jobs.progress.errors" if errors else "jobs.progress.inspect"
    return Transition(next_state, (Effect(kind, request, _token(next_state)),))


def _reduce_jobs(state: WorkbenchState, action_id: str, value: object = None) -> Transition:
    if action_id.startswith("jobs.page."):
        if state.selected_progress_run_id is None:
            return Transition(replace(state, status="Saved result paging is available only for stored runs."))
        errors = state.jobs_view == "errors"
        offset = state.progress_errors_offset if errors else state.progress_results_offset
        total = state.progress_errors_total if errors else state.progress_results_total
        last_offset = max(((total - 1) // PROGRESS_RESULT_PAGE_SIZE) * PROGRESS_RESULT_PAGE_SIZE, 0)
        if action_id == "jobs.page.next":
            target = min(offset + PROGRESS_RESULT_PAGE_SIZE, last_offset)
        elif action_id == "jobs.page.previous":
            target = max(offset - PROGRESS_RESULT_PAGE_SIZE, 0)
        elif action_id == "jobs.page.last":
            target = last_offset
        else:
            target = 0
        if target == offset:
            return Transition(state)
        return _load_saved_progress_page(state, target, errors=errors)
    if action_id == "jobs.follow":
        item = _selected_jobs_item(state)
        if not isinstance(item, JobState):
            return Transition(replace(state, status="Live tail-follow is available only for live job results."))
        return Transition(
            replace(
                state,
                job_scroll=0,
                job_follow_tail=True,
                job_new_rows_while_paused=0,
            )
        )
    if action_id in {"jobs.detail.down", "jobs.detail.up"}:
        item = _selected_jobs_item(state)
        if state.jobs_view == "errors":
            count = item.retained_error_count if isinstance(item, JobState) else len(state.progress_errors)
        else:
            count = item.row_count if isinstance(item, JobState) else len(state.progress_results)
        visible_rows = max(int(value or JOB_LIVE_VISIBLE_ROWS), 1)
        maximum = max(count - visible_rows, 0)
        current_scroll = maximum if isinstance(item, JobState) and state.job_follow_tail else state.job_scroll
        delta = 1 if action_id == "jobs.detail.down" else -1
        viewport = Viewport(
            cursor=current_scroll + delta,
            start=current_scroll + delta,
            height=visible_rows,
            total=count,
        ).ensure_visible()
        return Transition(
            replace(
                state,
                job_scroll=viewport.start,
                job_follow_tail=state.job_follow_tail and viewport.start == maximum,
            )
        )
    if action_id in {"jobs.next", "jobs.previous"}:
        items = job_items(state)
        if not items:
            return Transition(state)
        delta = 1 if action_id == "jobs.next" else -1
        index = min(max(state.job_index + delta, 0), len(items) - 1)
        return Transition(replace(state, job_index=index, selected_progress_run_id=None))
    if action_id == "jobs.discovery-suggestions":
        item = _selected_jobs_item(state)
        if not isinstance(item, JobState) or not item.discovery_proposal_ids:
            return Transition(replace(state, status="The selected job has no Matcher suggestions to review."))
        return _load_discovery_suggestions(replace(state, workspace=Workspace.RULES), rule_id=None)
    if action_id == "jobs.select":
        item = selected_job_item(state)
        if item is None:
            return Transition(replace(state, status="No active job or saved progress run is selected."))
        if isinstance(item, JobState):
            return Transition(
                replace(
                    state,
                    jobs_view="detail",
                    selected_progress_run_id=None,
                    progress_results=(),
                    progress_results_offset=0,
                    progress_results_total=0,
                    progress_errors=(),
                    progress_errors_offset=0,
                    progress_errors_total=0,
                    job_detail_loading=False,
                    job_scroll=0,
                    job_follow_tail=True,
                    job_new_rows_while_paused=0,
                )
            )
        run_id = getattr(item, "id", None)
        if not isinstance(run_id, str):
            return Transition(replace(state, status="Selected progress row has no run identifier."))
        next_state = replace(
            state,
            jobs_view="detail",
            job_scroll=0,
            job_follow_tail=False,
            job_new_rows_while_paused=0,
            selected_progress_run_id=run_id,
            progress_results=(),
            progress_results_offset=0,
            progress_results_total=0,
            progress_errors=(),
            progress_errors_offset=0,
            progress_errors_total=0,
            job_detail_loading=True,
            status=f"Loading stored results for {run_id}…",
        )
        return Transition(
            next_state,
            (Effect("jobs.progress.inspect", ProgressPageRequest(run_id, 0), _token(next_state)),),
        )
    if action_id == "jobs.stop":
        item = _selected_jobs_item(state)
        if not isinstance(item, JobState) or item.status != "running":
            return Transition(replace(state, status="No active job can be stopped."))
        updated = replace(item, status="stop-requested", updated_at=timestamp_now())
        next_state = replace(
            state,
            jobs=tuple(updated if job.id == item.id else job for job in state.jobs),
            status=f"Cooperative stop requested for job {item.id}.",
        )
        return Transition(next_state, (Effect("jobs.stop", item.cancel_event, _token(next_state)),))
    if action_id == "jobs.errors":
        item = _selected_jobs_item(state)
        if item is None:
            return Transition(replace(state, status="No job or progress run is selected."))
        if isinstance(item, JobState):
            if not item.error_count:
                return Transition(replace(state, status="No live result errors are available for this job."))
            return Transition(
                replace(
                    state,
                    jobs_view="errors",
                    selected_progress_run_id=None,
                    progress_errors=(),
                    progress_errors_offset=0,
                    progress_errors_total=0,
                    job_detail_loading=False,
                    job_scroll=0,
                    job_follow_tail=True,
                    job_new_rows_while_paused=0,
                )
            )
        run_id = getattr(item, "id", None)
        if not isinstance(run_id, str) or not getattr(item, "error_count", 0):
            return Transition(replace(state, status="The selected run has no stored errors."))
        next_state = replace(
            state,
            jobs_view="errors",
            job_scroll=0,
            job_follow_tail=False,
            job_new_rows_while_paused=0,
            selected_progress_run_id=run_id,
            progress_errors=(),
            progress_errors_offset=0,
            progress_errors_total=0,
            job_detail_loading=True,
            status=f"Loading stored errors for {run_id}…",
        )
        return Transition(
            next_state,
            (Effect("jobs.progress.errors", ProgressPageRequest(run_id, 0, errors=True), _token(next_state)),),
        )
    if action_id == "jobs.retry":
        item = _selected_jobs_item(state)
        if item is None or isinstance(item, JobState) or not getattr(item, "error_count", 0):
            return Transition(replace(state, status="Select a saved run with stored errors to retry."))
        if state.connection_status != "CONNECTED":
            return Transition(replace(state, status="Connect to IMAP before retrying stored errors."))
        from ..application.rule_run import RuleRunRequest

        request = RuleRunRequest(
            folders=(item.source_folder,),
            apply=True,
            sort=item.sort_direction,
            rule_scope=item.rule_scope,
            retry_errors=True,
        )
        return _begin_rule_run(state, request)
    if action_id == "jobs.reset":
        item = _selected_jobs_item(state)
        if item is None or isinstance(item, JobState):
            return Transition(replace(state, status="Select a saved progress run to reset its folder."))
        folder = item.source_folder
        run_count = sum(run.source_folder == folder for run in state.progress_runs)
        overlay = ConfirmOverlay(
            "Reset saved progress",
            (
                f"Folder: {folder}",
                f"Saved runs shown: {run_count}",
                "This deletes account-scoped progress only. Mailbox messages are not changed.",
            ),
            "jobs.progress.reset",
            (folder, run_count),
            destructive=True,
        )
        return Transition(replace(state, mode=UiMode.CONFIRM, overlay=overlay, status=""))
    if action_id == "jobs.filter":
        overlay = EditorOverlay("jobs.filter", "Filter jobs and progress", initial_value=state.jobs_filter)
        return Transition(replace(state, mode=UiMode.EDIT, overlay=overlay, status=""))
    if action_id == "jobs.refresh":
        return _load_progress(state)
    return Transition(state)


def _submit_editor(state: WorkbenchState, value: object) -> Transition:
    if not isinstance(state.overlay, EditorOverlay):
        return Transition(state)
    if state.overlay.kind == "jobs.filter":
        query = str(value).strip()
        return Transition(
            replace(
                state,
                mode=UiMode.NORMAL,
                overlay=None,
                jobs_filter=query,
                job_index=0,
                selected_progress_run_id=None,
                status=f"Showing jobs matching {query!r}." if query else "Job filter cleared.",
            )
        )
    if state.overlay.kind == "rules.recipe-search":
        query = str(value).strip()
        return Transition(
            replace(
                state,
                mode=UiMode.NORMAL,
                overlay=None,
                recipe_query=query,
                rule_index=0,
                rules_scroll=0,
                status="Recipe filters updated.",
            )
        )
    if state.overlay.kind == "rules.rule-editor":
        try:
            rule = parse_rule_editor(str(value))
        except (TypeError, ValueError) as exc:
            return Transition(
                replace(
                    state,
                    status=f"Rule editor: {exc}",
                    overlay=replace(state.overlay, validation_error=str(exc)),
                )
            )
        operation = "rule.update" if state.overlay.target else "rule.add"
        return _start_rule_mutation(
            state,
            RuleMutationRequest(operation, rule_id=state.overlay.target, replacement=rule),
            f"Saving rule {rule.id}…",
        )
    if state.overlay.kind in {"rules.matcher-editor-new", "rules.matcher-editor-edit"}:
        try:
            matcher = parse_matcher_editor(str(value))
        except (TypeError, ValueError) as exc:
            return Transition(
                replace(
                    state,
                    status=f"Matcher editor: {exc}",
                    overlay=replace(state.overlay, validation_error=str(exc)),
                )
            )
        rule_id = state.overlay.target
        rule = _selected_rule(state)
        if rule is None or rule_id != rule.id:
            return Transition(replace(state, status="The rule changed while the Matcher editor was open."))
        existing = (
            rule.matchers[state.matcher_index]
            if state.overlay.kind == "rules.matcher-editor-edit" and 0 <= state.matcher_index < len(rule.matchers)
            else None
        )
        operation = "matcher.update" if existing is not None else "matcher.add"
        return _start_rule_mutation(
            state,
            RuleMutationRequest(
                operation,
                rule_id=rule_id,
                matcher_id=existing.id if existing else None,
                replacement=matcher,
            ),
            f"Saving Matcher {matcher.id}…",
        )
    if state.overlay.kind == "mail.search":
        query = str(value).strip()
        next_state = replace(state, message_filter="")
        return _load_page(
            next_state,
            replace(state.page, offset=0),
            server_search_query=query,
        )
    if state.overlay.kind == "mail.filter":
        message_filter = str(value).strip()
        filtered_state = replace(state, message_filter=message_filter, message_index=0)
        rows = visible_messages(filtered_state)
        highlighted = (
            MessageRef(state.account_key, state.page.folder, state.page.uidvalidity, rows[0].uid)
            if rows and state.page.folder is not None and state.page.uidvalidity is not None
            else None
        )
        return Transition(
            replace(
                filtered_state,
                mode=UiMode.NORMAL,
                overlay=None,
                highlighted_message=highlighted,
                status=f"Showing {len(rows)} of {len(state.rows)} loaded messages.",
            )
        )
    name = str(value).strip()
    if not name:
        return Transition(replace(state, status="Folder name must not be empty."))
    if state.overlay.kind == "folder-create":
        effect = Effect("mail.create_folder", FolderCreateRequest(name), _token(state))
    elif state.overlay.kind == "folder-rename" and state.overlay.target:
        effect = Effect("mail.rename_folder", FolderRenameRequest(state.overlay.target, name), _token(state))
    else:
        return Transition(replace(state, mode=UiMode.NORMAL, overlay=None, status="Editor cancelled."))
    next_state = replace(
        state, mode=UiMode.NORMAL, overlay=None, folder_mutation_running=True, status="Saving folder change…"
    )
    return Transition(next_state, (effect,))


def _select_menu(state: WorkbenchState) -> Transition:
    if not isinstance(state.overlay, MenuOverlay):
        return Transition(state)
    choice = state.overlay.choices[state.overlay.selected_index]
    if state.overlay.kind == "system.credentials.storage":
        editor = EditorOverlay(
            "system.credentials.wizard",
            "Set stored credential",
            secret=True,
            target=f"password:{choice}",
            field_label="IMAP password",
        )
        return Transition(replace(state, mode=UiMode.EDIT, overlay=editor, status="Enter the IMAP password."))
    if state.overlay.kind == "rules.new":
        if choice == "recipe":
            return Transition(
                replace(
                    state,
                    mode=UiMode.NORMAL,
                    overlay=None,
                    rules_view="recipes",
                    rule_index=0,
                    recipe_query="",
                    recipe_category="All",
                )
            )
        rule_type = RuleType(choice)
        overlay = EditorOverlay(
            "rules.rule-editor",
            f"New {rule_type.value} rule · edit TOML fields",
            rule_editor_text(None, rule_type=rule_type, default_match_at=state.routing_rules.default_match_at),
            multiline=True,
        )
        return Transition(replace(state, mode=UiMode.EDIT, overlay=overlay, status=""))
    if state.overlay.kind == "rules.recipe.category":
        return Transition(
            replace(
                state,
                mode=UiMode.NORMAL,
                overlay=None,
                recipe_category=choice,
                rule_index=0,
                rules_scroll=0,
            )
        )
    if state.overlay.kind == "rules.learning-target":
        detail = state.opened_detail
        ref = state.opened_message
        if detail is None or ref is None or detail.item.message is None:
            return Transition(
                replace(
                    state,
                    mode=UiMode.NORMAL,
                    overlay=None,
                    status="Open an available message before learning.",
                )
            )
        request = RuleLearningRequest(ref, detail, choice, state.routing_rules)
        next_state = replace(
            state,
            workspace=Workspace.RULES,
            rules_view="learning-preview",
            learning_preview=None,
            learning_preview_ref=ref,
            mode=UiMode.NORMAL,
            overlay=None,
            rule_operation_running=True,
            status="Preparing a read-only learning proposal…",
        )
        return Transition(next_state, (Effect("rules.learn.propose", request, _token(next_state)),))
    if state.overlay.kind == "rules.matcher.remove":
        rule = _selected_rule(state)
        if rule is None or not 0 <= state.matcher_index < len(rule.matchers):
            return Transition(replace(state, mode=UiMode.NORMAL, overlay=None, status="Select a Matcher first."))
        matcher = rule.matchers[state.matcher_index]
        suppress = choice == "Remove and suppress future learning"
        request = RuleMutationRequest("matcher.remove", rule.id, matcher.id, suppress=suppress)
        overlay = ConfirmOverlay(
            "Remove Matcher",
            (
                f"Rule: {rule.id}",
                f"Matcher: {matcher.id} ({matcher.origin.value})",
                "This changes the rules file only; it does not apply the rule to mail.",
                "Suppression prevents automatic re-learning of this candidate."
                if suppress
                else "No suppression record will be added.",
            ),
            "rules.mutate",
            request,
            destructive=True,
        )
        return Transition(replace(state, mode=UiMode.CONFIRM, overlay=overlay))
    page = state.page
    if state.overlay.kind == "sort":
        page = replace(page, sort=choice, offset=0)
    elif state.overlay.kind == "page-size":
        page = replace(page, limit=int(choice), offset=0)
    next_state = replace(state, mode=UiMode.NORMAL, overlay=None)
    return _load_page(next_state, page)


def _load_discovery_suggestions(state: WorkbenchState, *, rule_id: str | None) -> Transition:
    request = RuleDiscoverySuggestionsRequest(rule_id)
    next_state = replace(
        state,
        workspace=Workspace.RULES,
        rules_view="suggestions",
        rules_panel="list",
        rules_scroll=0,
        discovery_suggestions=(),
        discovery_suggestion_rule_filter=rule_id,
        discovery_suggestion_index=0,
        discovery_example_index=0,
        rule_operation_running=True,
        status="Loading pending Matcher discovery suggestions…",
    )
    return Transition(next_state, (Effect("rules.discovery.suggestions", request, _token(next_state)),))


def _selected_discovery_suggestion(state: WorkbenchState):
    index = state.discovery_suggestion_index
    if not 0 <= index < len(state.discovery_suggestions):
        return None
    return state.discovery_suggestions[index]


def _reduce_rules(state: WorkbenchState, action_id: str, value: object) -> Transition:
    if action_id == "rules.panel.next":
        return Transition(replace(state, rules_panel="detail", rules_scroll=0))
    if action_id == "rules.panel.previous":
        return Transition(replace(state, rules_panel="list", rules_scroll=0))
    if action_id in {"rules.detail.down", "rules.detail.up", "rules.detail.page-down", "rules.detail.page-up"}:
        amount = max(int(value or 1), 1) if "page" in action_id else 1
        direction = -1 if action_id in {"rules.detail.up", "rules.detail.page-up"} else 1
        return Transition(replace(state, rules_scroll=max(state.rules_scroll + direction * amount, 0)))
    if action_id == "rules.detail.top":
        return Transition(replace(state, rules_scroll=0))
    if action_id == "rules.detail.bottom":
        return Transition(replace(state, rules_scroll=1_000_000))
    if action_id in {"rules.next", "rules.previous"}:
        return _move_rules_selection(state, 1 if action_id == "rules.next" else -1)
    if action_id == "rules.discovery-suggestions":
        return _load_discovery_suggestions(state, rule_id=None)
    if action_id == "rules.discovery-suggestions-for-rule":
        rule = _selected_rule(state)
        if rule is None:
            return Transition(replace(state, status="Select a Rule before reviewing its discovery suggestions."))
        return _load_discovery_suggestions(state, rule_id=rule.id)
    if action_id == "rules.suggestion.select":
        if _selected_discovery_suggestion(state) is None:
            return Transition(replace(state, status="No pending Matcher suggestion is selected."))
        return Transition(replace(state, rules_view="suggestion-detail", discovery_example_index=0, rules_scroll=0))
    if action_id in {"rules.suggestion.accept", "rules.suggestion.reject"}:
        suggestion = _selected_discovery_suggestion(state)
        if suggestion is None or getattr(suggestion, "status", None) != "review":
            return Transition(replace(state, status="Select a pending Matcher suggestion to review."))
        operation = "accept" if action_id.endswith("accept") else "reject"
        request = RuleDiscoveryReviewRequest(operation, suggestion.proposal_id)
        next_state = replace(
            state,
            rule_operation_running=True,
            status=f"{operation.capitalize()}ing Matcher suggestion {suggestion.proposal_id}…",
        )
        return Transition(
            next_state,
            (Effect(f"rules.discovery.{operation}", request, _token(next_state)),),
        )
    if action_id in {"rules.suggestion.example.previous", "rules.suggestion.example.next"}:
        suggestion = _selected_discovery_suggestion(state)
        count = len(getattr(suggestion, "evidence", ())) if suggestion is not None else 0
        if not count:
            return Transition(replace(state, status="The selected suggestion has no stored source examples."))
        offset = -1 if action_id.endswith("previous") else 1
        index = (state.discovery_example_index + offset) % count
        return Transition(replace(state, discovery_example_index=index, rules_scroll=0))
    if action_id == "rules.suggestion.example.open":
        suggestion = _selected_discovery_suggestion(state)
        evidence = getattr(suggestion, "evidence", ()) if suggestion is not None else ()
        if not evidence:
            return Transition(replace(state, status="The selected suggestion has no stored source examples."))
        if state.connection_status != "CONNECTED":
            return Transition(replace(state, status="Connect to IMAP before opening a discovery example."))
        example = evidence[min(state.discovery_example_index, len(evidence) - 1)]
        ref = MessageRef(state.account_key, example.source_folder, example.uidvalidity, example.uid)
        next_state = replace(
            state,
            workspace=Workspace.MAIL,
            mail_panel=MailPanel.DETAIL,
            message_generation=state.message_generation + 1,
            evaluation_generation=state.evaluation_generation + 1,
            image_generation=state.image_generation + 1,
            evaluation_origins=(),
            evaluation_running=False,
            evaluation_read_only=False,
            image_report=None,
            remote_image_report=None,
            images_loaded=None,
            remote_image_skips=(),
            image_running=False,
            highlighted_message=ref,
            opened_message=ref,
            opened_detail=None,
            detail_view=MessageSection.BODY,
            expanded_detail_sections=frozenset({MessageSection.BODY}),
            detail_scroll=0,
            evaluation_ref=None,
            evaluation=None,
            discovery_suggestion_return_state=state,
            status=f"Opening discovery example {example.source_folder} UID {example.uid}…",
        )
        return Transition(next_state, (Effect("mail.get_message", ref, _token(next_state)),))
    if state.rules_error and action_id not in {"rules.migrate", "rules.recipes"}:
        return Transition(replace(state, status="Rules could not be loaded. Preview migration before editing."))
    if not state.rule_service_available and action_id not in {"rules.recipes", "rules.preview-toml"}:
        return Transition(replace(state, status="Load a valid local configuration before editing rules."))
    if state.rule_operation_running and action_id not in {"rules.next", "rules.previous"}:
        return Transition(replace(state, status="A rules operation is already running."))
    if state.rule_test_running and action_id not in {"rules.next", "rules.previous"}:
        return Transition(replace(state, status="A rule test is already running."))
    if action_id == "rules.new":
        overlay = MenuOverlay("rules.new", "Create a rule", ("semantic", "header", "recipe"))
        return Transition(replace(state, mode=UiMode.MENU, overlay=overlay, status=""))
    if action_id == "rules.edit":
        rule = _selected_rule(state)
        if rule is None:
            return Transition(replace(state, status="Select a rule to edit."))
        overlay = EditorOverlay(
            "rules.rule-editor",
            f"Edit {rule.id} · TOML fields",
            rule_editor_text(rule, default_match_at=state.routing_rules.default_match_at),
            target=rule.id,
            multiline=True,
        )
        return Transition(replace(state, mode=UiMode.EDIT, overlay=overlay, status=""))
    if action_id == "rules.select":
        if state.rules_view == "recipes":
            return _create_rule_from_recipe(state)
        if state.rules_view == "list":
            return Transition(replace(state, rules_view="detail"))
    if action_id == "rules.toggle":
        rule = _selected_rule(state)
        if rule is None:
            return Transition(replace(state, status="Select a rule to enable or disable."))
        return _start_rule_mutation(
            state,
            RuleMutationRequest("rule.toggle", rule_id=rule.id),
            f"Updating rule {rule.id}…",
        )
    if action_id in {"rules.move-up", "rules.move-down"}:
        rule = _selected_rule(state)
        if rule is None:
            return Transition(replace(state, status="Select a rule to reorder."))
        offset = -1 if action_id == "rules.move-up" else 1
        return _start_rule_mutation(
            state,
            RuleMutationRequest("rule.move", rule_id=rule.id, offset=offset),
            f"Moving rule {rule.id}…",
        )
    if action_id == "rules.remove":
        rule = _selected_rule(state)
        if rule is None:
            return Transition(replace(state, status="Select a rule to remove."))
        request = RuleMutationRequest("rule.remove", rule_id=rule.id)
        overlay = ConfirmOverlay(
            "Remove routing rule",
            (f"Rule: {rule.id}", "Only the rule definition is removed. No mail action is performed."),
            "rules.mutate",
            request,
            destructive=True,
        )
        return Transition(replace(state, mode=UiMode.CONFIRM, overlay=overlay))
    if action_id == "rules.matchers":
        rule = _selected_rule(state)
        if rule is None:
            return Transition(replace(state, status="Select a rule before managing Matchers."))
        return Transition(replace(state, rules_view="matchers", matcher_index=0))
    if action_id == "rules.matchers.new":
        rule = _selected_rule(state)
        if rule is None:
            return Transition(replace(state, status="Select a rule before adding a Matcher."))
        overlay = EditorOverlay(
            "rules.matcher-editor-new",
            f"New manual Matcher for {rule.id} · TOML fields",
            matcher_editor_text(),
            target=rule.id,
            multiline=True,
        )
        return Transition(replace(state, mode=UiMode.EDIT, overlay=overlay, status=""))
    if action_id == "rules.matchers.edit":
        rule = _selected_rule(state)
        if rule is None or not 0 <= state.matcher_index < len(rule.matchers):
            return Transition(replace(state, status="Select a Matcher to edit."))
        matcher = rule.matchers[state.matcher_index]
        overlay = EditorOverlay(
            "rules.matcher-editor-edit",
            f"Edit Matcher {matcher.id} · saving changed conditions makes it manual",
            matcher_editor_text(matcher),
            target=rule.id,
            multiline=True,
        )
        return Transition(replace(state, mode=UiMode.EDIT, overlay=overlay, status=""))
    if action_id == "rules.matchers.toggle":
        rule, matcher = _selected_matcher(state)
        if rule is None or matcher is None:
            return Transition(replace(state, status="Select a Matcher to enable or disable."))
        return _start_rule_mutation(
            state,
            RuleMutationRequest("matcher.toggle", rule.id, matcher.id),
            f"Updating Matcher {matcher.id}…",
        )
    if action_id in {"rules.matchers.revalidate", "rules.matchers.convert"}:
        rule, matcher = _selected_matcher(state)
        if rule is None or matcher is None:
            return Transition(replace(state, status="Select a Matcher first."))
        if matcher.origin is not MatcherOrigin.LEARNED:
            return Transition(replace(state, status="This operation is available only for learned Matchers."))
        operation = "matcher.revalidate" if action_id.endswith("revalidate") else "matcher.convert"
        return _start_rule_mutation(
            state,
            RuleMutationRequest(operation, rule.id, matcher.id),
            f"Updating Matcher {matcher.id}…",
        )
    if action_id == "rules.matchers.remove":
        rule, matcher = _selected_matcher(state)
        if rule is None or matcher is None:
            return Transition(replace(state, status="Select a Matcher to remove."))
        choices = (
            ("Remove only", "Remove and suppress future learning")
            if matcher.origin is MatcherOrigin.LEARNED
            else ("Remove only",)
        )
        overlay = MenuOverlay("rules.matcher.remove", f"Remove Matcher {matcher.id}", choices)
        return Transition(replace(state, mode=UiMode.MENU, overlay=overlay))
    if action_id in {"rules.matchers.history", "rules.learning-history"}:
        rule = _selected_rule(state)
        if rule is None:
            return Transition(replace(state, status="Select a rule to inspect learning history."))
        request = RuleHistoryRequest(rule.id)
        next_state = replace(
            state,
            rules_view="history",
            rule_index=0,
            rule_operation_running=True,
            status="Loading local learning history…",
        )
        return Transition(next_state, (Effect("rules.history", request, _token(next_state)),))
    if action_id == "rules.test":
        rule = _selected_rule(state)
        if rule is None:
            return Transition(replace(state, status="Select a rule to test."))
        if not _opened_detail_matches(state):
            return Transition(replace(state, status="Open a message before testing a rule."))
        if state.rule_test_running or state.rule_operation_running:
            return Transition(replace(state, status="A rules operation is already running."))
        ref = state.opened_message
        detail = state.opened_detail
        assert ref is not None and detail is not None
        request = RuleTestRequest(ref, detail, rule.id, state.routing_rules)
        next_state = replace(
            state,
            rules_view="test",
            rule_test_plan=None,
            rule_test_running=True,
            status="Testing rule without applying actions…",
        )
        return Transition(next_state, (Effect("rules.test", request, _token(next_state)),))
    if action_id == "rules.preview-toml":
        return Transition(
            replace(
                state,
                rules_view="toml",
                rules_toml_preview=render_routing_rules(state.routing_rules),
                status="Read-only TOML preview.",
            )
        )
    if action_id == "rules.migrate":
        if state.rule_operation_running:
            return Transition(replace(state, status="A rules operation is already running."))
        next_state = replace(state, rule_operation_running=True, status="Previewing legacy rules migration…")
        return Transition(next_state, (Effect("rules.migration.preview", None, _token(next_state)),))
    if action_id == "rules.migration.apply":
        preview = state.migration_preview
        if preview is None:
            return Transition(replace(state, status="Preview migration before applying it."))
        overlay = ConfirmOverlay(
            "Apply legacy rule migration",
            (
                f"Source digest: {preview.source_digest}",
                f"Rules to write: {len(preview.result.rules.rules)}",
                "The source file will be rechecked before it is replaced.",
            ),
            "rules.migration.apply",
            preview,
            destructive=_migration_has_delete(preview),
        )
        return Transition(replace(state, mode=UiMode.CONFIRM, overlay=overlay))
    if action_id == "rules.recipes":
        return Transition(
            replace(
                state,
                rules_view="recipes",
                rule_index=0,
                recipe_query="",
                recipe_category="All",
                status="Recipe catalog.",
            )
        )
    if action_id == "rules.recipe.use":
        return _create_rule_from_recipe(state)
    if action_id == "rules.recipe.search":
        overlay = EditorOverlay("rules.recipe-search", "Search recipes", state.recipe_query)
        return Transition(replace(state, mode=UiMode.EDIT, overlay=overlay, status=""))
    if action_id == "rules.recipe.category":
        categories = ("All", *sorted({recipe.category for recipe in list_recipes()}))
        overlay = MenuOverlay("rules.recipe.category", "Recipe category", categories)
        return Transition(replace(state, mode=UiMode.MENU, overlay=overlay))
    if action_id == "rules.history.clear":
        if not 0 <= state.rule_index < len(state.learning_history):
            return Transition(replace(state, status="Select a suppressed learning record."))
        record = state.learning_history[state.rule_index]
        if record.decision != "suppressed":
            return Transition(replace(state, status="Only suppressed candidates can be cleared."))
        request = ClearLearningSuppressionRequest(
            record.rule_id,
            record.classification_fingerprint,
            record.candidate_fingerprint,
        )
        next_state = replace(state, rule_operation_running=True, status="Clearing Matcher suppression…")
        return Transition(next_state, (Effect("rules.clear-suppression", request, _token(next_state)),))
    if action_id == "rules.learning.save":
        preview = state.learning_preview
        ref = state.learning_preview_ref
        if preview is None or ref is None:
            return Transition(replace(state, status="No learning proposal is available."))
        if state.opened_message != ref:
            return Transition(replace(state, status="The example message changed. Create a new learning proposal."))
        if (
            preview.status not in {"auto", "review"}
            or preview.proposed_matcher is None
            or preview.conflict_rule_id is not None
        ):
            return Transition(replace(state, status="This learning proposal cannot be saved."))
        request = RuleLearningSaveRequest(ref, preview)
        next_state = replace(state, rule_operation_running=True, status="Saving a deterministic Matcher only…")
        return Transition(next_state, (Effect("rules.learn.save", request, _token(next_state)),))
    return Transition(state)


def _move_rules_selection(state: WorkbenchState, offset: int) -> Transition:
    if state.rules_view == "suggestions":
        count = len(state.discovery_suggestions)
        if not count:
            return Transition(state)
        index = min(max(state.discovery_suggestion_index + offset, 0), count - 1)
        suggestion = state.discovery_suggestions[index]
        rule_index = next(
            (i for i, rule in enumerate(state.routing_rules.rules) if rule.id == suggestion.rule_id),
            state.rule_index,
        )
        return Transition(
            replace(
                state,
                discovery_suggestion_index=index,
                discovery_example_index=0,
                rule_index=rule_index,
                rules_scroll=0,
            )
        )
    if state.rules_view == "matchers":
        rule = _selected_rule(state)
        count = len(rule.matchers) if rule is not None else 0
        if not count:
            return Transition(state)
        index = min(max(state.matcher_index + offset, 0), count - 1)
        return Transition(replace(state, matcher_index=index, rules_scroll=0))
    if state.rules_view == "recipes":
        count = len(
            list_recipes(
                category=None if state.recipe_category == "All" else state.recipe_category,
                search=state.recipe_query or None,
            )
        )
    elif state.rules_view == "history":
        count = len(state.learning_history)
    else:
        count = len(state.routing_rules.rules)
    if not count:
        return Transition(state)
    return Transition(replace(state, rule_index=min(max(state.rule_index + offset, 0), count - 1), rules_scroll=0))


def _create_rule_from_recipe(state: WorkbenchState) -> Transition:
    recipes = list_recipes(
        category=None if state.recipe_category == "All" else state.recipe_category,
        search=state.recipe_query or None,
    )
    if not recipes:
        return Transition(replace(state, status="No recipe is selected."))
    recipe = recipes[min(state.rule_index, len(recipes) - 1)]
    spec = get_recipe(recipe.id)
    rule_id = spec.default_rule_id
    existing_ids = {rule.id for rule in state.routing_rules.rules}
    suffix = 2
    while rule_id in existing_ids:
        rule_id = f"{spec.default_rule_id}-{suffix}"
        suffix += 1
    folders = tuple(
        folder.name for folder in state.folders if folder.selectable and folder.name != state.config_store_folder
    )
    action = spec.default_action
    destination = folders[0] if action is RuleAction.MOVE and folders else None
    if action is RuleAction.MOVE and destination is None:
        action = RuleAction.KEEP
    rule = materialize_recipe(
        recipe.id,
        rule_id=rule_id,
        action=action,
        destination=destination,
        match_at=state.routing_rules.default_match_at,
    )
    overlay = EditorOverlay(
        "rules.rule-editor",
        f"Create rule from {recipe.title} · TOML fields",
        rule_editor_text(rule, default_match_at=state.routing_rules.default_match_at),
        multiline=True,
    )
    return Transition(replace(state, mode=UiMode.EDIT, overlay=overlay, status=""))


def _selected_rule(state: WorkbenchState) -> RoutingRule | None:
    if not 0 <= state.rule_index < len(state.routing_rules.rules):
        return None
    return state.routing_rules.rules[state.rule_index]


def _selected_matcher(state: WorkbenchState) -> tuple[RoutingRule | None, RuleMatcher | None]:
    rule = _selected_rule(state)
    if rule is None or not 0 <= state.matcher_index < len(rule.matchers):
        return rule, None
    return rule, rule.matchers[state.matcher_index]


def _start_rule_mutation(state: WorkbenchState, request: RuleMutationRequest, status: str) -> Transition:
    if state.rule_operation_running:
        return Transition(replace(state, status="A rules operation is already running."))
    next_state = replace(
        state,
        mode=UiMode.NORMAL,
        overlay=None,
        rule_operation_running=True,
        status=status,
    )
    return Transition(next_state, (Effect("rules.mutate", request, _token(next_state)),))


def _open_learning_target(state: WorkbenchState) -> Transition:
    if not _opened_detail_matches(state):
        return Transition(replace(state, status="Open a message before learning from it."))
    if not state.rule_service_available:
        return Transition(replace(state, status="Load a valid local configuration before learning from a message."))
    if state.rules_error:
        return Transition(replace(state, status="Rules could not be loaded. Preview migration before learning."))
    if state.opened_message.folder == state.config_store_folder:
        return Transition(replace(state, status="The Config Ledger folder cannot be used as a learning example."))
    targets = tuple(rule.id for rule in state.routing_rules.rules if rule_supports_learning(rule))
    if not targets:
        return Transition(replace(state, status="No learnable semantic or recipe rules are available."))
    overlay = MenuOverlay("rules.learning-target", "Choose a target rule", targets)
    return Transition(replace(state, workspace=Workspace.RULES, mode=UiMode.MENU, overlay=overlay, status=""))


def _migration_has_delete(preview: object) -> bool:
    result = getattr(preview, "result", None)
    rules = getattr(getattr(result, "rules", None), "rules", ())
    return any(rule.action is RuleAction.DELETE for rule in rules)


def reduce_event(state: WorkbenchState, event: EffectEvent) -> Transition:
    if event.token.session_generation != state.session_generation:
        return Transition(state)
    if event.kind in {
        "mail.list_folders",
        "mail.folder_counts",
    }:
        if event.token.folder_generation != state.folder_generation:
            return Transition(state)
    if (
        event.kind in {"mail.list_messages", "mail.refresh_messages"}
        and event.token.folder_generation != state.folder_generation
    ):
        return Transition(state)
    if event.kind == "mail.get_message":
        if event.token.message_generation != state.message_generation or event.payload != state.opened_message:
            return Transition(state)
    if event.kind == "mail.evaluate":
        if (
            event.token.message_generation != state.message_generation
            or event.token.evaluation_generation != state.evaluation_generation
            or event.token.rules_generation != state.rules_generation
            or not isinstance(event.payload, EvaluationRequest)
            or event.payload.ref != state.opened_message
        ):
            return Transition(state)
    if event.kind in {"mail.analyze_images", "mail.analyze_remote_images"}:
        if (
            event.token.message_generation != state.message_generation
            or event.token.image_generation != state.image_generation
            or not isinstance(event.payload, ImageAnalysisRequest)
            or event.payload.ref != state.opened_message
        ):
            return Transition(state)
    if event.kind.startswith("rules.") and event.token.rules_generation != state.rules_generation:
        if event.kind == "rules.test":
            return Transition(
                replace(
                    state,
                    rule_test_running=False,
                    status="Rules changed while the test was running.",
                )
            )
        return Transition(state)
    if event.kind == "rules.test":
        if (
            event.token.message_generation != state.message_generation
            or not isinstance(event.payload, RuleTestRequest)
            or event.payload.ref != state.opened_message
        ):
            return Transition(
                replace(
                    state,
                    rule_test_running=False,
                    status="Rule test target changed; run the test again.",
                )
            )
    if event.kind == "rules.learn.propose":
        if (
            event.token.message_generation != state.message_generation
            or not isinstance(event.payload, RuleLearningRequest)
            or event.payload.ref != state.opened_message
        ):
            return Transition(
                replace(
                    state,
                    rule_operation_running=False,
                    status="Learning source changed; create a new proposal.",
                )
            )
    if event.kind.startswith(("config.ledger.", "system.")):
        return _reduce_config_system_event(state, event)
    if event.kind.startswith("jobs."):
        return _reduce_jobs_event(state, event)
    if event.error_type and event.kind.startswith("rules."):
        return Transition(
            replace(
                state,
                rule_operation_running=False,
                rule_test_running=False,
                status=f"Rules operation failed ({event.error_type}).",
            )
        )
    if event.error_type:
        if event.kind == "mail.refresh_messages":
            return Transition(state)
        if event.kind == "mail.evaluate":
            return Transition(
                replace(
                    state,
                    evaluation_running=False,
                    status=f"Rule evaluation failed ({event.error_type}).",
                )
            )
        if event.kind == "mail.apply":
            status = f"Message action failed ({event.error_type})."
            failed_state = replace(state, action_running=False, status=status)
            request = event.payload
            if isinstance(request, ApplyRequest) and request.plan.action in {RoutingAction.MOVE, RoutingAction.DELETE}:
                touched_folders = (request.ref.folder,)
                if request.plan.action is RoutingAction.MOVE and request.plan.destination:
                    touched_folders += (request.plan.destination,)
                close_open_message = state.opened_message == request.ref
                if not close_open_message and state.evaluation_ref == request.ref:
                    failed_state = replace(
                        failed_state,
                        evaluation_ref=None,
                        evaluation=None,
                        evaluation_origins=(),
                        evaluation_generation=state.evaluation_generation + 1,
                    )
                return _refresh_mail_after_mutation(
                    failed_state,
                    touched_folders=touched_folders,
                    close_open_message=close_open_message,
                )
            return Transition(failed_state)
        if event.kind in {"mail.analyze_images", "mail.analyze_remote_images"}:
            return Transition(
                replace(
                    state,
                    image_running=False,
                    status=f"Image analysis failed ({event.error_type}).",
                )
            )
        labels = {
            "mail.list_folders": "Could not load folders",
            "mail.folder_counts": "Could not refresh folder counts",
            "mail.list_messages": "Could not load messages",
            "mail.get_message": "Could not open message",
            "mail.create_folder": "Could not create folder",
            "mail.rename_folder": "Could not rename folder",
            "mail.delete_folder": "Could not delete folder",
        }
        label = labels.get(event.kind, "Operation failed")
        return Transition(
            replace(
                state,
                folder_mutation_running=(
                    False
                    if event.kind in {"mail.create_folder", "mail.rename_folder", "mail.delete_folder"}
                    else state.folder_mutation_running
                ),
                status=f"{label} ({event.error_type}).",
            )
        )
    if event.kind == "rules.mutate":
        outcome = event.result
        if not isinstance(outcome, RuleMutationOutcome):
            return Transition(
                replace(
                    state,
                    rule_operation_running=False,
                    status="Rules change returned an invalid result.",
                )
            )
        operation = event.payload.operation if isinstance(event.payload, RuleMutationRequest) else ""
        if outcome.changed_rule_id is None:
            return Transition(replace(state, rule_operation_running=False, status=outcome.detail))
        rules = outcome.rules
        selected_index = next(
            (index for index, rule in enumerate(rules.rules) if rule.id == outcome.changed_rule_id),
            min(state.rule_index, max(len(rules.rules) - 1, 0)),
        )
        matcher_operation = operation.startswith("matcher.")
        return Transition(
            replace(
                state,
                routing_rules=rules,
                rules_scroll=0,
                rules_error=None,
                rules_generation=state.rules_generation + 1,
                rule_index=selected_index,
                rules_view="matchers" if matcher_operation else "list",
                rule_operation_running=False,
                rule_test_running=False,
                rule_test_plan=None,
                evaluation_ref=None,
                evaluation=None,
                evaluation_origins=(),
                evaluation_running=False,
                evaluation_read_only=False,
                evaluation_generation=state.evaluation_generation + 1,
                learning_preview=None,
                learning_preview_ref=None,
                migration_preview=None,
                status=outcome.detail,
            )
        )
    if event.kind == "rules.migration.preview":
        outcome = event.result
        if not isinstance(outcome, RuleMigrationOutcome):
            return Transition(
                replace(
                    state,
                    rule_operation_running=False,
                    status="Migration preview returned an invalid result.",
                )
            )
        return Transition(
            replace(
                state,
                migration_preview=outcome.preview,
                rules_scroll=0,
                rules_view="migration",
                rule_operation_running=False,
                status="Migration preview is ready. Review warnings before applying.",
            )
        )
    if event.kind == "rules.migration.apply":
        outcome = event.result
        if not isinstance(outcome, RuleMigrationApplyOutcome):
            return Transition(
                replace(
                    state,
                    rule_operation_running=False,
                    status="Migration returned an invalid result.",
                )
            )
        return Transition(
            replace(
                state,
                routing_rules=outcome.rules,
                rules_scroll=0,
                rules_error=None,
                rules_generation=state.rules_generation + 1,
                rule_index=0,
                rules_view="list",
                rule_operation_running=False,
                migration_preview=None,
                learning_preview=None,
                learning_preview_ref=None,
                evaluation_ref=None,
                evaluation=None,
                evaluation_origins=(),
                evaluation_running=False,
                evaluation_read_only=False,
                evaluation_generation=state.evaluation_generation + 1,
                status=outcome.detail,
            )
        )
    if event.kind == "rules.test":
        outcome = event.result
        if not isinstance(outcome, RuleTestOutcome):
            return Transition(
                replace(
                    state,
                    rule_test_running=False,
                    status="Rule test returned an invalid result.",
                )
            )
        return Transition(
            replace(
                state,
                rule_test_plan=outcome.plan,
                rules_scroll=0,
                rule_test_running=False,
                rules_view="test",
                status=f"Rule test complete for {outcome.ref.folder} UID {outcome.ref.uid}. No action was applied.",
            )
        )
    if event.kind == "rules.learn.propose":
        outcome = event.result
        if not isinstance(outcome, RuleLearningOutcome):
            return Transition(
                replace(
                    state,
                    rule_operation_running=False,
                    status="Learning returned an invalid result.",
                )
            )
        return Transition(
            replace(
                state,
                learning_preview=outcome.preview,
                rules_scroll=0,
                learning_preview_ref=outcome.ref,
                rule_operation_running=False,
                rules_view="learning-preview",
                status="Learning proposal ready. Review it and save explicitly. No mail was routed.",
            )
        )
    if event.kind == "rules.learn.save":
        outcome = event.result
        if not isinstance(outcome, RuleLearningSaveOutcome):
            return Transition(
                replace(
                    state,
                    rule_operation_running=False,
                    status="Learning save returned an invalid result.",
                )
            )
        selected_index = next(
            (index for index, rule in enumerate(outcome.rules.rules) if rule.id == outcome.changed_rule_id),
            0,
        )
        return Transition(
            replace(
                state,
                routing_rules=outcome.rules,
                rules_scroll=0,
                rules_error=None,
                rules_generation=state.rules_generation + 1,
                rule_index=selected_index,
                rules_view="list",
                rule_operation_running=False,
                learning_preview=None,
                learning_preview_ref=None,
                evaluation_ref=None,
                evaluation=None,
                evaluation_origins=(),
                evaluation_running=False,
                evaluation_read_only=False,
                evaluation_generation=state.evaluation_generation + 1,
                status=f"{outcome.detail} No mail was routed.",
            )
        )
    if event.kind == "rules.discovery.suggestions":
        outcome = event.result
        if not isinstance(outcome, RuleDiscoverySuggestionsOutcome):
            return Transition(
                replace(
                    state,
                    rule_operation_running=False,
                    status="Matcher discovery suggestions returned an invalid result.",
                )
            )
        return Transition(
            replace(
                state,
                discovery_suggestions=outcome.suggestions,
                discovery_suggestion_rule_filter=outcome.rule_id,
                discovery_suggestion_index=0,
                discovery_example_index=0,
                rules_view="suggestions",
                rule_operation_running=False,
                status=(
                    f"{len(outcome.suggestions)} pending Matcher suggestions loaded."
                    if outcome.suggestions
                    else "No pending Matcher suggestions were found."
                ),
            )
        )
    if event.kind == "rules.discovery.accept" or event.kind == "rules.discovery.reject":
        outcome = event.result
        if not isinstance(outcome, RuleDiscoveryReviewOutcome):
            return Transition(
                replace(
                    state,
                    rule_operation_running=False,
                    status="Matcher discovery review returned an invalid result.",
                )
            )
        suggestion = next(
            (item for item in state.discovery_suggestions if item.proposal_id == outcome.proposal_id),
            None,
        )
        remaining = tuple(item for item in state.discovery_suggestions if item.proposal_id != outcome.proposal_id)
        changed_rules = outcome.rules
        selected_index = (
            min(state.rule_index, max(len(changed_rules.rules) - 1, 0)) if changed_rules else state.rule_index
        )
        if changed_rules is not None and suggestion is not None:
            selected_index = next(
                (index for index, rule in enumerate(changed_rules.rules) if rule.id == suggestion.rule_id),
                selected_index,
            )
        return Transition(
            replace(
                state,
                routing_rules=changed_rules if changed_rules is not None else state.routing_rules,
                rules_generation=state.rules_generation + (changed_rules is not None),
                rules_scroll=0,
                rule_index=selected_index,
                rules_view="suggestions",
                discovery_suggestions=remaining,
                discovery_suggestion_index=min(state.discovery_suggestion_index, max(len(remaining) - 1, 0)),
                discovery_example_index=0,
                rule_operation_running=False,
                evaluation_ref=None if changed_rules is not None else state.evaluation_ref,
                evaluation=None if changed_rules is not None else state.evaluation,
                evaluation_origins=() if changed_rules is not None else state.evaluation_origins,
                evaluation_generation=state.evaluation_generation + (changed_rules is not None),
                status=outcome.detail,
            )
        )
    if event.kind == "rules.history":
        outcome = event.result
        if not isinstance(outcome, RuleHistoryOutcome):
            return Transition(
                replace(
                    state,
                    rule_operation_running=False,
                    status="Learning history returned an invalid result.",
                )
            )
        return Transition(
            replace(
                state,
                learning_history=outcome.records,
                rules_scroll=0,
                rule_index=0,
                rule_operation_running=False,
                rules_view="history",
                status=f"{len(outcome.records)} local learning records loaded.",
            )
        )
    if event.kind == "rules.clear-suppression":
        if not event.result:
            return Transition(replace(state, rule_operation_running=False, status="Suppression was not found."))
        request = event.payload
        if not isinstance(request, ClearLearningSuppressionRequest):
            return Transition(
                replace(
                    state,
                    rule_operation_running=False,
                    status="Suppression request was invalid.",
                )
            )
        next_state = replace(
            state,
            rule_operation_running=True,
            status="Suppression cleared. Refreshing learning history…",
        )
        return Transition(
            next_state,
            (Effect("rules.history", RuleHistoryRequest(request.rule_id), _token(next_state)),),
        )
    if event.kind == "mail.evaluate":
        outcome = event.result
        if not isinstance(outcome, EvaluationOutcome):
            return Transition(
                replace(state, evaluation_running=False, status="Rule evaluation returned an invalid result.")
            )
        action = outcome.plan.action.value.replace("_", " ")
        winner = outcome.plan.winner_rule_id or "no matching rule"
        return Transition(
            replace(
                state,
                evaluation=outcome.plan,
                evaluation_ref=outcome.ref,
                evaluation_origins=outcome.matcher_origins,
                evaluation_read_only=False,
                evaluation_running=False,
                status=f"Rule evaluation complete: {winner} · {action}.",
            )
        )
    if event.kind == "mail.apply":
        outcome = event.result
        if not isinstance(outcome, ApplyOutcome):
            return Transition(replace(state, action_running=False, status="Message action returned an invalid result."))
        receipt = outcome.receipt
        status = receipt.detail
        if not status:
            status = (
                f"Applied {receipt.plan.action.value.upper()} to {outcome.ref.folder} UID {outcome.ref.uid}."
                if receipt.applied
                else f"No action was applied to {outcome.ref.folder} UID {outcome.ref.uid}."
            )
        action = receipt.plan.action
        if action in {RoutingAction.MOVE, RoutingAction.DELETE}:
            touched_folders = (outcome.ref.folder,)
            if action is RoutingAction.MOVE and receipt.plan.destination:
                touched_folders += (receipt.plan.destination,)
            close_open_message = state.opened_message == outcome.ref
            next_state = replace(state, action_running=False, status=status)
            if not close_open_message and state.evaluation_ref == outcome.ref:
                next_state = replace(
                    next_state,
                    evaluation_ref=None,
                    evaluation=None,
                    evaluation_origins=(),
                    evaluation_generation=state.evaluation_generation + 1,
                )
            return _refresh_mail_after_mutation(
                next_state,
                touched_folders=touched_folders,
                close_open_message=close_open_message,
            )

        clear_evaluation = state.evaluation_ref == outcome.ref
        return Transition(
            replace(
                state,
                action_running=False,
                evaluation_ref=None if clear_evaluation else state.evaluation_ref,
                evaluation=None if clear_evaluation else state.evaluation,
                evaluation_origins=() if clear_evaluation else state.evaluation_origins,
                evaluation_generation=(
                    state.evaluation_generation + 1 if clear_evaluation else state.evaluation_generation
                ),
                status=status,
            )
        )
    if event.kind in {"mail.analyze_images", "mail.analyze_remote_images"}:
        outcome = event.result
        if not isinstance(outcome, ImageAnalysisOutcome):
            return Transition(replace(state, image_running=False, status="Image analysis returned an invalid result."))
        if event.kind == "mail.analyze_remote_images":
            report = outcome.report
            skipped = getattr(report, "skipped", 0) + len(outcome.fetch_skips)
            status = (
                f"Remote image analysis complete: {outcome.images_loaded or 0} fetched, "
                f"{getattr(report, 'analyzed', 0)} analyzed, "
                f"{skipped} skipped. Informational only."
            )
            return Transition(
                replace(
                    state,
                    remote_image_report=report,
                    images_loaded=outcome.images_loaded,
                    remote_image_skips=outcome.fetch_skips,
                    image_running=False,
                    status=status,
                )
            )
        report = outcome.report
        status = (
            f"Embedded image analysis complete: {getattr(report, 'analyzed', 0)} analyzed, "
            f"{getattr(report, 'skipped', 0)} skipped. Informational only."
        )
        return Transition(replace(state, image_report=report, image_running=False, status=status))
    if event.kind == "mail.list_folders":
        folders = tuple(event.result or ())
        selected_folder = state.selected_folder
        if selected_folder is not None and not any(
            folder.name == selected_folder and folder.selectable for folder in folders
        ):
            selected_folder = None
        folder_index = next(
            (index for index, folder in enumerate(folders) if folder.name == selected_folder),
            min(state.folder_index, max(len(folders) - 1, 0)),
        )
        next_state = replace(
            state,
            folders=folders,
            selected_folder=selected_folder,
            folder_index=folder_index,
            status=f"{len(folders)} folders loaded.",
        )
        effects = [
            Effect(
                "mail.folder_counts",
                tuple(folder.name for folder in folders if folder.selectable),
                _token(next_state),
            )
        ]
        if selected_folder is not None:
            effects.append(
                Effect(
                    "mail.list_messages",
                    _message_page_request(selected_folder, state.page, state.server_search_query),
                    _token(next_state),
                )
            )
        return Transition(next_state, tuple(effects))
    if event.kind == "mail.folder_counts":
        counts = event.result or {}
        folders = tuple(
            replace(folder, total=counts[folder.name][0], unread=counts[folder.name][1])
            if folder.name in counts
            else folder
            for folder in state.folders
        )
        return Transition(replace(state, folders=folders))
    if event.kind in {"mail.list_messages", "mail.refresh_messages"}:
        return _apply_message_page(
            state,
            event.result,
            preserve_status=event.kind == "mail.refresh_messages",
        )
    if event.kind == "mail.get_message":
        return Transition(
            replace(
                state,
                opened_detail=event.result,
                detail_view=MessageSection.BODY,
                expanded_detail_sections=frozenset({MessageSection.BODY}),
                detail_scroll=0,
                status="Message opened read-only.",
            )
        )
    if event.kind in {"mail.create_folder", "mail.rename_folder", "mail.delete_folder"}:
        selected_folder = state.selected_folder
        folder_index = state.folder_index
        if event.kind == "mail.rename_folder" and selected_folder == event.payload.source:
            selected_folder = event.payload.destination
        if event.kind == "mail.delete_folder" and selected_folder == event.payload.name:
            candidates = tuple(
                (index, folder)
                for index, folder in enumerate(state.folders)
                if folder.name != event.payload.name and folder.selectable
            )
            if candidates:
                folder_index, next_folder = min(
                    candidates,
                    key=lambda item: (abs(item[0] - state.folder_index), item[0]),
                )
                selected_folder = next_folder.name
            else:
                selected_folder = None
                folder_index = 0
        generation = state.folder_generation + 1
        clear_message = (event.kind == "mail.rename_folder" and state.selected_folder == event.payload.source) or (
            event.kind == "mail.delete_folder" and state.selected_folder == event.payload.name
        )
        page = (
            replace(
                state.page,
                folder=selected_folder,
                uidvalidity=None,
                offset=0,
                total=0,
                has_previous=False,
                has_next=False,
            )
            if clear_message
            else state.page
        )
        next_state = replace(
            state,
            folder_mutation_running=False,
            selected_folder=selected_folder,
            folder_index=folder_index,
            folders=(),
            page=page,
            rows=() if clear_message else state.rows,
            message_index=0 if clear_message else state.message_index,
            highlighted_message=None if clear_message else state.highlighted_message,
            opened_message=None if clear_message else state.opened_message,
            opened_detail=None if clear_message else state.opened_detail,
            detail_view=MessageSection.BODY if clear_message else state.detail_view,
            expanded_detail_sections=(
                frozenset({MessageSection.BODY}) if clear_message else state.expanded_detail_sections
            ),
            detail_scroll=0 if clear_message else state.detail_scroll,
            evaluation_ref=None if clear_message else state.evaluation_ref,
            evaluation=None if clear_message else state.evaluation,
            message_generation=state.message_generation + int(clear_message),
            evaluation_generation=state.evaluation_generation + int(clear_message),
            image_generation=state.image_generation + int(clear_message),
            evaluation_origins=() if clear_message else state.evaluation_origins,
            evaluation_running=False if clear_message else state.evaluation_running,
            evaluation_read_only=False if clear_message else state.evaluation_read_only,
            image_report=None if clear_message else state.image_report,
            remote_image_report=None if clear_message else state.remote_image_report,
            remote_image_skips=() if clear_message else state.remote_image_skips,
            images_loaded=None if clear_message else state.images_loaded,
            image_running=False if clear_message else state.image_running,
            folder_generation=generation,
            status="Folder change completed. Refreshing folders…",
        )
        return Transition(next_state, (Effect("mail.list_folders", None, _token(next_state)),))
    return Transition(state)


def _adopt_session_snapshot(state: WorkbenchState, snapshot: object | None) -> WorkbenchState:
    from ..application.session import SessionSnapshot

    if not isinstance(snapshot, SessionSnapshot):
        return state
    return replace(
        state,
        connection_status=snapshot.status.value,
        account_key=snapshot.account_key,
        routing_rules=snapshot.routing_rules,
        rules_error=snapshot.rules_error_type,
        rule_service_available=snapshot.rule_service_available,
        config_store_folder=snapshot.config_store_folder,
    )


def _reduce_config_system_event(state: WorkbenchState, event: EffectEvent) -> Transition:
    if event.error_type:
        if event.kind.startswith("config.ledger."):
            return Transition(
                replace(
                    state,
                    config_ledger_loading=False,
                    config_ledger_mutation_running=False,
                    config_ledger_pending_pull=None,
                    status=f"Config Ledger operation failed ({event.error_type}).",
                )
            )
        return Transition(
            replace(
                state,
                system_operation_running=False,
                system_doctor_loading=False,
                status=f"System operation failed ({event.error_type}).",
            )
        )
    if event.kind == "config.ledger.load":
        from .config_ledger import ConfigLedgerToolsOutcome

        outcome = event.result
        if not isinstance(outcome, ConfigLedgerToolsOutcome):
            return Transition(
                replace(
                    state,
                    config_ledger_loading=False,
                    status="Config Ledger returned an invalid tool list.",
                )
            )
        index = min(state.config_ledger_tool_index, max(len(outcome.tools) - 1, 0))
        return Transition(
            replace(
                state,
                config_ledger_tools=outcome.tools,
                config_ledger_tool_index=index,
                config_ledger_loading=False,
                status=f"Loaded {len(outcome.tools)} Config Ledger tool(s).",
            )
        )
    if event.kind == "config.ledger.versions":
        from .config_ledger import ConfigLedgerVersionsOutcome

        outcome = event.result
        if not isinstance(outcome, ConfigLedgerVersionsOutcome):
            return Transition(
                replace(
                    state,
                    config_ledger_loading=False,
                    status="Config Ledger returned an invalid versions list.",
                )
            )
        return Transition(
            replace(
                state,
                config_ledger_versions=outcome.versions,
                config_ledger_selected_tool=outcome.tool,
                config_ledger_selected_version=(outcome.versions[0].meta.version_id if outcome.versions else None),
                config_ledger_version_index=0,
                config_ledger_view="versions",
                config_ledger_loading=False,
                status=f"Loaded {len(outcome.versions)} version(s) for {outcome.tool}.",
            )
        )
    if event.kind == "config.ledger.text":
        from .config_ledger import ConfigLedgerTextOutcome

        outcome = event.result
        if not isinstance(outcome, ConfigLedgerTextOutcome):
            return Transition(
                replace(
                    state,
                    config_ledger_loading=False,
                    status="Config Ledger returned an invalid text view.",
                )
            )
        return Transition(
            replace(
                state,
                config_ledger_selected_tool=outcome.tool,
                config_ledger_view="text",
                config_ledger_text_title=outcome.title,
                config_ledger_text=outcome.text,
                config_ledger_scroll=0,
                config_ledger_loading=False,
                status="Config Ledger text loaded. Sensitive values, when detected, are hidden.",
            )
        )
    if event.kind == "config.ledger.pull.preview":
        from .config_ledger import ConfigPullPreviewOutcome

        outcome = event.result
        if not isinstance(outcome, ConfigPullPreviewOutcome):
            return Transition(
                replace(
                    state,
                    config_ledger_loading=False,
                    status="Config Ledger returned an invalid pull preview.",
                )
            )
        token = outcome.token
        lines = [
            f"Tool: {token.tool}",
            f"Version: {token.version_id}",
            f"Target: {token.target}",
            "The target exists and will be overwritten." if token.target_exists else "The target does not exist yet.",
            "Snapshot already matches the target; no write is needed."
            if token.already_up_to_date
            else "Review the safe preview below.",
        ]
        lines.extend(outcome.diff.splitlines()[:16])
        if len(outcome.diff.splitlines()) > 16:
            lines.append("[Preview truncated.]")
        active = getattr(state.system_info, "config_path", None)
        if active and token.target.resolve() == Path(active).expanduser().resolve():
            lines.append("This is the active configuration. Applying it reloads and disconnects the session.")
        overlay = ConfirmOverlay(
            "Confirm Config Ledger pull",
            tuple(lines),
            "config.pull.apply",
            token,
            destructive=token.target_exists,
        )
        return Transition(
            replace(
                state,
                mode=UiMode.CONFIRM,
                overlay=overlay,
                config_ledger_pending_pull=token,
                config_ledger_loading=False,
                status="",
            )
        )
    if event.kind in {"config.ledger.push", "config.ledger.pull.apply"}:
        from .config_ledger import ConfigLedgerMutationOutcome

        outcome = event.result
        if not isinstance(outcome, ConfigLedgerMutationOutcome):
            return Transition(
                replace(
                    state,
                    config_ledger_mutation_running=False,
                    status="Config Ledger returned an invalid mutation result.",
                )
            )
        state = _adopt_session_snapshot(state, outcome.snapshot)
        info = outcome.info or state.system_info
        connected = getattr(info, "session_status", state.connection_status) == "CONNECTED"
        settings = getattr(info, "settings", None)
        config_store = getattr(settings, "config_store", None)
        return Transition(
            replace(
                state,
                config_ledger_tools=outcome.tools,
                config_ledger_mutation_running=False,
                config_ledger_pending_pull=None,
                system_info=info,
                connection_status=getattr(info, "session_status", state.connection_status),
                routing_rules=outcome.routing_rules if outcome.routing_rules is not None else state.routing_rules,
                config_store_folder=getattr(config_store, "folder", None),
                folders=state.folders if connected else (),
                selected_folder=state.selected_folder if connected else None,
                page=state.page if connected else PageState(),
                rows=state.rows if connected else (),
                folder_index=state.folder_index if connected else 0,
                message_index=state.message_index if connected else 0,
                opened_message=state.opened_message if connected else None,
                opened_detail=state.opened_detail if connected else None,
                evaluation_ref=None if not connected else state.evaluation_ref,
                evaluation=None if not connected else state.evaluation,
                evaluation_running=False if not connected else state.evaluation_running,
                action_running=False if not connected else state.action_running,
                status=outcome.message,
            )
        )
    if event.kind == "system.doctor":
        return Transition(
            replace(
                state,
                system_doctor_loading=False,
                system_doctor_rows=tuple(event.result or ()),
                status=f"Doctor completed for {len(event.result or ())} source folder(s).",
            )
        )
    if event.kind.startswith("system."):
        from .system import SystemOutcome

        outcome = event.result
        if not isinstance(outcome, SystemOutcome):
            return Transition(
                replace(
                    state,
                    system_operation_running=False,
                    status="System returned an invalid operation result.",
                )
            )
        state = _adopt_session_snapshot(state, outcome.snapshot)
        connected = outcome.info.session_status == "CONNECTED"
        config_store = getattr(getattr(outcome.info, "settings", None), "config_store", None)
        next_state = replace(
            state,
            system_info=outcome.info,
            system_operation_running=False,
            connection_status=outcome.info.session_status,
            routing_rules=outcome.routing_rules if outcome.routing_rules is not None else state.routing_rules,
            config_store_folder=getattr(config_store, "folder", None),
            system_effective_config=outcome.effective_config,
            folders=state.folders if connected else (),
            selected_folder=state.selected_folder if connected else None,
            page=state.page if connected else PageState(),
            rows=state.rows if connected else (),
            folder_index=state.folder_index if connected else 0,
            message_index=state.message_index if connected else 0,
            opened_message=state.opened_message if connected else None,
            opened_detail=state.opened_detail if connected else None,
            evaluation_ref=None,
            evaluation=None,
            evaluation_running=False,
            action_running=False,
            system_doctor_rows=(),
            system_doctor_loading=False,
            status=outcome.message,
        )
        if outcome.operation == "connect" and outcome.success:
            next_state = replace(
                next_state,
                folder_generation=next_state.folder_generation + 1,
                status="Connected. Loading folders…",
            )
            return Transition(next_state, (Effect("mail.list_folders", None, _token(next_state)),))
        return Transition(next_state)
    return Transition(state)


def _progress_page_request_matches(state: WorkbenchState, event: EffectEvent) -> bool:
    request = event.payload
    errors = event.kind == "jobs.progress.errors"
    return (
        isinstance(request, ProgressPageRequest)
        and request.errors == errors
        and state.jobs_view == ("errors" if errors else "detail")
        and request.run_id == state.selected_progress_run_id
        and request.offset == (state.progress_errors_offset if errors else state.progress_results_offset)
    )


def _reduce_jobs_event(state: WorkbenchState, event: EffectEvent) -> Transition:
    if event.error_type:
        if event.kind == "jobs.rule-run.history":
            overlay = state.overlay
            if (
                state.mode is UiMode.FORM
                and isinstance(overlay, RuleRunOverlay)
                and event.payload == overlay.history_request
            ):
                return Transition(replace(state, overlay=replace(overlay, history_loading=False)))
            return Transition(state)
        if event.kind == "jobs.rule-run.preflight":
            payload = event.payload
            if not isinstance(payload, RuleRunEffectRequest) or payload.request_id != state.pending_rule_run_id:
                return Transition(state)
            return Transition(
                replace(
                    state,
                    rule_run_preflight_running=False,
                    pending_rule_run=None,
                    pending_rule_run_id=None,
                    status=f"Rule-run preflight failed ({event.error_type}). No messages were changed.",
                )
            )
        if event.kind == "jobs.rule-run.execute":
            payload = event.payload
            job_id = getattr(payload, "job_id", None)
            job = next((item for item in state.jobs if item.id == job_id), None)
            if job is None:
                return Transition(state)
            applying = bool(getattr(job.request, "apply", False))
            updated = replace(
                job,
                status="failed",
                updated_at=timestamp_now(),
                error_title=f"Rule run failed ({event.error_type})",
                error_detail=(
                    "Previously confirmed actions may already have completed. "
                    "Inspect durable progress and mailbox state before retrying."
                    if applying
                    else "No actions were applied. Check the connection and rule configuration before retrying."
                ),
            )
            next_state = replace(
                state,
                jobs=tuple(updated if item.id == job_id else item for item in state.jobs),
                status=updated.error_title or "Rule run failed.",
            )
            if applying:
                touched_folders = _rule_run_potential_touched_folders(payload, job.request)
                source_folders = set(getattr(job.request, "folders", ()))
                opened = state.opened_message
                close_open_message = opened is not None and opened.folder in source_folders
                return _refresh_mail_after_mutation(
                    next_state,
                    touched_folders=touched_folders,
                    close_open_message=close_open_message,
                )
            return Transition(next_state)
        if event.kind == "jobs.progress.load" and event.payload == state.progress_load_id:
            return Transition(
                replace(
                    state,
                    jobs_loading=False,
                    progress_load_id=None,
                    status=f"Progress unavailable ({event.error_type}).",
                )
            )
        if event.kind in {"jobs.progress.inspect", "jobs.progress.errors"} and _progress_page_request_matches(
            state, event
        ):
            return Transition(
                replace(
                    state,
                    job_detail_loading=False,
                    status=f"Stored progress query failed ({event.error_type}).",
                )
            )
        if event.kind == "jobs.progress.reset":
            return Transition(replace(state, jobs_loading=False, status=f"Progress reset failed ({event.error_type})."))
        return Transition(state)

    if event.kind == "jobs.rule-run.history":
        overlay = state.overlay
        if (
            state.mode is not UiMode.FORM
            or not isinstance(overlay, RuleRunOverlay)
            or event.payload != overlay.history_request
            or not isinstance(event.result, MessageCheckSummary)
        ):
            return Transition(state)
        return Transition(
            replace(
                state,
                overlay=replace(
                    overlay,
                    history_summary=event.result,
                    history_loading=False,
                ),
            )
        )
    if event.kind == "jobs.rule-run.preflight":
        payload = event.payload
        outcome = event.result
        if (
            not isinstance(payload, RuleRunEffectRequest)
            or payload.request_id != state.pending_rule_run_id
            or not isinstance(outcome, RuleRunPreflightOutcome)
        ):
            return Transition(state)
        if event.token.rules_generation != state.rules_generation:
            return Transition(
                replace(
                    state,
                    rule_run_preflight_running=False,
                    pending_rule_run=None,
                    pending_rule_run_id=None,
                    status="Rules changed during preflight. Start the rule run again.",
                )
            )
        if outcome.blocked_detail:
            return Transition(
                replace(
                    state,
                    rule_run_preflight_running=False,
                    pending_rule_run=None,
                    pending_rule_run_id=None,
                    status=f"Rule-run preflight blocked: {outcome.blocked_detail}",
                )
            )
        if getattr(payload.request, "apply", False):
            folders = tuple(getattr(payload.request, "folders", ()))
            lines = (
                f"Source folders: {', '.join(folders)}",
                f"Rule scope: {getattr(payload.request, 'rule_scope', None) or 'all enabled rules'}",
                f"Limit: {getattr(payload.request, 'limit', None) or 'unlimited'}",
                f"Sort: {getattr(payload.request, 'sort', 'oldest')}",
                *outcome.summary,
                "Read-only preflight passed. Applying can move or delete messages.",
            )
            if outcome.requires_delete:
                lines += ("Configured DELETE actions require separate authorization with d, then confirmation with y.",)
            overlay = ConfirmOverlay(
                "Confirm rule run",
                lines,
                "jobs.rule-run.apply",
                payload,
                destructive=outcome.requires_delete,
            )
            return Transition(
                replace(
                    state,
                    mode=UiMode.CONFIRM,
                    overlay=overlay,
                    rule_run_preflight_running=False,
                    status="",
                )
            )
        return _start_rule_job(state, payload)

    if event.kind == "jobs.rule-run.progress":
        batch = event.result
        if not isinstance(batch, JobProgressBatch):
            return Transition(state)
        job = next((item for item in state.jobs if item.id == batch.job_id), None)
        if job is None:
            return Transition(state)
        progress = dict(job.progress)
        progress.update(batch.progress)
        updated = replace(
            job,
            progress=tuple(progress.items()),
            updated_at=timestamp_now(),
        ).with_result_batch(batch.rows)
        viewing_job = (
            state.workspace is Workspace.JOBS
            and state.jobs_view in {"detail", "errors"}
            and state.selected_progress_run_id is None
            and selected_job_item(state) is job
        )
        job_scroll = state.job_scroll
        new_rows = state.job_new_rows_while_paused
        dropped_rows = updated.row_count_dropped - job.row_count_dropped
        if viewing_job and state.job_follow_tail:
            job_scroll = 0
            new_rows = 0
        elif viewing_job:
            job_scroll = max(state.job_scroll - dropped_rows, 0)
            if state.jobs_view == "errors":
                new_rows += sum(bool(row.error_code) for row in batch.rows)
            else:
                new_rows += len(batch.rows)
        return Transition(
            replace(
                state,
                jobs=tuple(updated if item.id == job.id else item for item in state.jobs),
                job_scroll=job_scroll,
                job_new_rows_while_paused=new_rows,
            )
        )

    if event.kind == "jobs.rule-run.execute":
        outcome = event.result
        if not isinstance(outcome, RuleRunExecutionOutcome):
            return Transition(state)
        job = next((item for item in state.jobs if item.id == outcome.job_id), None)
        if job is None:
            return Transition(state)
        result = outcome.result
        reports = tuple((folder, clean.report) for folder, clean in getattr(result, "results", ()))
        progress = tuple((folder, report.run) for folder, report in reports)
        ambiguous = any(report.stopped_on_ambiguous_move for _folder, report in reports)
        stopped = any(report.stopped_by_user for _folder, report in reports) or len(reports) < len(
            getattr(job.request, "folders", ())
        )
        if ambiguous:
            status = "failed"
            error_title = "Rule run stopped for MOVE reconciliation"
            error_detail = (
                "A MOVE outcome is ambiguous. Reconcile mailbox state before continuing; "
                "previously confirmed moves remain applied."
            )
        elif stopped:
            status = "stopped"
            error_title = None
            error_detail = None
        else:
            status = "completed"
            error_title = None
            error_detail = None
        updated = replace(
            job,
            status=status,
            progress=progress or job.progress,
            updated_at=timestamp_now(),
            error_title=error_title,
            error_detail=error_detail,
        )
        folders = ", ".join(getattr(job.request, "folders", ())) or "no folders"
        processed_count = sum(getattr(report, "processed_count", 0) for _folder, report in reports)
        discovered_count = sum(getattr(report, "discovered_count", 0) for _folder, report in reports)
        skipped_history_count = sum(getattr(report, "skipped_history_count", 0) for _folder, report in reports)
        discovery_candidate_groups = sum(
            getattr(report, "discovery_candidate_groups", 0) for _folder, report in reports
        )
        discovery_repeated_groups = sum(getattr(report, "discovery_repeated_groups", 0) for _folder, report in reports)
        discovery_conflicts = sum(getattr(report, "discovery_conflicts", 0) for _folder, report in reports)
        discovery_checks = sum(getattr(report, "discovery_checks", 0) for _folder, report in reports)
        discovery_suggestions = sum(getattr(report, "discovery_suggestions", 0) for _folder, report in reports)
        discovery_deferred = sum(getattr(report, "discovery_deferred", 0) for _folder, report in reports)
        discovery_proposal_ids = tuple(
            dict.fromkeys(
                proposal_id
                for _folder, report in reports
                for proposal_id in getattr(report, "discovery_proposal_ids", ())
            )
        )
        updated = replace(
            updated,
            discovery_candidate_groups=discovery_candidate_groups,
            discovery_repeated_groups=discovery_repeated_groups,
            discovery_conflicts=discovery_conflicts,
            discovery_checks=discovery_checks,
            discovery_suggestions=discovery_suggestions,
            discovery_deferred=discovery_deferred,
            discovery_proposal_ids=discovery_proposal_ids,
        )
        if getattr(job.request, "purpose", "route") == "discover":
            message = (
                f"Matcher discovery {status}: {folders}; processed={processed_count} scanned={discovered_count} "
                f"groups={discovery_candidate_groups} repeated={discovery_repeated_groups} "
                f"checks={discovery_checks} suggestions={discovery_suggestions} "
                f"deferred={discovery_deferred} conflicts={discovery_conflicts}"
            )
        else:
            message = (
                f"Rule run {status}: {folders}; processed={processed_count} "
                f"discovered={discovered_count} skipped_history={skipped_history_count}"
            )
        next_state = replace(
            state,
            jobs=tuple(updated if item.id == job.id else item for item in state.jobs),
            status=message,
        )
        if getattr(job.request, "apply", False):
            touched_folders = tuple(getattr(result, "touched_folders", ()) or ())
            if not touched_folders:
                touched_folders = tuple(getattr(job.request, "folders", ()))
            source_folders = set(getattr(job.request, "folders", ()))
            opened = state.opened_message
            close_open_message = opened is not None and opened.folder in source_folders.intersection(touched_folders)
            return _refresh_mail_after_mutation(
                next_state,
                touched_folders=touched_folders,
                close_open_message=close_open_message,
            )
        return Transition(next_state)

    if event.kind == "jobs.stop":
        return Transition(state)
    if event.kind == "jobs.progress.load":
        outcome = event.result
        if event.payload != state.progress_load_id or not isinstance(outcome, ProgressRunsOutcome):
            return Transition(state)
        return Transition(
            replace(
                state,
                jobs_loading=False,
                progress_load_id=None,
                progress_runs=outcome.runs,
                progress_database_path=outcome.database_path,
                job_index=min(state.job_index, max(len(job_items(replace(state, progress_runs=outcome.runs))) - 1, 0)),
                status=f"Loaded {len(outcome.runs)} saved progress run(s).",
            )
        )
    if event.kind == "jobs.progress.inspect":
        outcome = event.result
        if (
            not _progress_page_request_matches(state, event)
            or not isinstance(outcome, ProgressInspectOutcome)
            or outcome.run_id != state.selected_progress_run_id
            or outcome.offset != state.progress_results_offset
            or outcome.limit != PROGRESS_RESULT_PAGE_SIZE
            or len(outcome.results) > PROGRESS_RESULT_PAGE_SIZE
        ):
            return Transition(state)
        return Transition(
            replace(
                state,
                job_detail_loading=False,
                progress_results=outcome.results,
                progress_results_offset=outcome.offset,
                progress_results_total=outcome.total,
                status=f"Loaded {len(outcome.results)} of {outcome.total} stored result(s).",
            )
        )
    if event.kind == "jobs.progress.errors":
        outcome = event.result
        if (
            not _progress_page_request_matches(state, event)
            or not isinstance(outcome, ProgressErrorsOutcome)
            or outcome.run_id != state.selected_progress_run_id
            or outcome.offset != state.progress_errors_offset
            or outcome.limit != PROGRESS_RESULT_PAGE_SIZE
            or len(outcome.errors) > PROGRESS_RESULT_PAGE_SIZE
        ):
            return Transition(state)
        return Transition(
            replace(
                state,
                job_detail_loading=False,
                progress_errors=outcome.errors,
                progress_errors_offset=outcome.offset,
                progress_errors_total=outcome.total,
                status=f"Loaded {len(outcome.errors)} of {outcome.total} stored error(s).",
            )
        )
    if event.kind == "jobs.progress.reset":
        outcome = event.result
        if not isinstance(outcome, ProgressResetOutcome):
            return Transition(replace(state, jobs_loading=False, status="Progress reset returned an invalid result."))
        next_state = replace(
            state,
            jobs_loading=False,
            progress_results=(),
            progress_results_offset=0,
            progress_results_total=0,
            progress_errors=(),
            progress_errors_offset=0,
            progress_errors_total=0,
            selected_progress_run_id=None,
            jobs_notice=f"Deleted {outcome.deleted} progress run(s) for {outcome.folder}.",
        )
        return _load_progress(
            replace(next_state, status=f"Deleted {outcome.deleted} progress run(s) for {outcome.folder}.")
        )
    return Transition(state)
