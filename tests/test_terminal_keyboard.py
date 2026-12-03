import asyncio
from dataclasses import replace
from pathlib import Path

from prompt_toolkit.input import create_pipe_input
from prompt_toolkit.layout import HSplit, VSplit
from prompt_toolkit.output import DummyOutput

from imapledger.application.session import AppSession, SessionState
from imapledger.config import AuthSource, ImapAuthSettings, ImapSettings, Settings, write_settings
from imapledger.credentials import ResolvedCredential
from imapledger.mailbox import FolderInfo
from imapledger.terminal.actions import action_for_key, resolve_key
from imapledger.terminal.app import TerminalRuntime
from imapledger.terminal.reducer import reduce
from imapledger.terminal.state import EditorOverlay, MailPanel, PageState, UiMode, WorkbenchState, Workspace
from imapledger.terminal.system import ConnectRequest


def _run_keys(session: AppSession, keys: str) -> TerminalRuntime:
    with create_pipe_input() as pipe_input:
        runtime = TerminalRuntime(session, input=pipe_input, output=DummyOutput())
        pipe_input.send_text(keys)
        asyncio.run(runtime.run_async())
    return runtime


def test_s_from_mail_opens_labeled_prompt_connect_and_clears_buffer(tmp_path: Path) -> None:
    config = tmp_path / "imapledger.toml"
    settings = Settings(
        imap=ImapSettings(
            host="imap.example.org",
            username="reader",
            auth=ImapAuthSettings(source=AuthSource.PROMPT),
        )
    )
    write_settings(settings, config)
    session = AppSession(config)
    assert session.load_local() is SessionState.DISCONNECTED

    async def scenario() -> TerminalRuntime:
        with create_pipe_input() as pipe_input:
            runtime = TerminalRuntime(session, input=pipe_input, output=DummyOutput())
            effects = []
            runtime._start_effects = effects.extend
            pipe_input.send_text("ssecret-password\nq")
            await runtime.run_async()
            assert runtime.state.workspace is Workspace.MAIL
            assert runtime.state.overlay is None
            assert runtime._secret_buffer.text == ""
            assert effects[0].kind == "system.connect"
            assert isinstance(effects[0].payload, ConnectRequest)
            assert effects[0].payload.secret == "secret-password"
            effects[0].payload.clear()
            runtime.close()
            return runtime

    runtime = asyncio.run(scenario())
    assert runtime.state.quitting


def test_disconnected_terminal_starts_and_q_quits(tmp_path: Path) -> None:
    session = AppSession(tmp_path / "missing-config.toml")
    assert session.load_local() is SessionState.NO_CONFIG

    runtime = _run_keys(session, "2q")

    assert runtime.state.workspace is Workspace.RULES
    assert runtime.state.quitting
    runtime.close()


def test_named_workspace_sequences_and_gg_navigation(tmp_path: Path) -> None:
    for key, workspace in (
        ("m", Workspace.MAIL),
        ("r", Workspace.RULES),
        ("j", Workspace.JOBS),
        ("c", Workspace.CONFIG_LEDGER),
        ("s", Workspace.SYSTEM),
    ):
        session = AppSession(tmp_path / f"{key}-config.toml")
        session.load_local()
        runtime = _run_keys(session, f"g{key}q")
        assert runtime.state.workspace is workspace
        assert runtime.state.quitting
        runtime.close()

    async def first_item() -> TerminalRuntime:
        session = AppSession(tmp_path / "first-item-config.toml")
        session.load_local()
        with create_pipe_input() as pipe_input:
            runtime = TerminalRuntime(session, input=pipe_input, output=DummyOutput())
            runtime.state = replace(
                runtime.state,
                folders=(
                    FolderInfo("INBOX", ".", frozenset(), None, None),
                    FolderInfo("Archive", ".", frozenset(), None, None),
                ),
                folder_index=1,
            )
            pipe_input.send_text("ggq")
            await runtime.run_async()
            assert runtime.state.folder_index == 0
            assert runtime.state.quitting
            runtime.close()
            return runtime

    asyncio.run(first_item())


def test_pending_key_sequence_feedback_and_escape_cancellation(tmp_path: Path) -> None:
    from imapledger.terminal.components.status import status_line

    async def scenario() -> TerminalRuntime:
        session = AppSession(tmp_path / "sequence-cancel-config.toml")
        session.load_local()
        with create_pipe_input() as pipe_input:
            runtime = TerminalRuntime(session, input=pipe_input, output=DummyOutput())
            runtime._key_sequence_timeout = 2.0
            task = asyncio.create_task(runtime.run_async())
            pipe_input.send_text("g")
            await asyncio.sleep(0.05)
            assert runtime.state.pending_key_sequence == ("g",)
            rendered_status = "".join(text for _, text in status_line(runtime.state, width=80))
            assert "g …" in rendered_status
            pipe_input.send_text("\x1b")
            await asyncio.sleep(0.6)
            assert not runtime.state.pending_key_sequence
            pipe_input.send_text("q")
            await task
            runtime.close()
            return runtime

    runtime = asyncio.run(scenario())
    assert runtime.state.quitting


def test_pending_key_sequence_expires(tmp_path: Path) -> None:
    async def scenario() -> TerminalRuntime:
        session = AppSession(tmp_path / "sequence-timeout-config.toml")
        session.load_local()
        with create_pipe_input() as pipe_input:
            runtime = TerminalRuntime(session, input=pipe_input, output=DummyOutput())
            runtime._key_sequence_timeout = 0.02
            task = asyncio.create_task(runtime.run_async())
            pipe_input.send_text("g")
            await asyncio.sleep(0.08)
            assert not runtime.state.pending_key_sequence
            pipe_input.send_text("q")
            await task
            runtime.close()
            return runtime

    runtime = asyncio.run(scenario())
    assert runtime.state.quitting



def test_unrecognized_key_sequence_does_not_dispatch_as_a_shortcut(tmp_path: Path) -> None:
    session = AppSession(tmp_path / "sequence-invalid-config.toml")
    session.load_local()

    runtime = _run_keys(session, "g?q")

    assert runtime.state.status == "Unknown key sequence: g ?."
    assert runtime.state.quitting
    runtime.close()


def test_palette_searches_and_dispatches_registered_workspace_key(tmp_path: Path) -> None:
    session = AppSession(tmp_path / "missing-config.toml")
    session.load_local()

    runtime = _run_keys(session, ":4\nq")

    assert runtime.state.workspace is Workspace.CONFIG_LEDGER
    assert runtime.state.quitting
    runtime.close()


def test_palette_dispatches_system_workspace(tmp_path: Path) -> None:
    session = AppSession(tmp_path / "missing-config.toml")
    session.load_local()

    runtime = _run_keys(session, ":5\nq")

    assert runtime.state.workspace is Workspace.SYSTEM
    assert runtime.state.quitting
    runtime.close()


def test_jobs_workspace_renders_for_disconnected_sessions(tmp_path: Path) -> None:
    session = AppSession(tmp_path / "missing-config.toml")
    session.load_local()

    runtime = _run_keys(session, "3q")

    assert runtime.state.workspace is Workspace.JOBS
    assert runtime.state.quitting
    assert not runtime.state.jobs_loading
    assert runtime._workspace_container(80) is runtime._jobs_window
    runtime.close()


def test_q_is_editable_in_palette_and_escape_cancels(tmp_path: Path) -> None:
    session = AppSession(tmp_path / "missing-config.toml")
    session.load_local()

    runtime = _run_keys(session, ":q\x1bq")

    assert runtime.state.mode is UiMode.NORMAL
    assert runtime.state.quitting
    runtime.close()


def test_palette_accepts_j_and_k_as_text(tmp_path: Path) -> None:
    from imapledger.terminal.actions import action_for_key
    from imapledger.terminal.state import WorkbenchState

    assert action_for_key("j", WorkbenchState(mode=UiMode.SEARCH)) is None
    assert action_for_key("k", WorkbenchState(mode=UiMode.SEARCH)) is None
    assert action_for_key("down", WorkbenchState(mode=UiMode.SEARCH)).id == "palette.next"
    session = AppSession(tmp_path / "missing-config.toml")
    session.load_local()
    runtime = _run_keys(session, ":jobs\x1bq")
    assert runtime.state.workspace is Workspace.MAIL
    assert runtime.state.quitting
    runtime.close()


def test_mail_layout_selects_standard_and_compact_containers(tmp_path: Path) -> None:
    session = AppSession(tmp_path / "missing-config.toml")
    session.load_local()
    runtime = TerminalRuntime(session, output=DummyOutput())

    standard = runtime._workspace_container(100)
    compact = runtime._workspace_container(80)
    assert isinstance(standard, VSplit)
    assert len(standard.children) == 2
    assert isinstance(standard.children[0], HSplit)
    assert standard.children[1].children == [runtime._message_window]
    assert compact is runtime._folder_window

    runtime.state = runtime.state.__class__(mail_panel=MailPanel.MESSAGES)
    narrow = runtime._workspace_container(40)
    assert narrow is runtime._message_window
    runtime.close()


def test_disabled_jobs_stop_does_not_fall_through_to_connect(tmp_path: Path) -> None:
    from dataclasses import replace

    session = AppSession(tmp_path / "missing-config.toml")
    session.load_local()

    async def scenario() -> TerminalRuntime:
        with create_pipe_input() as pipe_input:
            runtime = TerminalRuntime(session, input=pipe_input, output=DummyOutput())
            runtime.state = replace(runtime.state, workspace=Workspace.JOBS)
            pipe_input.send_text("sq")
            await runtime.run_async()
            assert runtime.state.workspace is Workspace.JOBS
            assert runtime.state.overlay is None
            assert runtime.state.status == "Selected job is not running."
            runtime.close()
            return runtime

    runtime = asyncio.run(scenario())
    assert runtime.state.quitting


def test_cancelling_connect_clears_secret_buffer(tmp_path: Path) -> None:
    config = tmp_path / "imapledger.toml"
    settings = Settings(
        imap=ImapSettings(
            host="imap.example.org",
            username="reader",
            auth=ImapAuthSettings(source=AuthSource.PROMPT),
        )
    )
    write_settings(settings, config)
    session = AppSession(config)
    session.load_local()

    async def scenario() -> TerminalRuntime:
        with create_pipe_input() as pipe_input:
            runtime = TerminalRuntime(session, input=pipe_input, output=DummyOutput())
            pipe_input.send_text("spartial\x1bq")
            await runtime.run_async()
            assert runtime.state.mode is UiMode.NORMAL
            assert runtime.state.overlay is None
            assert runtime._secret_buffer.text == ""
            runtime.close()
            return runtime

    runtime = asyncio.run(scenario())
    assert runtime.state.quitting


def test_rule_run_form_keys_toggle_folders_and_cycle_fields_without_mouse() -> None:
    state = WorkbenchState(
        folders=(
            FolderInfo("INBOX", ".", frozenset(), None, None),
            FolderInfo("Archive", ".", frozenset(), None, None),
        )
    )
    opened = reduce(state, "mail.rule-run")
    assert opened.state.mode is UiMode.FORM
    assert opened.state.overlay.draft.folders == ("INBOX",)

    archive_opened = reduce(replace(state, folder_index=1), "mail.rule-run")
    assert archive_opened.state.overlay.draft.folders == ("Archive",)
    assert archive_opened.state.overlay.draft.folder_index == 1

    open_picker_action = action_for_key("enter", opened.state)
    assert open_picker_action.id == "rule-run-form.open-folders"
    picker = reduce(opened.state, open_picker_action.id)
    assert picker.state.overlay.draft.folder_picker_open
    assert action_for_key("j", picker.state).id == "rule-run-form.next-field"
    picker = reduce(picker.state, action_for_key("j", picker.state).id)
    picker = reduce(picker.state, action_for_key("space", picker.state).id)
    assert picker.state.overlay.draft.folders == ("INBOX", "Archive")
    assert action_for_key("escape", picker.state).id == "rule-run-form.close-folders"
    form = reduce(picker.state, action_for_key("escape", picker.state).id)

    form = reduce(form.state, action_for_key("j", form.state).id)
    assert form.state.overlay.draft.field_index == 1
    form = reduce(form.state, action_for_key("space", form.state).id)
    assert form.state.overlay.draft.apply
    form = reduce(form.state, action_for_key("j", form.state).id)
    form = reduce(form.state, action_for_key("l", form.state).id)
    assert form.state.overlay.draft.limit == 50

    empty_overlay = replace(
        form.state.overlay,
        draft=replace(form.state.overlay.draft, folders=(), field_index=6),
    )
    empty_form = replace(form.state, overlay=empty_overlay)
    submit = resolve_key("enter", empty_form)
    assert submit.spec.id == "rule-run-form.submit"
    assert not submit.enabled

    cancel_action = action_for_key("escape", form.state)
    assert cancel_action.id == "rule-run-form.cancel"
    cancelled = reduce(form.state, cancel_action.id)
    assert cancelled.state.mode is UiMode.NORMAL
    assert cancelled.state.overlay is None


def test_editor_container_constrains_prompt_and_places_multiline_buffer_below_title(
    tmp_path: Path,
) -> None:
    session = AppSession(tmp_path / "missing-config.toml")
    session.load_local()
    runtime = TerminalRuntime(session, output=DummyOutput())
    try:
        runtime.state = replace(
            runtime.state,
            mode=UiMode.EDIT,
            overlay=EditorOverlay("test", "Edit body", multiline=True),
        )
        container = runtime._body_container()
        assert isinstance(container, HSplit)
        prompt, buffer = container.children
        assert prompt.height.min == prompt.height.preferred == prompt.height.max == 1
        assert buffer is runtime._editor_window
        assert buffer.height.min == 4
        assert buffer.height.preferred == 10
        assert buffer.height.max == min(runtime._terminal_height() - 4, 20)

        runtime.state = replace(
            runtime.state,
            overlay=EditorOverlay("test", "Edit body", multiline=True, field_label="Scope"),
        )
        labeled = runtime._body_container()
        prompt, buffer = labeled.children
        assert prompt.height.min == prompt.height.preferred == prompt.height.max == 2
        assert buffer is runtime._editor_window
        assert buffer.height.max == min(runtime._terminal_height() - 5, 20)

        runtime.state = replace(
            runtime.state,
            overlay=EditorOverlay("test", "Search", multiline=False),
        )
        single_line = runtime._body_container()
        prompt, buffer = single_line.children
        assert prompt.height.min == prompt.height.preferred == prompt.height.max == 1
        assert buffer is runtime._editor_window
        assert buffer.height.min == buffer.height.preferred == buffer.height.max == 1
    finally:
        runtime.close()



def test_connected_terminal_startup_dispatches_mail_refresh(tmp_path: Path) -> None:
    config = tmp_path / "imapledger.toml"
    settings = Settings(
        imap=ImapSettings(
            host="imap.example.org",
            username="reader@example.org",
            auth=ImapAuthSettings(source=AuthSource.PROMPT),
        )
    )
    write_settings(settings, config)

    class _Closable:
        def close(self) -> None:
            pass

    session = AppSession(
        config,
        credential_resolver=lambda imap, **_kwargs: ResolvedCredential("secret", AuthSource.PROMPT, imap.username),
        mail_service_factory=lambda *_args: _Closable(),
        analysis_service_factory=lambda *_args: object(),
        action_service_factory=lambda *_args, **_kwargs: _Closable(),
        rule_service_factory=lambda *_args: _Closable(),
    )
    assert session.load_local() is SessionState.DISCONNECTED
    session.connect("typed-secret")

    async def scenario() -> None:
        with create_pipe_input() as pipe_input:
            runtime = TerminalRuntime(session, input=pipe_input, output=DummyOutput())
            effects = []
            runtime._start_effects = effects.extend
            pipe_input.send_text("q")
            await runtime.run_async()
            assert [effect.kind for effect in effects] == ["mail.list_folders"]
            assert effects[0].token.folder_generation == 1
            runtime.close()

    asyncio.run(scenario())



def test_multiline_editor_tracks_dirty_state_and_preserves_input_on_cancel(tmp_path: Path) -> None:
    session = AppSession(tmp_path / "missing-config.toml")
    session.load_local()

    with create_pipe_input() as pipe_input:
        runtime = TerminalRuntime(session, input=pipe_input, output=DummyOutput())
        runtime.state = replace(
            runtime.state,
            mode=UiMode.EDIT,
            overlay=EditorOverlay("rules.rule-editor", "Edit rule", "original", multiline=True),
        )
        runtime._editor_buffer.text = "modified"
        assert runtime.state.overlay.dirty

        runtime._dispatch_action("global.close")
        assert runtime.state.mode is UiMode.CONFIRM
        runtime._dispatch_action("confirm.no")
        assert runtime.state.mode is UiMode.EDIT
        assert runtime._editor_buffer.text == "modified"

        runtime._dispatch_action("global.close")
        runtime._dispatch_action("confirm.yes")
        assert runtime.state.mode is UiMode.NORMAL
        assert runtime._editor_buffer.text == ""
        runtime.close()



def test_g_slash_opens_current_mailbox_search(tmp_path: Path) -> None:
    session = AppSession(tmp_path / "search-config.toml")
    session.load_local()

    async def scenario() -> None:
        with create_pipe_input() as pipe_input:
            runtime = TerminalRuntime(session, input=pipe_input, output=DummyOutput())
            runtime.state = replace(
                runtime.state,
                connection_status="CONNECTED",
                selected_folder="INBOX",
                page=PageState(folder="INBOX", uidvalidity=42),
                mail_panel=MailPanel.MESSAGES,
            )
            task = asyncio.create_task(runtime.run_async())
            pipe_input.send_text("g/")
            await asyncio.sleep(0.05)
            assert runtime.state.mode is UiMode.EDIT
            assert isinstance(runtime.state.overlay, EditorOverlay)
            assert runtime.state.overlay.kind == "mail.search"
            pipe_input.send_text("\x1bq")
            await task
            assert runtime.state.quitting
            runtime.close()

    asyncio.run(scenario())
