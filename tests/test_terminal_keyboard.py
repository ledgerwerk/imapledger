import asyncio
from pathlib import Path

from prompt_toolkit.input import create_pipe_input
from prompt_toolkit.layout import HSplit, VSplit
from prompt_toolkit.output import DummyOutput

from imapledger.application.session import AppSession, SessionState
from imapledger.config import AuthSource, ImapAuthSettings, ImapSettings, Settings, write_settings
from imapledger.terminal.app import TerminalRuntime
from imapledger.terminal.state import MailPanel, UiMode, Workspace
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


def test_mail_layout_selects_wide_medium_and_narrow_containers(tmp_path: Path) -> None:
    session = AppSession(tmp_path / "missing-config.toml")
    session.load_local()
    runtime = TerminalRuntime(session, output=DummyOutput())

    wide = runtime._workspace_container(120)
    medium = runtime._workspace_container(80)
    runtime.state = runtime.state.__class__(mail_panel=MailPanel.MESSAGES)
    narrow = runtime._workspace_container(40)

    assert isinstance(wide, VSplit)
    assert isinstance(wide.children[0], HSplit)
    assert isinstance(medium, VSplit)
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
