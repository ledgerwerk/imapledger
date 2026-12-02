import asyncio
from pathlib import Path

from prompt_toolkit.input import create_pipe_input
from prompt_toolkit.layout import HSplit, VSplit
from prompt_toolkit.output import DummyOutput

from imapledger.application.session import AppSession, SessionState
from imapledger.terminal.app import TerminalRuntime
from imapledger.terminal.state import MailPanel, UiMode, Workspace


def _run_keys(session: AppSession, keys: str) -> TerminalRuntime:
    with create_pipe_input() as pipe_input:
        runtime = TerminalRuntime(session, input=pipe_input, output=DummyOutput())
        pipe_input.send_text(keys)
        asyncio.run(runtime.run_async())
    return runtime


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
