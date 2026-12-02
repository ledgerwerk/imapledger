from dataclasses import replace
from pathlib import Path

import pytest

from imapledger.application.session import AppSession, SessionState
from imapledger.config import AuthSource, ImapAuthSettings, ImapSettings, Settings, write_settings
from imapledger.credentials import CredentialStatus


@pytest.mark.parametrize(
    "initial", [SessionState.NO_CONFIG, SessionState.CONFIG_ERROR, SessionState.CREDENTIAL_MISSING]
)
def test_available_keyring_resets_previous_status(tmp_path: Path, initial: SessionState) -> None:
    path = tmp_path / "config.toml"
    settings = Settings(imap=ImapSettings(host="imap.example.org", username="user@example.org"))
    settings = replace(settings, imap=replace(settings.imap, auth=ImapAuthSettings(source=AuthSource.KEYRING)))
    write_settings(settings, path)
    credential = CredentialStatus(
        source=AuthSource.KEYRING,
        available=True,
        backend_name="OS keyring",
        backend_available=True,
        reason=None,
    )
    session = AppSession(path, credential_status_resolver=lambda _imap: credential)
    session.status = initial
    assert session.load_local() is SessionState.DISCONNECTED
    assert session.credential_summary == "configured (OS keyring)"


def test_snapshot_has_account_identity_and_never_exposes_password(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    settings = Settings(imap=ImapSettings(host="imap.example.org", username="user@example.org"))
    write_settings(settings, path)
    session = AppSession(path)
    session.load_local()
    session._password = "secret-for-test"
    snapshot = session.snapshot()
    assert snapshot.account_key
    assert snapshot.rule_service_available
    assert "secret-for-test" not in repr(snapshot)
    assert not hasattr(snapshot, "password")


def test_terminal_adopts_new_session_snapshot(tmp_path: Path) -> None:
    from imapledger.terminal.reducer import _adopt_session_snapshot
    from imapledger.terminal.state import WorkbenchState

    path = tmp_path / "config.toml"
    write_settings(Settings(imap=ImapSettings(host="new.example.org", username="new-user")), path)
    session = AppSession(path)
    session.load_local()
    snapshot = session.snapshot()
    state = _adopt_session_snapshot(WorkbenchState(account_key="old", rules_error="old error"), snapshot)
    assert state.account_key == snapshot.account_key != "old"
    assert state.rule_service_available
    assert state.rules_error is None
