import subprocess
import sys
from pathlib import Path

from postlatch.config import default_config_path
from postlatch.credentials import CredentialRef, default_credential_vault_path, keyring_service, vault_secret_name
from postlatch.identity import APP_NAME, DISPLAY_NAME
from postlatch.learning_store import default_learning_path
from postlatch.progress_store import default_progress_path


def test_application_defaults_use_postlatch_identity(monkeypatch, tmp_path: Path) -> None:
    config_home = tmp_path / "config"
    data_home = tmp_path / "data"
    state_home = tmp_path / "state"
    monkeypatch.setenv("XDG_CONFIG_HOME", str(config_home))
    monkeypatch.setenv("XDG_DATA_HOME", str(data_home))
    monkeypatch.setenv("XDG_STATE_HOME", str(state_home))

    assert APP_NAME == "postlatch"
    assert DISPLAY_NAME == "Postlatch"
    assert default_config_path() == config_home / "postlatch" / "config.toml"
    assert default_credential_vault_path() == data_home / "postlatch" / "credentials.enc"
    assert default_progress_path() == state_home / "postlatch" / "progress.sqlite3"
    assert default_learning_path() == state_home / "postlatch" / "learning.sqlite3"


def test_credential_identifiers_use_postlatch() -> None:
    ref = CredentialRef("Mail.Example.Org.", 993, "user@example.org")
    assert keyring_service(ref) == "postlatch:mail.example.org:993"
    assert vault_secret_name(ref).startswith("postlatch:")


def test_legacy_cli_alias_warns_and_preserves_help_exit_status() -> None:
    canonical = subprocess.run([sys.executable, "-m", "postlatch", "--help"], capture_output=True, text=True)
    legacy = subprocess.run(
        [sys.executable, "-c", "from postlatch.compat import legacy_main; legacy_main()", "--help"],
        capture_output=True,
        text=True,
    )

    assert legacy.returncode == canonical.returncode
    assert "renamed to 'postlatch'" in legacy.stderr
    assert "Usage: " in legacy.stdout
