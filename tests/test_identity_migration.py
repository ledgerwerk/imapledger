import sqlite3
from pathlib import Path

import pytest
from vaultconfig.secrets import FileVault

from postlatch.application.identity_migration import IdentityMigrationError, IdentityMigrationOperation
from postlatch.credentials import CredentialRef, keyring_service, vault_secret_name


def _environment(monkeypatch, root: Path) -> tuple[Path, Path, Path]:
    config = root / "config"
    data = root / "data"
    state = root / "state"
    monkeypatch.setenv("XDG_CONFIG_HOME", str(config))
    monkeypatch.setenv("XDG_DATA_HOME", str(data))
    monkeypatch.setenv("XDG_STATE_HOME", str(state))
    return config, data, state


def _legacy_config(path: Path, *, source: str = "prompt", vault_path: Path | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    auth = f'\n[imap.auth]\nsource = "{source}"\n'
    if vault_path is not None:
        auth += f'vault_path = "{vault_path}"\n'
    path.write_text('[imap]\nhost = "mail.example.org"\nusername = "reader@example.org"\n' + auth, encoding="utf-8")


def test_preview_without_legacy_installation_is_read_only(monkeypatch, tmp_path: Path) -> None:
    config, data, state = _environment(monkeypatch, tmp_path)

    preview = IdentityMigrationOperation().preview()

    assert preview.items == ()
    assert preview.conflicts == ()
    assert not preview.requires_vault_passphrase
    assert not config.exists()
    assert not data.exists()
    assert not state.exists()


def test_preview_is_read_only_and_apply_is_idempotent(monkeypatch, tmp_path: Path) -> None:
    config_home, _, _ = _environment(monkeypatch, tmp_path)
    legacy_config = config_home / "imapledger" / "config.toml"
    _legacy_config(legacy_config)
    rules = legacy_config.with_name("rules.toml")
    rules.write_text("schema = 5\n", encoding="utf-8")
    operation = IdentityMigrationOperation()

    preview = operation.preview()

    assert [(item.kind, item.status) for item in preview.items] == [("configuration", "copy"), ("rules", "copy")]
    assert not operation.new_config.parent.exists()
    assert not operation.new_config.with_name("rules.toml").exists()

    result = operation.apply()
    assert operation.new_config.read_bytes() == legacy_config.read_bytes()
    assert operation.new_config.with_name("rules.toml").read_bytes() == rules.read_bytes()
    assert legacy_config.exists() and rules.exists()
    assert {item.status for item in result.items} == {"copy"}

    repeated = operation.preview()
    assert {item.status for item in repeated.items} == {"already migrated"}
    operation.apply()
    assert operation.new_config.read_bytes() == legacy_config.read_bytes()


def test_conflicting_destination_is_never_overwritten(monkeypatch, tmp_path: Path) -> None:
    config_home, _, _ = _environment(monkeypatch, tmp_path)
    source = config_home / "imapledger" / "config.toml"
    _legacy_config(source)
    destination = config_home / "postlatch" / "config.toml"
    destination.parent.mkdir(parents=True)
    destination.write_text("user data\n", encoding="utf-8")

    preview = IdentityMigrationOperation().preview()
    assert preview.conflicts
    with pytest.raises(IdentityMigrationError, match="conflicts"):
        IdentityMigrationOperation().apply()
    assert destination.read_text(encoding="utf-8") == "user data\n"


def test_partial_installation_uses_sqlite_backup_api(monkeypatch, tmp_path: Path) -> None:
    _, _, state_home = _environment(monkeypatch, tmp_path)
    old_progress = state_home / "imapledger" / "progress.sqlite3"
    old_learning = state_home / "imapledger" / "learning.sqlite3"
    old_progress.parent.mkdir(parents=True)
    with sqlite3.connect(old_progress) as database:
        database.execute("CREATE TABLE progress (uid INTEGER PRIMARY KEY)")
        database.execute("INSERT INTO progress VALUES (17)")
    with sqlite3.connect(old_learning) as database:
        database.execute("CREATE TABLE learning (rule_id TEXT PRIMARY KEY)")
        database.execute("INSERT INTO learning VALUES ('rule-1')")

    IdentityMigrationOperation().apply()

    new_progress = state_home / "postlatch" / "progress.sqlite3"
    new_learning = state_home / "postlatch" / "learning.sqlite3"
    with sqlite3.connect(new_progress) as database:
        assert database.execute("SELECT uid FROM progress").fetchall() == [(17,)]
    with sqlite3.connect(new_learning) as database:
        assert database.execute("SELECT rule_id FROM learning").fetchall() == [("rule-1",)]
    assert old_progress.exists() and old_learning.exists()


def test_keyring_migration_verifies_new_entry_and_retains_legacy(monkeypatch, tmp_path: Path) -> None:
    config_home, _, _ = _environment(monkeypatch, tmp_path)
    _legacy_config(config_home / "imapledger" / "config.toml", source="keyring")
    entries: dict[tuple[str, str], str] = {}

    class FakeKeyring:
        def __init__(self, *, service: str):
            self.service = service

        def get_secret(self, account: str) -> str | None:
            return entries.get((self.service, account))

        def set_secret(self, account: str, value: str) -> None:
            entries[(self.service, account)] = value

    monkeypatch.setattr("postlatch.application.identity_migration.KeyringVault", FakeKeyring)
    ref = CredentialRef("mail.example.org", 993, "reader@example.org")
    legacy_service = "imapledger:mail.example.org:993"
    entries[(legacy_service, ref.username)] = "never-print-this"

    preview = IdentityMigrationOperation().preview()
    assert not preview.conflicts
    assert any(item.kind == "OS keyring" and item.status == "migration required" for item in preview.items)

    IdentityMigrationOperation().apply()

    assert entries[(keyring_service(ref), ref.username)] == "never-print-this"
    assert entries[(legacy_service, ref.username)] == "never-print-this"
    assert "never-print-this" not in repr(preview)


@pytest.mark.parametrize("configure_legacy_path", [False, True])
def test_default_encrypted_vault_migrates_secret_without_copying_the_legacy_file(
    monkeypatch, tmp_path: Path, configure_legacy_path: bool
) -> None:
    config_home, data_home, _ = _environment(monkeypatch, tmp_path)
    old_vault = data_home / "imapledger" / "credentials.enc"
    _legacy_config(
        config_home / "imapledger" / "config.toml",
        source="vault",
        vault_path=old_vault if configure_legacy_path else None,
    )

    passphrase = "test vault passphrase"
    FileVault(old_vault).initialize(passphrase)
    ref = CredentialRef("mail.example.org", 993, "reader@example.org")
    with FileVault(old_vault).open(passphrase) as store:
        store.create_secret(vault_secret_name(ref).replace("postlatch:", "imapledger:", 1), "secret-value")

    operation = IdentityMigrationOperation()
    assert operation.preview().requires_vault_passphrase
    operation.apply(passphrase=passphrase)

    new_vault = data_home / "postlatch" / "credentials.enc"
    assert new_vault.exists()
    assert old_vault.exists()
    migrated_config = (config_home / "postlatch" / "config.toml").read_text(encoding="utf-8")
    if configure_legacy_path:
        assert f'vault_path = "{new_vault}"' in migrated_config
    else:
        assert "vault_path" not in migrated_config
    with FileVault(new_vault).open(passphrase) as store:
        assert store.get_secret(vault_secret_name(ref)) == "secret-value"


def test_custom_vault_path_is_kept_and_legacy_secret_retained(monkeypatch, tmp_path: Path) -> None:
    config_home, _, _ = _environment(monkeypatch, tmp_path)
    custom_vault = tmp_path / "private" / "imapledger-secrets" / "custom.enc"
    _legacy_config(config_home / "imapledger" / "config.toml", source="vault", vault_path=custom_vault)

    passphrase = "test vault passphrase"
    FileVault(custom_vault).initialize(passphrase)
    ref = CredentialRef("mail.example.org", 993, "reader@example.org")
    legacy_name = vault_secret_name(ref).replace("postlatch:", "imapledger:", 1)
    with FileVault(custom_vault).open(passphrase) as store:
        store.create_secret(legacy_name, "custom-secret")

    IdentityMigrationOperation().apply(passphrase=passphrase)

    assert custom_vault.exists()
    with FileVault(custom_vault).open(passphrase) as store:
        assert store.get_secret(legacy_name) == "custom-secret"
        assert store.get_secret(vault_secret_name(ref)) == "custom-secret"
    assert not (tmp_path / "data" / "postlatch" / "credentials.enc").exists()


def test_database_conflict_does_not_overwrite_existing_postlatch_data(monkeypatch, tmp_path: Path) -> None:
    _, _, state_home = _environment(monkeypatch, tmp_path)
    legacy = state_home / "imapledger" / "progress.sqlite3"
    current = state_home / "postlatch" / "progress.sqlite3"
    legacy.parent.mkdir(parents=True)
    current.parent.mkdir(parents=True)
    with sqlite3.connect(legacy) as database:
        database.execute("CREATE TABLE progress (uid INTEGER PRIMARY KEY)")
        database.execute("INSERT INTO progress VALUES (17)")
    with sqlite3.connect(current) as database:
        database.execute("CREATE TABLE progress (uid INTEGER PRIMARY KEY)")
        database.execute("INSERT INTO progress VALUES (18)")

    operation = IdentityMigrationOperation()
    assert operation.preview().conflicts
    with pytest.raises(IdentityMigrationError, match="conflicts"):
        operation.apply()

    with sqlite3.connect(current) as database:
        assert database.execute("SELECT uid FROM progress").fetchall() == [(18,)]
    assert legacy.exists()


def test_equivalent_database_destination_is_already_migrated(monkeypatch, tmp_path: Path) -> None:
    _, _, state_home = _environment(monkeypatch, tmp_path)
    legacy = state_home / "imapledger" / "progress.sqlite3"
    current = state_home / "postlatch" / "progress.sqlite3"
    legacy.parent.mkdir(parents=True)
    current.parent.mkdir(parents=True)
    for path in (legacy, current):
        with sqlite3.connect(path) as database:
            database.execute("CREATE TABLE progress (uid INTEGER PRIMARY KEY)")
            database.execute("INSERT INTO progress VALUES (17)")

    operation = IdentityMigrationOperation()
    preview = operation.preview()
    assert [(item.kind, item.status) for item in preview.items] == [("progress", "already migrated")]
    operation.apply()
    assert legacy.exists() and current.exists()


def test_keyring_conflict_does_not_overwrite_either_entry(monkeypatch, tmp_path: Path) -> None:
    config_home, _, _ = _environment(monkeypatch, tmp_path)
    _legacy_config(config_home / "imapledger" / "config.toml", source="keyring")
    entries: dict[tuple[str, str], str] = {}

    class FakeKeyring:
        def __init__(self, *, service: str):
            self.service = service

        def get_secret(self, account: str) -> str | None:
            return entries.get((self.service, account))

        def set_secret(self, account: str, value: str) -> None:
            entries[(self.service, account)] = value

    monkeypatch.setattr("postlatch.application.identity_migration.KeyringVault", FakeKeyring)
    ref = CredentialRef("mail.example.org", 993, "reader@example.org")
    legacy_service = "imapledger:mail.example.org:993"
    new_service = keyring_service(ref)
    entries[(legacy_service, ref.username)] = "legacy-secret"
    entries[(new_service, ref.username)] = "different-secret"

    operation = IdentityMigrationOperation()
    preview = operation.preview()
    assert preview.conflicts
    assert "legacy-secret" not in repr(preview)
    assert "different-secret" not in repr(preview)
    with pytest.raises(IdentityMigrationError, match="conflicts"):
        operation.apply()
    assert entries[(legacy_service, ref.username)] == "legacy-secret"
    assert entries[(new_service, ref.username)] == "different-secret"


def test_wrong_vault_passphrase_aborts_before_migration_writes(monkeypatch, tmp_path: Path) -> None:
    config_home, data_home, _ = _environment(monkeypatch, tmp_path)
    legacy_config = config_home / "imapledger" / "config.toml"
    _legacy_config(legacy_config, source="vault")
    old_vault = data_home / "imapledger" / "credentials.enc"
    passphrase = "correct test vault passphrase"
    FileVault(old_vault).initialize(passphrase)
    ref = CredentialRef("mail.example.org", 993, "reader@example.org")
    with FileVault(old_vault).open(passphrase) as store:
        store.create_secret(vault_secret_name(ref).replace("postlatch:", "imapledger:", 1), "secret-value")

    operation = IdentityMigrationOperation()
    with pytest.raises(IdentityMigrationError, match="could not unlock") as error:
        operation.apply(passphrase="wrong test vault passphrase")

    assert "secret-value" not in str(error.value)
    assert legacy_config.exists() and old_vault.exists()
    assert not operation.new_config.exists()
    assert not (data_home / "postlatch" / "credentials.enc").exists()


def test_vault_credential_conflict_aborts_before_migrating_configuration(monkeypatch, tmp_path: Path) -> None:
    config_home, data_home, _ = _environment(monkeypatch, tmp_path)
    old_vault = data_home / "imapledger" / "credentials.enc"
    legacy_config = config_home / "imapledger" / "config.toml"
    _legacy_config(legacy_config, source="vault", vault_path=old_vault)
    new_vault = data_home / "postlatch" / "credentials.enc"
    passphrase = "test vault passphrase"
    FileVault(old_vault).initialize(passphrase)
    FileVault(new_vault).initialize(passphrase)
    ref = CredentialRef("mail.example.org", 993, "reader@example.org")
    with FileVault(old_vault).open(passphrase) as store:
        store.create_secret(vault_secret_name(ref).replace("postlatch:", "imapledger:", 1), "legacy-secret")
    with FileVault(new_vault).open(passphrase) as store:
        store.create_secret(vault_secret_name(ref), "postlatch-secret")

    operation = IdentityMigrationOperation()
    with pytest.raises(IdentityMigrationError, match="credentials differ") as error:
        operation.apply(passphrase=passphrase)

    assert "legacy-secret" not in str(error.value)
    assert "postlatch-secret" not in str(error.value)
    assert legacy_config.exists() and old_vault.exists() and new_vault.exists()
    assert not operation.new_config.exists()
    with FileVault(new_vault).open(passphrase) as store:
        assert store.get_secret(vault_secret_name(ref)) == "postlatch-secret"
