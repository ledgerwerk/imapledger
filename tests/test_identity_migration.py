import sqlite3
from contextlib import contextmanager
from pathlib import Path

import pytest
from typer.testing import CliRunner
from vaultconfig.secrets import FileVault, VaultError

from postlatch import cli
from postlatch.application.identity_migration import IdentityMigrationError, IdentityMigrationOperation
from postlatch.config import load_settings
from postlatch.credentials import CredentialRef, keyring_service, vault_secret_name
from postlatch.routing_config import load_routing_rules, routing_rules_path_for_config


def _environment(monkeypatch, root: Path) -> tuple[Path, Path, Path]:
    config = root / "config"
    data = root / "data"
    state = root / "state"
    monkeypatch.setenv("XDG_CONFIG_HOME", str(config))
    monkeypatch.setenv("XDG_DATA_HOME", str(data))
    monkeypatch.setenv("XDG_STATE_HOME", str(state))
    return config, data, state


def _legacy_config(
    path: Path,
    *,
    source: str = "prompt",
    vault_path: Path | None = None,
    vault_min_passphrase_length: int | None = None,
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    auth = f'\n[imap.auth]\nsource = "{source}"\n'
    if vault_min_passphrase_length is not None:
        auth += f"vault_min_passphrase_length = {vault_min_passphrase_length}\n"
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


def test_explicit_legacy_default_vault_path_is_idempotent(monkeypatch, tmp_path: Path) -> None:
    config_home, data_home, _ = _environment(monkeypatch, tmp_path)
    old_vault = data_home / "imapledger" / "credentials.enc"
    _legacy_config(config_home / "imapledger" / "config.toml", source="vault", vault_path=old_vault)
    passphrase = "test vault passphrase"
    FileVault(old_vault).initialize(passphrase)
    ref = CredentialRef("mail.example.org", 993, "reader@example.org")
    with FileVault(old_vault).open(passphrase) as store:
        store.create_secret(vault_secret_name(ref).replace("postlatch:", "imapledger:", 1), "legacy-secret")

    operation = IdentityMigrationOperation()
    operation.apply(passphrase=passphrase)

    preview = operation.preview()
    config_item = next(item for item in preview.items if item.kind == "configuration")
    assert preview.conflicts == ()
    assert config_item.status == "already migrated"
    operation.apply(passphrase=passphrase)

    new_vault = data_home / "postlatch" / "credentials.enc"
    with FileVault(new_vault).open(passphrase) as store:
        assert store.get_secret(vault_secret_name(ref)) == "legacy-secret"
    assert old_vault.exists()
    with FileVault(old_vault).open(passphrase) as store:
        assert store.get_secret(vault_secret_name(ref).replace("postlatch:", "imapledger:", 1)) == "legacy-secret"


def test_exact_legacy_config_copy_is_resumable(monkeypatch, tmp_path: Path) -> None:
    config_home, data_home, _ = _environment(monkeypatch, tmp_path)
    legacy_config = config_home / "imapledger" / "config.toml"
    old_vault = data_home / "imapledger" / "credentials.enc"
    _legacy_config(legacy_config, source="vault", vault_path=old_vault)
    passphrase = "test vault passphrase"
    FileVault(old_vault).initialize(passphrase)
    ref = CredentialRef("mail.example.org", 993, "reader@example.org")
    with FileVault(old_vault).open(passphrase) as store:
        store.create_secret(vault_secret_name(ref).replace("postlatch:", "imapledger:", 1), "legacy-secret")

    operation = IdentityMigrationOperation()
    operation.new_config.parent.mkdir(parents=True)
    operation.new_config.write_bytes(legacy_config.read_bytes())
    preview = operation.preview()
    config_item = next(item for item in preview.items if item.kind == "configuration")
    assert config_item.status == "resume"
    assert config_item.detail == "destination is an exact legacy copy; the Postlatch vault path rewrite remains"

    operation.apply(passphrase=passphrase)

    new_vault = data_home / "postlatch" / "credentials.enc"
    migrated_config = operation.new_config.read_text(encoding="utf-8")
    assert f'vault_path = "{new_vault}"' in migrated_config
    repeated = operation.preview()
    assert repeated.conflicts == ()
    assert next(item for item in repeated.items if item.kind == "configuration").status == "already migrated"


def test_resume_refuses_destination_changes_after_preflight(monkeypatch, tmp_path: Path) -> None:
    config_home, data_home, _ = _environment(monkeypatch, tmp_path)
    legacy_config = config_home / "imapledger" / "config.toml"
    old_vault = data_home / "imapledger" / "credentials.enc"
    _legacy_config(legacy_config, source="prompt", vault_path=old_vault)
    operation = IdentityMigrationOperation()
    operation.new_config.parent.mkdir(parents=True)
    operation.new_config.write_bytes(legacy_config.read_bytes())
    assert next(item for item in operation.preview().items if item.kind == "configuration").status == "resume"

    def change_destination(_settings) -> None:
        operation.new_config.write_text("user-edited configuration\n", encoding="utf-8")

    monkeypatch.setattr(operation, "_migrate_keyring", change_destination)
    with pytest.raises(IdentityMigrationError, match="configuration changed during migration"):
        operation.apply()
    assert operation.new_config.read_text(encoding="utf-8") == "user-edited configuration\n"


@pytest.mark.parametrize("configured_minimum", [10, 12])
def test_migration_preserves_existing_short_vault_passphrase_and_configured_policy(
    monkeypatch, tmp_path: Path, configured_minimum: int
) -> None:
    config_home, data_home, _ = _environment(monkeypatch, tmp_path)
    old_vault = data_home / "imapledger" / "credentials.enc"
    _legacy_config(
        config_home / "imapledger" / "config.toml",
        source="vault",
        vault_min_passphrase_length=configured_minimum,
    )

    passphrase = "abcdefghij"
    FileVault(old_vault, min_passphrase_length=10).initialize(passphrase)
    ref = CredentialRef("mail.example.org", 993, "reader@example.org")
    legacy_name = vault_secret_name(ref).replace("postlatch:", "imapledger:", 1)
    with FileVault(old_vault, min_passphrase_length=10).open(passphrase) as store:
        store.create_secret(legacy_name, "legacy-secret-value")

    operation = IdentityMigrationOperation()
    operation.apply(passphrase=passphrase)

    new_vault = data_home / "postlatch" / "credentials.enc"
    assert new_vault.exists()
    with FileVault(new_vault, min_passphrase_length=configured_minimum).open(passphrase) as store:
        assert store.get_secret(vault_secret_name(ref)) == "legacy-secret-value"
    migrated_config = operation.new_config.read_text(encoding="utf-8")
    assert f"vault_min_passphrase_length = {configured_minimum}" in migrated_config
    assert old_vault.exists()
    with FileVault(old_vault, min_passphrase_length=10).open(passphrase) as store:
        assert store.get_secret(legacy_name) == "legacy-secret-value"
    assert "legacy-secret-value" not in repr(operation.preview())


def test_destination_vault_creation_error_is_translated_without_low_level_details(monkeypatch, tmp_path: Path) -> None:
    config_home, data_home, _ = _environment(monkeypatch, tmp_path)
    old_vault = data_home / "imapledger" / "credentials.enc"
    _legacy_config(config_home / "imapledger" / "config.toml", source="vault")
    passphrase = "correct test vault passphrase"
    FileVault(old_vault).initialize(passphrase)
    ref = CredentialRef("mail.example.org", 993, "reader@example.org")
    with FileVault(old_vault).open(passphrase) as store:
        store.create_secret(vault_secret_name(ref).replace("postlatch:", "imapledger:", 1), "secret-value")

    class FailingVault:
        def initialize(self, _passphrase: str) -> None:
            raise VaultError("raw backend details containing secret-value")

    monkeypatch.setattr(
        IdentityMigrationOperation,
        "_new_migrated_vault",
        staticmethod(lambda _path, _settings, _passphrase: FailingVault()),
    )
    operation = IdentityMigrationOperation()
    with pytest.raises(IdentityMigrationError, match="could not create the Postlatch credential vault") as error:
        operation.apply(passphrase=passphrase)

    assert "raw backend details" not in str(error.value)
    assert "secret-value" not in str(error.value)
    assert not (data_home / "postlatch" / "credentials.enc").exists()
    assert not operation.new_config.exists()


def test_destination_vault_update_error_is_translated_without_low_level_details(monkeypatch, tmp_path: Path) -> None:
    config_home, data_home, _ = _environment(monkeypatch, tmp_path)
    old_vault = data_home / "imapledger" / "credentials.enc"
    new_vault = data_home / "postlatch" / "credentials.enc"
    _legacy_config(config_home / "imapledger" / "config.toml", source="vault")
    passphrase = "correct test vault passphrase"
    FileVault(old_vault).initialize(passphrase)
    FileVault(new_vault).initialize(passphrase)
    ref = CredentialRef("mail.example.org", 993, "reader@example.org")
    with FileVault(old_vault).open(passphrase) as store:
        store.create_secret(vault_secret_name(ref).replace("postlatch:", "imapledger:", 1), "secret-value")

    class FailingStore:
        def __init__(self, store) -> None:
            self.store = store

        def get_secret(self, name: str) -> str | None:
            return self.store.get_secret(name)

        def create_secret(self, _name: str, _value: str) -> None:
            raise VaultError("raw backend details containing secret-value")

    original_open_vault = IdentityMigrationOperation._open_vault

    class FailingVault:
        def __init__(self, vault) -> None:
            self.vault = vault

        @contextmanager
        def open(self, vault_passphrase: str):
            with self.vault.open(vault_passphrase) as store:
                yield FailingStore(store)

    original_open_vault = IdentityMigrationOperation._open_vault

    def open_vault(path: Path, settings):
        vault = original_open_vault(path, settings)
        return FailingVault(vault) if path == new_vault else vault

    monkeypatch.setattr(IdentityMigrationOperation, "_open_vault", staticmethod(open_vault))
    operation = IdentityMigrationOperation()
    with pytest.raises(IdentityMigrationError, match="could not update the Postlatch credential vault") as error:
        operation.apply(passphrase=passphrase)

    assert "raw backend details" not in str(error.value)
    assert "secret-value" not in str(error.value)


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


@pytest.mark.parametrize("source", ["prompt", "keyring"])
def test_inactive_legacy_vault_is_ignored(monkeypatch, tmp_path: Path, source: str) -> None:
    config_home, data_home, _ = _environment(monkeypatch, tmp_path)
    _legacy_config(config_home / "imapledger" / "config.toml", source=source)
    stale_vault = data_home / "imapledger" / "credentials.enc"
    stale_vault.parent.mkdir(parents=True)
    stale_vault.write_text("stale vault data", encoding="utf-8")
    inspected_services: list[str] = []

    class FakeKeyring:
        def __init__(self, *, service: str):
            self.service = service
            inspected_services.append(service)

        def get_secret(self, _account: str) -> str:
            return "configured-secret"

    if source == "keyring":
        monkeypatch.setattr("postlatch.application.identity_migration.KeyringVault", FakeKeyring)

    preview = IdentityMigrationOperation().preview()

    assert not any(item.kind == "encrypted vault" for item in preview.items)
    assert not preview.requires_vault_passphrase
    assert stale_vault.read_text(encoding="utf-8") == "stale vault data"
    if source == "prompt":
        assert inspected_services == []
    else:
        assert inspected_services == ["imapledger:mail.example.org:993", "postlatch:mail.example.org:993"]
        assert next(item for item in preview.items if item.kind == "OS keyring").status == "already migrated"


def test_configured_missing_vault_blocks_local_copy(monkeypatch, tmp_path: Path) -> None:
    config_home, _, _ = _environment(monkeypatch, tmp_path)
    legacy_config = config_home / "imapledger" / "config.toml"
    _legacy_config(legacy_config, source="vault")
    legacy_config.with_name("rules.toml").write_text("schema = 5\n", encoding="utf-8")
    operation = IdentityMigrationOperation()

    preview = operation.preview()

    assert not preview.requires_vault_passphrase
    assert any("configured legacy credential vault does not exist" in conflict for conflict in preview.conflicts)
    with pytest.raises(IdentityMigrationError, match="configured legacy credential vault does not exist"):
        operation.apply()
    assert not operation.new_config.exists()
    assert not operation.new_config.with_name("rules.toml").exists()


def test_keyring_backend_inspection_error_is_a_conflict(monkeypatch, tmp_path: Path) -> None:
    config_home, _, _ = _environment(monkeypatch, tmp_path)
    _legacy_config(config_home / "imapledger" / "config.toml", source="keyring")

    class FailingKeyring:
        def __init__(self, *, service: str):
            self.service = service

        def get_secret(self, _account: str) -> str | None:
            raise VaultError("raw backend details containing secret-value")

    monkeypatch.setattr("postlatch.application.identity_migration.KeyringVault", FailingKeyring)
    operation = IdentityMigrationOperation()
    preview = operation.preview()
    item = next(item for item in preview.items if item.kind == "OS keyring")

    assert item.status == "backend unavailable"
    assert "no legacy entry" not in item.status
    assert "configured OS keyring backend is unavailable" in preview.conflicts
    assert "secret-value" not in repr(preview)
    with pytest.raises(IdentityMigrationError, match="configured OS keyring backend is unavailable") as error:
        operation.apply()
    assert "raw backend details" not in str(error.value)
    assert "secret-value" not in str(error.value)
    assert not operation.new_config.exists()


def test_configured_keyring_credential_missing_from_both_namespaces_blocks_copy(monkeypatch, tmp_path: Path) -> None:
    config_home, _, _ = _environment(monkeypatch, tmp_path)
    _legacy_config(config_home / "imapledger" / "config.toml", source="keyring")

    class EmptyKeyring:
        def __init__(self, *, service: str):
            self.service = service

        def get_secret(self, _account: str) -> None:
            return None

    monkeypatch.setattr("postlatch.application.identity_migration.KeyringVault", EmptyKeyring)
    operation = IdentityMigrationOperation()
    preview = operation.preview()
    item = next(item for item in preview.items if item.kind == "OS keyring")

    assert item.status == "conflict"
    assert "configured OS keyring credential is missing from both namespaces" in preview.conflicts
    with pytest.raises(IdentityMigrationError, match="configured OS keyring credential is missing"):
        operation.apply()
    assert not operation.new_config.exists()


def test_postlatch_keyring_credential_already_present_is_recoverable(monkeypatch, tmp_path: Path) -> None:
    config_home, _, _ = _environment(monkeypatch, tmp_path)
    _legacy_config(config_home / "imapledger" / "config.toml", source="keyring")

    class NewOnlyKeyring:
        def __init__(self, *, service: str):
            self.service = service

        def get_secret(self, _account: str) -> str | None:
            return "configured-secret" if self.service.startswith("postlatch:") else None

    monkeypatch.setattr("postlatch.application.identity_migration.KeyringVault", NewOnlyKeyring)
    operation = IdentityMigrationOperation()
    preview = operation.preview()
    item = next(item for item in preview.items if item.kind == "OS keyring")

    assert preview.conflicts == ()
    assert item.status == "Postlatch credential already present"
    operation.apply()
    assert operation.new_config.exists()


def test_vault_auth_does_not_inspect_keyring(monkeypatch, tmp_path: Path) -> None:
    config_home, data_home, _ = _environment(monkeypatch, tmp_path)
    old_vault = data_home / "imapledger" / "credentials.enc"
    _legacy_config(config_home / "imapledger" / "config.toml", source="vault")
    passphrase = "test vault passphrase"
    FileVault(old_vault).initialize(passphrase)
    ref = CredentialRef("mail.example.org", 993, "reader@example.org")
    with FileVault(old_vault).open(passphrase) as store:
        store.create_secret(vault_secret_name(ref).replace("postlatch:", "imapledger:", 1), "legacy-secret")
    inspected_services: list[str] = []

    class FailingKeyring:
        def __init__(self, *, service: str):
            inspected_services.append(service)
            raise AssertionError("inactive keyring must not be inspected")

    monkeypatch.setattr("postlatch.application.identity_migration.KeyringVault", FailingKeyring)
    operation = IdentityMigrationOperation()
    preview = operation.preview()

    assert preview.requires_vault_passphrase
    assert any(item.kind == "encrypted vault" for item in preview.items)
    assert not any(item.kind == "OS keyring" for item in preview.items)
    operation.apply(passphrase=passphrase)
    assert inspected_services == []


def test_migration_cli_preview_prints_item_details(monkeypatch, tmp_path: Path) -> None:
    config_home, data_home, _ = _environment(monkeypatch, tmp_path)
    legacy_config = config_home / "imapledger" / "config.toml"
    old_vault = data_home / "imapledger" / "credentials.enc"
    _legacy_config(legacy_config, source="prompt", vault_path=old_vault)
    operation = IdentityMigrationOperation()
    operation.new_config.parent.mkdir(parents=True)
    operation.new_config.write_bytes(legacy_config.read_bytes())

    result = CliRunner().invoke(cli.app, ["migrate", "from-imapledger", "--preview"])

    assert result.exit_code == 0, result.output
    assert "configuration: resume" in result.output
    assert "destination is an exact legacy copy; the Postlatch vault path rewrite remains" in result.output
    assert "Legacy files and credentials will be retained." in result.output
    assert "No IMAP connection will be made." in result.output


def test_migration_cli_success_reports_identity_completion_and_rule_followup(monkeypatch) -> None:
    class SuccessfulOperation:
        def preview(self):
            return type("Preview", (), {"requires_vault_passphrase": False})()

        def apply(self, *, passphrase: str | None = None):
            assert passphrase is None
            item = type(
                "Item",
                (),
                {"kind": "configuration", "status": "copy", "detail": "configuration copied"},
            )()
            return type("Result", (), {"items": (item,)})()

    monkeypatch.setattr(cli, "IdentityMigrationOperation", SuccessfulOperation)
    result = CliRunner().invoke(cli.app, ["migrate", "from-imapledger", "--apply"])

    assert result.exit_code == 0, result.output
    assert "Postlatch identity migration complete." in result.output
    assert "Legacy data retained." in result.output
    assert "postlatch rule migrate --preview" in result.output
    assert "configuration copied" in result.output


def test_migration_cli_expected_vault_error_exits_without_traceback_or_secrets(monkeypatch, tmp_path: Path) -> None:
    config_home, data_home, _ = _environment(monkeypatch, tmp_path)
    old_vault = data_home / "imapledger" / "credentials.enc"
    _legacy_config(config_home / "imapledger" / "config.toml", source="vault")
    passphrase = "sensitive-master-passphrase"
    secret_value = "sensitive-imap-secret"
    FileVault(old_vault).initialize(passphrase)
    ref = CredentialRef("mail.example.org", 993, "reader@example.org")
    with FileVault(old_vault).open(passphrase) as store:
        store.create_secret(vault_secret_name(ref).replace("postlatch:", "imapledger:", 1), secret_value)

    class FailingVault:
        def initialize(self, _passphrase: str) -> None:
            raise VaultError(f"raw VaultConfig error containing {secret_value}")

    monkeypatch.setattr(cli.getpass, "getpass", lambda _prompt: passphrase)
    monkeypatch.setattr(
        IdentityMigrationOperation,
        "_new_migrated_vault",
        staticmethod(lambda _path, _settings, _passphrase: FailingVault()),
    )
    result = CliRunner().invoke(cli.app, ["migrate", "from-imapledger", "--apply"])

    assert result.exit_code == 2
    assert "Migration error: could not create the Postlatch credential vault" in result.output
    assert "Traceback" not in result.output
    assert passphrase not in result.output
    assert secret_value not in result.output
    assert "raw VaultConfig error" not in result.output


def test_identity_then_explicit_rule_migration_loads_normal_postlatch_config(monkeypatch, tmp_path: Path) -> None:
    config_home, _, _ = _environment(monkeypatch, tmp_path)
    legacy_config = config_home / "imapledger" / "config.toml"
    legacy_config.parent.mkdir(parents=True)
    legacy_config.write_text(
        "[imap]\n"
        'host = "imap.example.org"\n'
        'username = "user@example.org"\n'
        "\n[spam]\n"
        'folders = ["Spam"]\n'
        "max_message_bytes = 4096\n"
        "max_body_chars = 8192\n"
        "\n[spam.actions.spam]\n"
        'action = "move"\n'
        'destination = "Trash"\n'
        "\n[spam.actions.not_spam]\n"
        'action = "keep"\n'
        "\n[spam.actions.review]\n"
        'action = "move"\n'
        'destination = "Review"\n'
        "\n[spam.policy]\n"
        "phishing_delete_at = 0.95\n"
        "\n[spam.authentication]\n"
        'trusted_authserv_ids = ["mx.example.org"]\n'
        "\n[spam.provider]\n"
        'trusted_spam_headers = ["X-Spam-Flag"]\n',
        encoding="utf-8",
    )
    postlatch_config = config_home / "postlatch" / "config.toml"
    rules_path = routing_rules_path_for_config(postlatch_config)
    runner = CliRunner()

    identity_preview = runner.invoke(cli.app, ["migrate", "from-imapledger", "--preview"])
    assert identity_preview.exit_code == 0, identity_preview.output
    identity_apply = runner.invoke(cli.app, ["migrate", "from-imapledger", "--apply"])
    assert identity_apply.exit_code == 0, identity_apply.output
    assert "[spam]" in postlatch_config.read_text(encoding="utf-8")
    assert not rules_path.exists()

    rule_preview = runner.invoke(cli.app, ["rule", "migrate", "--preview", "--config", str(postlatch_config)])
    assert rule_preview.exit_code == 0, rule_preview.output
    assert "[spam]" in postlatch_config.read_text(encoding="utf-8")
    assert not rules_path.exists()

    rule_apply = runner.invoke(cli.app, ["rule", "migrate", "--apply", "--config", str(postlatch_config)])
    assert rule_apply.exit_code == 0, rule_apply.output
    assert "[spam]" not in postlatch_config.read_text(encoding="utf-8")

    settings = load_settings(postlatch_config)
    rules = load_routing_rules(rules_path)
    assert settings.mail.max_message_bytes == 4096
    assert rules.rules[0].id == "spam"
    assert rules.rules[0].action.value == "move"
    assert rules.rules[0].destination == "Trash"
