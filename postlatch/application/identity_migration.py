"""Explicit, copy-first migration from the imapledger identity."""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import tempfile
import tomllib
from dataclasses import dataclass
from pathlib import Path

from vaultconfig.secrets import FileVault, KeyringVault, VaultError

from ..config import AuthSource, Settings, load_legacy_settings_for_migration
from ..credentials import (
    CredentialRef,
    default_credential_vault_path,
    keyring_account,
    keyring_service,
    vault_secret_name,
)
from ..identity import APP_NAME, LEGACY_APP_NAME, LEGACY_KEYRING_PREFIX


@dataclass(frozen=True, slots=True)
class MigrationItem:
    kind: str
    source: str
    destination: str
    status: str
    detail: str = ""


@dataclass(frozen=True, slots=True)
class IdentityMigrationPreview:
    items: tuple[MigrationItem, ...]
    conflicts: tuple[str, ...]
    requires_vault_passphrase: bool


@dataclass(frozen=True, slots=True)
class IdentityMigrationResult:
    items: tuple[MigrationItem, ...]


class IdentityMigrationError(RuntimeError):
    pass


class IdentityMigrationOperation:
    def __init__(self) -> None:
        config_home = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
        data_home = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share")
        state_home = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local" / "state")
        self.legacy_config = config_home / LEGACY_APP_NAME / "config.toml"
        self.new_config = config_home / APP_NAME / "config.toml"
        self.legacy_data = data_home / LEGACY_APP_NAME
        self.new_data = data_home / APP_NAME
        self.legacy_state = state_home / LEGACY_APP_NAME
        self.new_state = state_home / APP_NAME

    def preview(self) -> IdentityMigrationPreview:
        items: list[MigrationItem] = []
        conflicts: list[str] = []
        pairs = (
            ("configuration", self.legacy_config, self.new_config, False),
            ("rules", self.legacy_config.with_name("rules.toml"), self.new_config.with_name("rules.toml"), False),
            ("progress", self.legacy_state / "progress.sqlite3", self.new_state / "progress.sqlite3", True),
            ("learning", self.legacy_state / "learning.sqlite3", self.new_state / "learning.sqlite3", True),
        )
        for kind, source, destination, database in pairs:
            if not source.exists():
                continue
            if not destination.exists():
                status = "copy"
            elif self._equivalent(source, destination, database=database):
                status = "already migrated"
            else:
                status = "conflict"
                conflicts.append(f"{kind}: destination already exists with different data")
            items.append(MigrationItem(kind, str(source), str(destination), status))

        settings = self._legacy_settings()
        needs_passphrase = False
        if settings is not None:
            configured_path = settings.imap.auth.vault_path
            old_default = self.legacy_data / "credentials.enc"
            configured = configured_path.expanduser().absolute() if configured_path is not None else None
            source_vault = configured or old_default
            if source_vault.is_file() and (
                configured is None or configured == old_default.absolute() or configured.exists()
            ):
                destination_vault = (
                    default_credential_vault_path()
                    if configured is None or configured == old_default.absolute()
                    else configured
                )
                needs_passphrase = True
                status = (
                    "verify during apply"
                    if destination_vault.exists() and destination_vault != source_vault
                    else "passphrase required"
                )
                items.append(MigrationItem("encrypted vault", str(source_vault), str(destination_vault), status))
        if settings is not None and settings.imap.auth.source is AuthSource.KEYRING:
            ref = self._credential_ref(settings)
            if ref is not None:
                service = keyring_service(ref)
                legacy_service = f"{LEGACY_KEYRING_PREFIX}:{ref.normalized_host}:{ref.port}"
                try:
                    old_value = KeyringVault(service=legacy_service).get_secret(keyring_account(ref))
                    new_value = KeyringVault(service=service).get_secret(keyring_account(ref))
                except VaultError:
                    old_value = new_value = None
                if old_value is not None and new_value is not None and old_value != new_value:
                    conflicts.append("keyring credential: Postlatch and legacy entries differ")
                    status = "conflict"
                elif old_value is not None and new_value is None:
                    status = "migration required"
                elif old_value is not None:
                    status = "already migrated"
                else:
                    status = "no legacy entry"
                items.append(MigrationItem("OS keyring", legacy_service, service, status))
        return IdentityMigrationPreview(tuple(items), tuple(conflicts), needs_passphrase)

    def apply(self, *, passphrase: str | None = None) -> IdentityMigrationResult:
        preview = self.preview()
        if preview.conflicts:
            raise IdentityMigrationError("migration conflicts: " + "; ".join(preview.conflicts))
        if preview.requires_vault_passphrase and not passphrase:
            raise IdentityMigrationError("legacy vault passphrase is required")

        settings = self._legacy_settings()
        vault_item = next((item for item in preview.items if item.kind == "encrypted vault"), None)
        vault_value: str | None = None
        vault_destination: Path | None = None
        if vault_item is not None:
            source_vault = Path(vault_item.source)
            vault_destination = Path(vault_item.destination)
            vault_value = self._read_legacy_vault(source_vault, settings, passphrase or "")
            if vault_destination.exists():
                current = self._read_vault_secret(vault_destination, settings, passphrase or "")
                if current is not None and current != vault_value:
                    raise IdentityMigrationError("Postlatch and legacy vault credentials differ")

        self._migrate_keyring(settings)
        for item in preview.items:
            if item.status != "copy":
                continue
            source, destination = Path(item.source), Path(item.destination)
            if item.kind in {"progress", "learning"}:
                self._backup_database(source, destination)
            else:
                destination.parent.mkdir(parents=True, exist_ok=True)
                self._copy_file(source, destination)

        if vault_item is not None and vault_value is not None and vault_destination is not None:
            source_vault = Path(vault_item.source)
            if vault_destination == source_vault:
                with FileVault(source_vault).open(passphrase or "") as store:
                    current = store.get_secret(self._new_vault_name(settings))
                    if current is None:
                        store.create_secret(self._new_vault_name(settings), vault_value)
                    elif current != vault_value:
                        raise IdentityMigrationError("Postlatch and legacy vault credentials differ")
                    if store.get_secret(self._new_vault_name(settings)) != vault_value:
                        raise IdentityMigrationError("Postlatch vault credential verification failed")
            elif vault_destination.exists():
                with FileVault(vault_destination).open(passphrase or "") as store:
                    current = store.get_secret(self._new_vault_name(settings))
                    if current is None:
                        store.create_secret(self._new_vault_name(settings), vault_value)
                    elif current != vault_value:
                        raise IdentityMigrationError("Postlatch and legacy vault credentials differ")
                    if store.get_secret(self._new_vault_name(settings)) != vault_value:
                        raise IdentityMigrationError("Postlatch vault credential verification failed")
            else:
                vault = FileVault(vault_destination)
                vault.initialize(passphrase or "")
                with vault.open(passphrase or "") as store:
                    store.create_secret(self._new_vault_name(settings), vault_value)
                    if store.get_secret(self._new_vault_name(settings)) != vault_value:
                        raise IdentityMigrationError("Postlatch vault credential verification failed")
            self._rewrite_default_vault_path(settings, vault_destination)

        return IdentityMigrationResult(preview.items)

    def _legacy_settings(self) -> Settings | None:
        if not self.legacy_config.is_file():
            return None
        try:
            settings, _ = load_legacy_settings_for_migration(self.legacy_config)
            return settings
        except Exception as exc:
            raise IdentityMigrationError("could not read legacy configuration") from exc

    @staticmethod
    def _credential_ref(settings: Settings | None) -> CredentialRef | None:
        if settings is None:
            return None
        imap = settings.imap
        return CredentialRef(imap.host, imap.port, imap.username)

    @staticmethod
    def _new_vault_name(settings: Settings | None) -> str:
        ref = IdentityMigrationOperation._credential_ref(settings)
        if ref is None:
            raise IdentityMigrationError("legacy configuration is required for credential migration")
        return vault_secret_name(ref)

    @staticmethod
    def _legacy_vault_name(settings: Settings | None) -> str:
        return IdentityMigrationOperation._new_vault_name(settings).replace("postlatch:", "imapledger:", 1)

    @staticmethod
    def _read_legacy_vault(path: Path, settings: Settings | None, passphrase: str) -> str:
        try:
            with FileVault(path).open(passphrase) as store:
                value = store.get_secret(IdentityMigrationOperation._legacy_vault_name(settings))
        except VaultError:
            raise IdentityMigrationError("could not unlock or read the legacy credential vault") from None
        if value is None:
            raise IdentityMigrationError("legacy vault does not contain the configured account credential")
        return value

    @staticmethod
    def _read_vault_secret(path: Path, settings: Settings | None, passphrase: str) -> str | None:
        try:
            with FileVault(path).open(passphrase) as store:
                return store.get_secret(IdentityMigrationOperation._new_vault_name(settings))
        except VaultError:
            raise IdentityMigrationError("could not unlock or read the Postlatch credential vault") from None

    def _migrate_keyring(self, settings: Settings | None) -> None:
        if settings is None or settings.imap.auth.source is not AuthSource.KEYRING:
            return
        ref = self._credential_ref(settings)
        if ref is None:
            return
        legacy_service = f"{LEGACY_KEYRING_PREFIX}:{ref.normalized_host}:{ref.port}"
        service = keyring_service(ref)
        try:
            legacy = KeyringVault(service=legacy_service)
            current = KeyringVault(service=service)
            old_value = legacy.get_secret(keyring_account(ref))
            new_value = current.get_secret(keyring_account(ref))
            if old_value is None:
                return
            if new_value is not None:
                if new_value != old_value:
                    raise IdentityMigrationError("Postlatch and legacy keyring credentials differ")
                return
            current.set_secret(keyring_account(ref), old_value)
            if current.get_secret(keyring_account(ref)) != old_value:
                raise IdentityMigrationError("Postlatch keyring credential verification failed")
        except VaultError:
            raise IdentityMigrationError("could not migrate the OS keyring credential") from None

    def _rewrite_default_vault_path(self, settings: Settings | None, destination: Path) -> None:
        if settings is None or not self.new_config.exists():
            return
        old_default = (self.legacy_data / "credentials.enc").absolute()
        configured = settings.imap.auth.vault_path
        if configured is None or configured.expanduser().absolute() != old_default:
            return
        lines = self.new_config.read_text(encoding="utf-8").splitlines(keepends=True)
        section = ""
        changed = False
        for index, line in enumerate(lines):
            stripped = line.strip()
            if stripped.startswith("[") and stripped.endswith("]"):
                section = stripped
            elif section == "[imap.auth]" and stripped.startswith("vault_path") and "=" in stripped:
                key, value = stripped.split("=", 1)
                parsed = tomllib.loads(f"[imap.auth]\n{key.strip()} = {value.strip()}")
                path_value = parsed["imap"]["auth"]["vault_path"]
                if Path(path_value).expanduser().absolute() == old_default:
                    ending = "\n" if line.endswith("\n") else ""
                    lines[index] = f"vault_path = {json.dumps(str(destination))}{ending}"
                    changed = True
        if changed:
            self.new_config.write_text("".join(lines), encoding="utf-8")

    @staticmethod
    def _equivalent(source: Path, destination: Path, *, database: bool) -> bool:
        if not database:
            return source.read_bytes() == destination.read_bytes()
        try:
            with (
                sqlite3.connect(f"file:{source}?mode=ro", uri=True) as left,
                sqlite3.connect(f"file:{destination}?mode=ro", uri=True) as right,
            ):
                return tuple(left.iterdump()) == tuple(right.iterdump())
        except sqlite3.Error:
            return False

    @staticmethod
    def _copy_file(source: Path, destination: Path) -> None:
        fd, temporary_name = tempfile.mkstemp(prefix=f".{destination.name}.", suffix=".tmp", dir=destination.parent)
        os.close(fd)
        temporary = Path(temporary_name)
        try:
            shutil.copy2(source, temporary)
            os.link(temporary, destination)
        except FileExistsError as exc:
            raise IdentityMigrationError("migration destination appeared during copy") from exc
        finally:
            temporary.unlink(missing_ok=True)

    @staticmethod
    def _backup_database(source: Path, destination: Path) -> None:
        destination.parent.mkdir(parents=True, exist_ok=True)
        fd, temporary_name = tempfile.mkstemp(prefix=f".{destination.name}.", suffix=".tmp", dir=destination.parent)
        os.close(fd)
        temporary = Path(temporary_name)
        try:
            with (
                sqlite3.connect(f"file:{source}?mode=ro", uri=True) as source_db,
                sqlite3.connect(temporary) as target_db,
            ):
                source_db.backup(target_db)
            os.link(temporary, destination)
            temporary.unlink()
        except Exception:
            temporary.unlink(missing_ok=True)
            raise
