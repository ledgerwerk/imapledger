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
    vault_secret_name_for_prefix,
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
        return self._preview()[0]

    def _preview(self) -> tuple[IdentityMigrationPreview, bytes | None, bytes | None]:
        items: list[MigrationItem] = []
        conflicts: list[str] = []
        settings = self._legacy_settings()
        config_source_bytes = self.legacy_config.read_bytes() if self.legacy_config.is_file() else None
        expected_config_bytes = None
        if config_source_bytes is not None:
            expected_config_bytes = self._expected_migrated_config(
                config_source_bytes.decode("utf-8"), settings
            ).encode("utf-8")

        pairs = (
            ("configuration", self.legacy_config, self.new_config, False),
            ("rules", self.legacy_config.with_name("rules.toml"), self.new_config.with_name("rules.toml"), False),
            ("progress", self.legacy_state / "progress.sqlite3", self.new_state / "progress.sqlite3", True),
            ("learning", self.legacy_state / "learning.sqlite3", self.new_state / "learning.sqlite3", True),
        )
        for kind, source, destination, database in pairs:
            if not source.exists():
                continue
            detail = ""
            if kind == "configuration":
                if expected_config_bytes is None or config_source_bytes is None:
                    raise IdentityMigrationError("could not read legacy configuration")
                if not destination.exists():
                    status = "copy"
                else:
                    destination_bytes = destination.read_bytes()
                    if destination_bytes == expected_config_bytes:
                        status = "already migrated"
                    elif expected_config_bytes != config_source_bytes and destination_bytes == config_source_bytes:
                        status = "resume"
                        detail = "destination is an exact legacy copy; the Postlatch vault path rewrite remains"
                    else:
                        status = "conflict"
                        conflicts.append("configuration: destination already exists with different data")
            elif not destination.exists():
                status = "copy"
            elif self._equivalent(source, destination, database=database):
                status = "already migrated"
            else:
                status = "conflict"
                conflicts.append(f"{kind}: destination already exists with different data")
            items.append(MigrationItem(kind, str(source), str(destination), status, detail))

        needs_passphrase = False
        if settings is not None and settings.imap.auth.source is AuthSource.VAULT:
            configured_path = settings.imap.auth.vault_path
            old_default = self.legacy_data / "credentials.enc"
            configured = configured_path.expanduser().absolute() if configured_path is not None else None
            source_vault = configured or old_default
            destination_vault = (
                default_credential_vault_path()
                if configured is None or configured == old_default.absolute()
                else configured
            )
            if source_vault.is_file():
                needs_passphrase = True
                status = (
                    "verify during apply"
                    if destination_vault.exists() and destination_vault != source_vault
                    else "passphrase required"
                )
                detail = "the existing legacy passphrase will be preserved"
            else:
                status = "conflict"
                detail = f"configured legacy credential vault does not exist: {source_vault}"
                conflicts.append(detail)
            items.append(MigrationItem("encrypted vault", str(source_vault), str(destination_vault), status, detail))

        if settings is not None and settings.imap.auth.source is AuthSource.KEYRING:
            ref = self._credential_ref(settings)
            if ref is not None:
                service = keyring_service(ref)
                legacy_service = f"{LEGACY_KEYRING_PREFIX}:{ref.normalized_host}:{ref.port}"
                try:
                    old_value = KeyringVault(service=legacy_service).get_secret(keyring_account(ref))
                    new_value = KeyringVault(service=service).get_secret(keyring_account(ref))
                except VaultError:
                    status = "backend unavailable"
                    conflicts.append("configured OS keyring backend is unavailable")
                else:
                    if old_value is not None and new_value is not None and old_value != new_value:
                        conflicts.append("keyring credential: Postlatch and legacy entries differ")
                        status = "conflict"
                    elif old_value is not None and new_value is None:
                        status = "migration required"
                    elif old_value is not None:
                        status = "already migrated"
                    elif new_value is not None:
                        status = "Postlatch credential already present"
                    else:
                        status = "conflict"
                        conflicts.append("configured OS keyring credential is missing from both namespaces")
                items.append(MigrationItem("OS keyring", legacy_service, service, status))
        return (
            IdentityMigrationPreview(tuple(items), tuple(conflicts), needs_passphrase),
            config_source_bytes,
            expected_config_bytes,
        )

    def apply(self, *, passphrase: str | None = None) -> IdentityMigrationResult:
        preview, config_source_bytes, expected_config_bytes = self._preview()
        if preview.conflicts:
            raise IdentityMigrationError("migration conflicts: " + "; ".join(preview.conflicts))
        if preview.requires_vault_passphrase and not passphrase:
            raise IdentityMigrationError("legacy vault passphrase is required")

        settings = self._legacy_settings()
        config_item = next((item for item in preview.items if item.kind == "configuration"), None)
        if config_item is not None:
            source, destination = Path(config_item.source), Path(config_item.destination)
            if config_source_bytes is None or expected_config_bytes is None:
                raise IdentityMigrationError("could not read legacy configuration")
            if config_item.status == "resume":
                if (
                    source.read_bytes() != config_source_bytes
                    or destination.read_bytes() != config_source_bytes
                    or expected_config_bytes == config_source_bytes
                ):
                    raise IdentityMigrationError(
                        "configuration changed during migration; refusing to rewrite the destination"
                    )
            elif config_item.status == "already migrated" and destination.read_bytes() != expected_config_bytes:
                raise IdentityMigrationError("Postlatch configuration changed during migration")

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

        if vault_item is not None and vault_value is not None and vault_destination is not None:
            source_vault = Path(vault_item.source)
            vault_name = self._new_vault_name(settings)
            if vault_destination == source_vault:
                try:
                    with self._open_vault(source_vault, settings).open(passphrase or "") as store:
                        current = store.get_secret(vault_name)
                        if current is None:
                            store.create_secret(vault_name, vault_value)
                        elif current != vault_value:
                            raise IdentityMigrationError("Postlatch and legacy vault credentials differ")
                        if store.get_secret(vault_name) != vault_value:
                            raise IdentityMigrationError("Postlatch vault credential verification failed")
                except VaultError:
                    raise IdentityMigrationError("could not update the Postlatch credential vault") from None
            elif vault_destination.exists():
                try:
                    with self._open_vault(vault_destination, settings).open(passphrase or "") as store:
                        current = store.get_secret(vault_name)
                        if current is None:
                            store.create_secret(vault_name, vault_value)
                        elif current != vault_value:
                            raise IdentityMigrationError("Postlatch and legacy vault credentials differ")
                        if store.get_secret(vault_name) != vault_value:
                            raise IdentityMigrationError("Postlatch vault credential verification failed")
                except VaultError:
                    raise IdentityMigrationError("could not update the Postlatch credential vault") from None
            else:
                try:
                    vault_destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                    with tempfile.TemporaryDirectory(
                        prefix=f".{vault_destination.name}.", dir=vault_destination.parent
                    ) as staging_dir:
                        staged_path = Path(staging_dir) / vault_destination.name
                        vault = self._new_migrated_vault(staged_path, settings, passphrase or "")
                        vault.initialize(passphrase or "")
                        with vault.open(passphrase or "") as store:
                            store.create_secret(vault_name, vault_value)
                            if store.get_secret(vault_name) != vault_value:
                                raise IdentityMigrationError("Postlatch vault credential verification failed")
                        try:
                            os.link(staged_path, vault_destination)
                        except FileExistsError:
                            raise IdentityMigrationError(
                                "Postlatch credential vault appeared during migration"
                            ) from None
                except VaultError:
                    raise IdentityMigrationError("could not create the Postlatch credential vault") from None
                except OSError:
                    raise IdentityMigrationError("could not create the Postlatch credential vault") from None

        for item in preview.items:
            source, destination = Path(item.source), Path(item.destination)
            if item.kind == "configuration":
                if item.status == "copy":
                    self._copy_migrated_config(source, destination, config_source_bytes, expected_config_bytes)
                elif item.status == "resume":
                    self._resume_migrated_config(source, destination, config_source_bytes, expected_config_bytes)
                continue
            if item.status != "copy":
                continue
            if item.kind in {"progress", "learning"}:
                self._backup_database(source, destination)
            else:
                destination.parent.mkdir(parents=True, exist_ok=True)
                self._copy_file(source, destination)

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
        ref = IdentityMigrationOperation._credential_ref(settings)
        if ref is None:
            raise IdentityMigrationError("legacy configuration is required for credential migration")
        return vault_secret_name_for_prefix(ref, LEGACY_KEYRING_PREFIX)

    @staticmethod
    def _vault_minimum(settings: Settings | None) -> int:
        if settings is None:
            raise IdentityMigrationError("legacy configuration is required for credential migration")
        return settings.imap.auth.vault_min_passphrase_length

    @staticmethod
    def _open_vault(path: Path, settings: Settings | None) -> FileVault:
        return FileVault(
            path,
            min_passphrase_length=IdentityMigrationOperation._vault_minimum(settings),
        )

    @staticmethod
    def _new_migrated_vault(path: Path, settings: Settings | None, passphrase: str) -> FileVault:
        if not passphrase:
            raise IdentityMigrationError("legacy vault passphrase is required")
        migration_minimum = min(IdentityMigrationOperation._vault_minimum(settings), len(passphrase))
        return FileVault(path, min_passphrase_length=migration_minimum)

    @staticmethod
    def _read_legacy_vault(path: Path, settings: Settings | None, passphrase: str) -> str:
        try:
            with IdentityMigrationOperation._open_vault(path, settings).open(passphrase) as store:
                value = store.get_secret(IdentityMigrationOperation._legacy_vault_name(settings))
        except VaultError:
            raise IdentityMigrationError("could not unlock or read the legacy credential vault") from None
        if value is None:
            raise IdentityMigrationError("legacy vault does not contain the configured account credential")
        return value

    @staticmethod
    def _read_vault_secret(path: Path, settings: Settings | None, passphrase: str) -> str | None:
        try:
            with IdentityMigrationOperation._open_vault(path, settings).open(passphrase) as store:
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
                if new_value is None:
                    raise IdentityMigrationError("configured OS keyring credential is missing")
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

    def _expected_migrated_config(self, legacy_text: str, settings: Settings | None) -> str:
        if settings is None:
            return legacy_text
        configured = settings.imap.auth.vault_path
        old_default = (self.legacy_data / "credentials.enc").absolute()
        if configured is None or configured.expanduser().absolute() != old_default:
            return legacy_text

        postlatch_default = default_credential_vault_path()
        lines = legacy_text.splitlines(keepends=True)
        section = ""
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
                    lines[index] = f"vault_path = {json.dumps(str(postlatch_default))}{ending}"
        return "".join(lines)

    @staticmethod
    def _copy_migrated_config(
        source: Path,
        destination: Path,
        source_content: bytes | None,
        expected_content: bytes | None,
    ) -> None:
        if source_content is None or expected_content is None:
            raise IdentityMigrationError("could not read legacy configuration")
        if source.read_bytes() != source_content:
            raise IdentityMigrationError("legacy configuration changed during migration")
        destination.parent.mkdir(parents=True, exist_ok=True)
        fd, temporary_name = tempfile.mkstemp(prefix=f".{destination.name}.", suffix=".tmp", dir=destination.parent)
        os.close(fd)
        temporary = Path(temporary_name)
        try:
            shutil.copy2(source, temporary)
            if temporary.read_bytes() != source_content or source.read_bytes() != source_content:
                raise IdentityMigrationError("legacy configuration changed during migration")
            temporary.write_bytes(expected_content)
            os.link(temporary, destination)
        except FileExistsError:
            raise IdentityMigrationError("migration destination appeared during copy") from None
        except OSError:
            raise IdentityMigrationError("could not write migrated configuration") from None
        finally:
            temporary.unlink(missing_ok=True)

    @staticmethod
    def _resume_migrated_config(
        source: Path,
        destination: Path,
        source_content: bytes | None,
        expected_content: bytes | None,
    ) -> None:
        if source_content is None or expected_content is None:
            raise IdentityMigrationError("could not read legacy configuration")
        if source.read_bytes() != source_content or destination.read_bytes() != source_content:
            raise IdentityMigrationError("configuration changed during migration; refusing to rewrite the destination")
        fd, temporary_name = tempfile.mkstemp(prefix=f".{destination.name}.", suffix=".tmp", dir=destination.parent)
        os.close(fd)
        temporary = Path(temporary_name)
        try:
            shutil.copy2(destination, temporary)
            if temporary.read_bytes() != source_content:
                raise IdentityMigrationError(
                    "configuration changed during migration; refusing to rewrite the destination"
                )
            temporary.write_bytes(expected_content)
            if source.read_bytes() != source_content or destination.read_bytes() != source_content:
                raise IdentityMigrationError(
                    "configuration changed during migration; refusing to rewrite the destination"
                )
            os.replace(temporary, destination)
        except OSError:
            raise IdentityMigrationError("could not write migrated configuration") from None
        finally:
            temporary.unlink(missing_ok=True)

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
