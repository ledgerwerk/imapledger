from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from ..config import Settings


@dataclass(frozen=True, slots=True)
class SystemInfo:
    config_path: str
    session_status: str
    host: str = ""
    port: int | None = None
    username: str = ""
    auth_source: str = ""
    credential_summary: str = "not inspected"
    rules_status: str = "not loaded"
    config_store_status: str = "disabled"
    vault_min_passphrase_length: int = 0
    error_type: str | None = None
    settings: Settings | None = field(default=None, repr=False)


@dataclass(slots=True)
class ConnectRequest:
    secret: str = field(default="", repr=False)

    def clear(self) -> None:
        self.secret = ""


@dataclass(frozen=True, slots=True)
class SystemOutcome:
    operation: str
    success: bool
    info: SystemInfo
    message: str
    effective_config: str = ""
    routing_rules: object | None = field(default=None, repr=False)
    snapshot: object | None = field(default=None, repr=False)


@dataclass(frozen=True, slots=True)
class SetupRequest:
    config_path: Path
    settings: Settings = field(repr=False)
    overwrite: bool = False


@dataclass(slots=True)
class CredentialSetRequest:
    storage: str
    password: str = field(repr=False)
    passphrase: str | None = field(default=None, repr=False)
    replace: bool = False

    def clear(self) -> None:
        self.password = ""
        self.passphrase = None


@dataclass(slots=True)
class CredentialDeleteRequest:
    passphrase: str | None = field(default=None, repr=False)

    def clear(self) -> None:
        self.passphrase = None


@dataclass(slots=True)
class VaultPassphraseRequest:
    old_passphrase: str = field(repr=False)
    new_passphrase: str = field(repr=False)

    def clear(self) -> None:
        self.old_passphrase = ""
        self.new_passphrase = ""


@dataclass(frozen=True, slots=True)
class DoctorRow:
    folder: str
    opened: bool
    capabilities: tuple[str, ...]
    missing_capabilities: tuple[str, ...]
    destinations: tuple[tuple[str, str], ...]
    probe: str
    errors: tuple[str, ...]
    ok: bool


def system_info(session) -> SystemInfo:
    settings = session.settings
    if settings is None:
        return SystemInfo(
            config_path=str(session.config_path),
            session_status=session.status.value,
            error_type=session.error_type,
        )
    auth = settings.imap.auth
    return SystemInfo(
        config_path=str(session.config_path),
        session_status=session.status.value,
        host=settings.imap.host,
        port=settings.imap.port,
        username=settings.imap.username,
        auth_source=auth.source.value,
        credential_summary=session.credential_summary,
        rules_status=f"error ({session.rules_error_type})" if session.rules_error_type else "loaded",
        config_store_status=(
            f"enabled · {settings.config_store.folder}" if settings.config_store is not None else "disabled"
        ),
        vault_min_passphrase_length=auth.vault_min_passphrase_length,
        error_type=session.error_type,
        settings=settings,
    )


def doctor_row(result) -> DoctorRow:
    capabilities = tuple(sorted(item.decode("ascii", errors="replace") for item in result.capabilities))
    missing = tuple(item.decode("ascii", errors="replace") for item in result.missing_capabilities)
    destinations = tuple(
        (name, "ok" if exists else "missing" if exists is False else "unknown") for name, exists in result.destinations
    )
    probe = "not run"
    if result.probe is not None:
        probe = f"UIDVALIDITY {result.probe.uidvalidity}, {result.probe.message_count} messages"
    return DoctorRow(
        folder=result.folder,
        opened=result.opened,
        capabilities=capabilities,
        missing_capabilities=missing,
        destinations=destinations,
        probe=probe,
        errors=tuple(type(error).__name__ for error in result.errors),
        ok=result.ok,
    )
