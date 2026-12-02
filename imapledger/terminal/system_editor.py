from __future__ import annotations

import json
import tomllib
from dataclasses import replace
from pathlib import Path

from ..config import ConfigError, ImapSettings, Settings
from .system import CredentialDeleteRequest, CredentialSetRequest, SetupRequest, VaultPassphraseRequest


def setup_editor_text(config_path: Path, settings: Settings | None) -> str:
    imap = settings.imap if settings is not None else None
    return (
        f"config_path = {json.dumps(str(config_path), ensure_ascii=False)}\n"
        f"host = {json.dumps(imap.host if imap else '', ensure_ascii=False)}\n"
        f"port = {imap.port if imap else 993}\n"
        f"username = {json.dumps(imap.username if imap else '', ensure_ascii=False)}\n"
        "overwrite = false\n"
    )


def parse_setup_editor(source: str, current_settings: Settings | None) -> SetupRequest:
    values = tomllib.loads(source)
    if set(values) - {"config_path", "host", "port", "username", "overwrite"}:
        raise ValueError("unknown setup option")
    path = values.get("config_path", "")
    host = values.get("host", "")
    port = values.get("port", 993)
    username = values.get("username", "")
    overwrite = values.get("overwrite", False)
    if not isinstance(path, str) or not path.strip():
        raise ValueError("config_path must name a local file")
    if not isinstance(host, str) or not host.strip():
        raise ValueError("host must not be empty")
    if isinstance(port, bool) or not isinstance(port, int):
        raise ValueError("port must be an integer")
    if not isinstance(username, str) or not username.strip():
        raise ValueError("username must not be empty")
    if not isinstance(overwrite, bool):
        raise ValueError("overwrite must be true or false")
    try:
        imap = (
            replace(current_settings.imap, host=host.strip(), port=port, username=username.strip())
            if current_settings is not None
            else ImapSettings(host=host.strip(), port=port, username=username.strip())
        )
        settings = replace(current_settings, imap=imap) if current_settings is not None else Settings(imap=imap)
    except (ConfigError, TypeError, ValueError) as exc:
        raise ValueError(str(exc)) from exc
    return SetupRequest(Path(path).expanduser(), settings, overwrite)


def parse_credential_set(source: str, *, minimum_length: int) -> CredentialSetRequest:
    lines = source.splitlines()
    if len(lines) > 5:
        raise ValueError("credential form has too many lines")
    lines += [""] * (5 - len(lines))
    storage, password, passphrase, confirmation, replace_value = lines
    if storage not in {"auto", "keyring", "vault"}:
        raise ValueError("storage must be auto, keyring, or vault")
    if not password:
        raise ValueError("IMAP password must not be empty")
    if storage == "vault":
        if len(passphrase) < minimum_length or passphrase != confirmation:
            raise ValueError("Vault passphrases are too short or do not match")
    if replace_value not in {"", "true", "false"}:
        raise ValueError("replace must be true or false")
    return CredentialSetRequest(storage, password, passphrase if storage == "vault" else None, replace_value == "true")


def parse_credential_delete(source: str) -> CredentialDeleteRequest:
    if "\n" in source or "\r" in source:
        raise ValueError("vault passphrase must be one line")
    if not source:
        raise ValueError("vault passphrase must not be empty")
    return CredentialDeleteRequest(source)


def parse_vault_passphrase(source: str, *, minimum_length: int) -> VaultPassphraseRequest:
    lines = source.splitlines()
    if len(lines) != 3:
        raise ValueError("Enter the current passphrase, new passphrase, and confirmation on three lines")
    old_passphrase, new_passphrase, confirmation = lines
    if not old_passphrase or len(new_passphrase) < minimum_length or new_passphrase != confirmation:
        raise ValueError("Passphrases are missing, too short, or do not match")
    return VaultPassphraseRequest(old_passphrase, new_passphrase)
