from __future__ import annotations

import json
import tomllib
from pathlib import Path

from .config_ledger import ConfigPullRequest, ConfigPushRequest


def push_editor_text(tool: str | None) -> str:
    return (
        f"tool = {json.dumps(tool or '', ensure_ascii=False)}\n"
        'path = ""\n'
        "allow_sensitive_plaintext = false\n"
        "resolve_conflict = false\n"
    )


def parse_push_editor(source: str) -> ConfigPushRequest:
    values = tomllib.loads(source)
    if set(values) - {"tool", "path", "allow_sensitive_plaintext", "resolve_conflict"}:
        raise ValueError("unknown Config Ledger push option")
    tool = values.get("tool", "")
    path = values.get("path", "")
    allow_sensitive = values.get("allow_sensitive_plaintext", False)
    resolve_conflict = values.get("resolve_conflict", False)
    if not isinstance(tool, str) or not tool.strip():
        raise ValueError("tool must be a non-empty name")
    if not isinstance(path, str) or not path.strip():
        raise ValueError("path must be a local configuration file")
    if not isinstance(allow_sensitive, bool) or not isinstance(resolve_conflict, bool):
        raise ValueError("push acknowledgements must be true or false")
    return ConfigPushRequest(
        tool=tool.strip(),
        path=Path(path).expanduser(),
        allow_sensitive_plaintext=allow_sensitive,
        resolve_conflict=resolve_conflict,
    )


def pull_editor_text(tool: str, version_id: str | None = None) -> str:
    return (
        f"tool = {json.dumps(tool, ensure_ascii=False)}\n"
        f"version = {json.dumps(version_id or '', ensure_ascii=False)}\n"
        'target = ""\n'
    )


def parse_pull_editor(source: str) -> ConfigPullRequest:
    values = tomllib.loads(source)
    if set(values) - {"tool", "version", "target"}:
        raise ValueError("unknown Config Ledger pull option")
    tool = values.get("tool", "")
    version = values.get("version", "")
    target = values.get("target", "")
    if not isinstance(tool, str) or not tool.strip():
        raise ValueError("tool must be a non-empty name")
    if not isinstance(version, str) or not isinstance(target, str):
        raise ValueError("version and target must be strings")
    return ConfigPullRequest(tool.strip(), version.strip() or None, target.strip() or None)
