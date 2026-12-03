from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from ..config_ledger import ConfigPullPreview, ConfigToolSummary, ConfigVersionRecord


@dataclass(frozen=True, slots=True)
class ConfigPushRequest:
    tool: str
    path: Path
    allow_sensitive_plaintext: bool = False
    resolve_conflict: bool = False


@dataclass(frozen=True, slots=True)
class ConfigPullRequest:
    tool: str
    version_id: str | None = None
    target: str | None = None


@dataclass(frozen=True, slots=True)
class ConfigPullToken:
    tool: str
    version_id: str
    target: Path
    content_sha256: str
    target_exists: bool
    target_sha256: str | None
    already_up_to_date: bool


@dataclass(frozen=True, slots=True)
class ConfigLedgerToolsOutcome:
    tools: tuple[ConfigToolSummary, ...]


@dataclass(frozen=True, slots=True)
class ConfigLedgerMutationOutcome:
    tools: tuple[ConfigToolSummary, ...]
    message: str
    info: object | None = None
    routing_rules: object | None = None
    snapshot: object | None = None


@dataclass(frozen=True, slots=True)
class ConfigLedgerVersionsOutcome:
    tool: str
    versions: tuple[ConfigVersionRecord, ...]


@dataclass(frozen=True, slots=True)
class ConfigLedgerTextOutcome:
    tool: str
    title: str
    text: str


@dataclass(frozen=True, slots=True)
class ConfigPullPreviewOutcome:
    token: ConfigPullToken
    diff: str


@dataclass(frozen=True, slots=True)
class ConfigPullApplyRequest:
    token: ConfigPullToken


def config_pull_token(preview: ConfigPullPreview) -> ConfigPullToken:
    return ConfigPullToken(
        tool=preview.tool,
        version_id=preview.version_id,
        target=preview.target,
        content_sha256=preview.content_sha256,
        target_exists=preview.target_exists,
        target_sha256=preview.target_sha256,
        already_up_to_date=preview.already_up_to_date,
    )


def pull_preview_matches(token: ConfigPullToken, preview: ConfigPullPreview) -> bool:
    return (
        token.tool == preview.tool
        and token.version_id == preview.version_id
        and token.target == preview.target
        and token.content_sha256 == preview.content_sha256
        and token.target_exists == preview.target_exists
        and token.target_sha256 == preview.target_sha256
        and token.already_up_to_date == preview.already_up_to_date
    )


def redact_config_text(text: str) -> str:
    from ..config_snapshot import sensitive_fields

    if sensitive_fields(text):
        return "[Snapshot content hidden because likely sensitive fields were detected.]"
    return text


def redact_config_diff(diff: str) -> str:
    from ..config_snapshot import sensitive_fields

    content_lines = []
    for line in diff.splitlines():
        if line.startswith(("+++", "---")):
            continue
        content_lines.append(line[1:] if line.startswith(("+", "-")) else line)
    if sensitive_fields("\n".join(content_lines)):
        return "[Diff hidden because likely sensitive fields were detected.]"
    return diff
