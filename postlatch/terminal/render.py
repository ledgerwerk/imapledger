from __future__ import annotations

from prompt_toolkit.formatted_text import StyleAndTextTuples
from prompt_toolkit.utils import get_cwidth

from .sanitize import terminal_line, truncate_display_width
from .state import WorkbenchState

_WORKSPACE_LABELS = {
    "mail": "Mail",
    "rules": "Rules",
    "jobs": "Jobs",
    "config-ledger": "Config Ledger",
    "system": "System",
}
_NAV_LABELS = (
    ("mail", "1 Mail"),
    ("rules", "2 Rules"),
    ("jobs", "3 Jobs"),
    ("config-ledger", "4 Config"),
    ("system", "5 System"),
)


def _connection_status(state: WorkbenchState) -> tuple[str, str]:
    status = state.connection_status
    if status == "NO_CONFIG":
        return "class:connection.disconnected", "NO CONFIG · 5/e setup"
    if status == "CONFIG_ERROR":
        return "class:connection.error", "CONFIG ERROR · 5/e setup"
    if status == "CREDENTIAL_MISSING":
        return "class:connection.disconnected", "CREDENTIAL MISSING · 5/k configure"
    if status == "DISCONNECTED" and getattr(state.system_info, "auth_source", "") == "vault":
        return "class:connection.disconnected", "DISCONNECTED · vault locked · s connect"
    if status == "CONNECTED":
        return "class:connection.connected", status
    if status in {"ERROR", "CONFIG_ERROR"}:
        return "class:connection.error", status
    return "class:connection.disconnected", status


def _fit_fragments(parts: list[tuple[str, str]], width: int) -> StyleAndTextTuples:
    remaining = max(width, 1)
    fragments: StyleAndTextTuples = []
    for style, text in parts:
        safe = terminal_line(text)
        fitted = truncate_display_width(safe, remaining)
        fragments.append((style, fitted))
        remaining -= sum(max(get_cwidth(char), 0) for char in fitted)
        if fitted != safe or remaining <= 0:
            break
    return fragments


def workspace_header(state: WorkbenchState, *, width: int) -> StyleAndTextTuples:
    workspace = state.workspace.value
    parts: list[tuple[str, str]] = [("class:header.brand", " imapledger")]
    if width < 70:
        parts.append(("class:workspace.active", f" · {_WORKSPACE_LABELS[workspace]}"))
        if workspace == "mail":
            connection_style, status = _connection_status(state)
            parts.append((connection_style, f" · {status.split(' · ', 1)[0]}"))
        return _fit_fragments(parts, width)

    for key, label in _NAV_LABELS:
        style = "class:workspace.active" if workspace == key else "class:workspace"
        parts.append((style, f"  {label}"))
    info = state.system_info
    if width >= 120 and getattr(info, "username", "") and getattr(info, "host", ""):
        parts.append(("class:muted", f"  {info.username}@{info.host}"))
    connection_style, status = _connection_status(state)
    parts.append((connection_style, f"  {status}"))
    return _fit_fragments(parts, width)
