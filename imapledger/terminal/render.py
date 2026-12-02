from __future__ import annotations

from prompt_toolkit.formatted_text import StyleAndTextTuples

from .sanitize import terminal_line, truncate_display_width
from .state import WorkbenchState

_WORKSPACE_LABELS = {
    "mail": "Mail",
    "rules": "Rules",
    "jobs": "Jobs",
    "config-ledger": "Config Ledger",
    "system": "System",
}


def workspace_header(state: WorkbenchState, *, width: int) -> StyleAndTextTuples:
    workspace = _WORKSPACE_LABELS[state.workspace.value]
    if state.workspace.value == "mail":
        info = state.system_info
        status = state.connection_status
        if status == "NO_CONFIG":
            status = "NO CONFIG · 5/e setup"
        elif status == "CONFIG_ERROR":
            status = "CONFIG ERROR · 5/e setup"
        elif status == "CREDENTIAL_MISSING":
            status = "CREDENTIAL MISSING · 5/k configure"
        elif status == "DISCONNECTED" and getattr(info, "auth_source", "") == "vault":
            status = "DISCONNECTED · vault locked · s connect"
        if width < 70:
            text = f" imapledger · {workspace} · {status.split(' · ')[0]}"
        else:
            names = ("1 Mail", "2 Rules", "3 Jobs", "4 Config", "5 System")
            current = " ".join(
                f"[{name}]" if state.workspace.value == key else name
                for key, name in zip(_WORKSPACE_LABELS, names, strict=True)
            )
            text = f" imapledger · {workspace} · {status}  {current}"
            if width >= 120 and getattr(info, "username", "") and getattr(info, "host", ""):
                text = f" imapledger · {workspace} · {info.username}@{info.host} · {status}  {current}"
    elif width < 70:
        text = f" imapledger · {workspace}"
    else:
        names = ("1 Mail", "2 Rules", "3 Jobs", "4 Config", "5 System")
        current = " ".join(
            f"[{name}]" if state.workspace.value == key else name
            for key, name in zip(_WORKSPACE_LABELS, names, strict=True)
        )
        text = f" imapledger · {workspace}  {current}  · {state.connection_status} "
    return [("class:header", truncate_display_width(terminal_line(text), max(1, width)))]
