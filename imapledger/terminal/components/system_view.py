from __future__ import annotations

from ..sanitize import terminal_line
from ..state import WorkbenchState


def system_rows(state: WorkbenchState) -> list[tuple[str, str]]:
    info = state.system_info
    fragments: list[tuple[str, str]] = [("class:header", " System · configuration and connection\n")]
    if info is None:
        fragments.append(("class:error", " System information is unavailable. Reload local configuration.\n"))
        return fragments
    fragments.extend(
        [
            ("", f" Configuration status: {terminal_line(info.session_status)}\n"),
            ("", f" Config path: {terminal_line(info.config_path)}\n"),
        ]
    )
    if info.host:
        fragments.extend(
            [
                ("", f" IMAP host: {terminal_line(info.host)}:{info.port}\n"),
                ("", f" Username: {terminal_line(info.username)}\n"),
                ("", f" Authentication source: {terminal_line(info.auth_source)}\n"),
                ("", f" Credential: {terminal_line(info.credential_summary)}\n"),
                ("", f" Rules file: {terminal_line(info.rules_status)}\n"),
                ("", f" Config Ledger: {terminal_line(info.config_store_status)}\n"),
            ]
        )
    else:
        fragments.append(("class:muted", " Configuration is missing or invalid. Use e to set up a connection.\n"))
    if info.error_type:
        fragments.append(("class:error", f" Last error type: {terminal_line(info.error_type)}\n"))
    fragments.append(
        (
            "class:muted",
            "\n Actions: e setup · c connect · d disconnect · D Doctor · k credential · "
            "x delete · p vault · v config · r reload\n",
        )
    )
    if state.system_operation_running:
        fragments.append(("class:muted", " System operation is running…\n"))
    if state.system_doctor_loading:
        fragments.append(("class:muted", " Running read-only diagnostics…\n"))
    if state.system_doctor_rows:
        fragments.append(("class:header", "\n Doctor results · source folders are read-only\n"))
        for row in state.system_doctor_rows:
            capabilities = ", ".join(row.capabilities) or "none"
            missing = ", ".join(row.missing_capabilities)
            destinations = ", ".join(f"{name}:{status}" for name, status in row.destinations) or "none"
            detail = (
                f" {row.folder}: {'healthy' if row.ok else 'failed'} · "
                f"source={'open' if row.opened else 'failed'} · capabilities={capabilities}"
            )
            if missing:
                detail += f" · missing={missing}"
            detail += f" · destinations={destinations} · {row.probe} · errors={','.join(row.errors) or 'none'}"
            fragments.append(("class:success" if row.ok else "class:error", terminal_line(detail) + "\n"))
    if state.system_effective_config:
        fragments.append(("class:header", "\n Effective configuration · credentials are stored separately\n"))
        fragments.extend(("", terminal_line(line) + "\n") for line in state.system_effective_config.splitlines())
    return fragments
