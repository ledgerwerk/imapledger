from __future__ import annotations

from ..sanitize import terminal_line, truncate_display_width
from ..state import WorkbenchState


def config_ledger_rows(state: WorkbenchState, *, width: int) -> list[tuple[str, str]]:
    fragments: list[tuple[str, str]] = [("class:header", " Config Ledger · remote snapshots\n")]
    if state.connection_status != "CONNECTED":
        fragments.append(("class:muted", " Connect from System to browse the configured IMAP Config Ledger.\n"))
        return fragments
    if state.config_ledger_loading:
        fragments.append(("class:muted", " Loading Config Ledger…\n"))
    if state.config_ledger_view == "text":
        fragments.append(("class:header", f"\n {terminal_line(state.config_ledger_text_title)}\n"))
        rows = state.config_ledger_text.splitlines()[state.config_ledger_scroll : state.config_ledger_scroll + 30]
        for row in rows:
            fragments.append(("", truncate_display_width(terminal_line(row), width) + "\n"))
        return fragments
    if state.config_ledger_view == "versions":
        tool = terminal_line(state.config_ledger_selected_tool or "")
        fragments.append(("class:header", f"\n Versions for {tool}\n"))
        fragments.append(
            (
                "class:muted",
                "   Current  Version                         Created              SHA256        Size  Parents\n",
            )
        )
        for index, record in enumerate(state.config_ledger_versions):
            meta = record.meta
            marker = ">" if index == state.config_ledger_version_index else " "
            current = "CURRENT" if record.current else "HEAD" if record.head else ""
            row = (
                f"{marker}  {current:<7}  {meta.version_id:<30}  {meta.created_at.isoformat():<20}  "
                f"{meta.content_sha256[:12]}  {meta.size_bytes:>6}  {', '.join(meta.parent_version_ids)}"
            )
            fragments.append(
                (
                    "class:list.selected" if marker == ">" else "",
                    truncate_display_width(terminal_line(row), width) + "\n",
                )
            )
        return fragments
    fragments.append(
        (
            "class:muted",
            "\n Tools / configurations · Enter view · v versions · c cat · d diff · p push · P pull · r refresh\n",
        )
    )
    if not state.config_ledger_tools:
        fragments.append(("class:muted", " No Config Ledger snapshots found. Press p to push a local file.\n"))
    for index, summary in enumerate(state.config_ledger_tools):
        marker = ">" if index == state.config_ledger_tool_index else " "
        detail = summary.details[0] if summary.details else ""
        row = (
            f"{marker} {summary.tool:<24.24} {summary.status.value:<8} versions={summary.versions:<4} "
            f"heads={summary.heads:<2} current={summary.current or '-'} {summary.default_path or ''} {detail}"
        )
        fragments.append(
            ("class:list.selected" if marker == ">" else "", truncate_display_width(terminal_line(row), width) + "\n")
        )
    return fragments
