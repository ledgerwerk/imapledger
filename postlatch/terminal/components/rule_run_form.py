from __future__ import annotations

from ..rule_run_form import RuleRunOverlay
from ..sanitize import terminal_line, truncate_display_width


def rule_run_form_fragments(
    overlay: RuleRunOverlay,
    *,
    width: int = 80,
    height: int = 18,
) -> list[tuple[str, str]]:
    draft = overlay.draft
    if draft.folder_picker_open:
        fragments: list[tuple[str, str]] = [("class:header", " RULE RUN · SOURCE FOLDERS\n\n")]
        if overlay.available_folders:
            visible_rows = max(height - 6, 1)
            cursor_index = draft.folder_index % len(overlay.available_folders)
            first_index = max(
                0,
                min(
                    cursor_index - visible_rows // 2,
                    len(overlay.available_folders) - visible_rows,
                ),
            )
            last_index = min(first_index + visible_rows, len(overlay.available_folders))
            if first_index:
                fragments.append(("class:muted", f" ... {first_index} folders above\n"))
            for index in range(first_index, last_index):
                folder = overlay.available_folders[index]
                selected = folder in draft.folders
                marker = "x" if selected else " "
                cursor = ">" if index == cursor_index else " "
                style = "class:focus" if index == cursor_index else ""
                text = f" {cursor} [{marker}] {terminal_line(folder)}"
                fragments.append((style, truncate_display_width(text, width) + "\n"))
            if last_index < len(overlay.available_folders):
                remaining = len(overlay.available_folders) - last_index
                fragments.append(("class:muted", f" ... {remaining} folders below\n"))
        else:
            fragments.append(("class:muted", " No selectable source folders are available.\n"))
        fragments.append(("class:muted", "\n j/k move   Space toggle   Enter accept   Esc back\n"))
        return fragments

    selected_folders = ", ".join(terminal_line(folder) for folder in draft.folders) or "none selected"
    limit = "Unlimited per folder" if draft.limit is None else f"{draft.limit} per folder"
    sort = "Oldest first" if draft.sort == "oldest" else "Newest first"
    scope = terminal_line(draft.rule_scope or "All enabled rules")
    message_selection = {
        "continue": "Continue",
        "pending": "Pending actions",
        "outdated": "Recheck outdated",
        "errors": "Retry errors",
        "all": "Recheck all",
    }[draft.message_selection]
    queue = {
        "continue": "unchecked",
        "pending": "pending",
        "outdated": "outdated",
        "errors": "error",
        "all": "all",
    }[draft.message_selection]
    if not draft.folders:
        start_value = "Disabled · select source folders"
    elif len(draft.folders) == 1:
        start_value = (
            f"All remaining {queue} messages" if draft.limit is None else f"Next {draft.limit} {queue} messages"
        )
    else:
        start_value = (
            f"All remaining {queue} messages per selected folder"
            if draft.limit is None
            else f"Up to {draft.limit} {queue} messages per selected folder"
        )
    fields = (
        ("Source folders", f"{len(draft.folders)} selected · {selected_folders}"),
        ("Mode", "Apply" if draft.apply else "Preview"),
        ("Limit", limit),
        ("Sort", sort),
        ("Rule scope", scope),
        ("Messages", message_selection),
        ("Start run", start_value),
    )
    fragments = [("class:header", " RULE RUN\n\n")]
    for index, (label, value) in enumerate(fields):
        if index == len(fields) - 1:
            fragments.append(("class:header", "\n Local history\n"))
            summary = overlay.history_summary
            if overlay.history_loading:
                fragments.append(("class:muted", " Loading local database counts…\n"))
            elif summary is None:
                text = (
                    " Select source folders to view local history.\n"
                    if not draft.folders
                    else " Local history unavailable.\n"
                )
                fragments.append(("class:muted", text))
            else:
                for name, count in (
                    ("Checked", summary.checked),
                    ("Outdated", summary.outdated),
                    ("Pending", summary.pending),
                    ("Errors", summary.errors),
                ):
                    fragments.append(("class:muted", f" {name:<18} {count}\n"))
                fragments.append(("class:muted", " Counts are local and not reconciled with the server.\n"))
        active = index == draft.field_index
        style = "class:focus" if active else ""
        if index == len(fields) - 1 and not draft.folders:
            style = "class:muted"
        row = f" {'>' if active else ' '} {label:<18} {value}\n"
        fragments.append((style, truncate_display_width(row, width)))
    fragments.append(("class:muted", "\n All message queues are available in Preview and Apply.\n"))
    fragments.append(("class:muted", " j/k field   h/l change   Enter select/start   Space toggle   Esc cancel\n"))
    return fragments
