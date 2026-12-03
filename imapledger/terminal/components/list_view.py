from __future__ import annotations

from prompt_toolkit.formatted_text import StyleAndTextTuples

from ..sanitize import terminal_line, truncate_display_width
from ..selectors import visible_messages
from ..state import MailPanel, WorkbenchState


def folder_rows(state: WorkbenchState, *, width: int, focused: bool) -> StyleAndTextTuples:
    title_style = "class:panel.title.focused" if focused else "class:panel.title"
    fragments: StyleAndTextTuples = [(title_style, " FOLDERS\n")]
    if not state.folders:
        fragments.append(("class:muted", "   No folders loaded.\n"))
        return fragments
    for index, folder in enumerate(state.folders):
        selected = index == state.folder_index
        style = "class:list.selected" if selected and focused else "class:list.dim" if not folder.selectable else ""
        marker = ">" if selected else " "
        total = "?" if folder.total is None else str(folder.total)
        unread = f" {folder.unread} unread" if folder.unread else ""
        suffix = f" {total}{unread}"
        name_width = max(1, width - len(suffix) - 4)
        label = truncate_display_width(terminal_line(folder.name), name_width)
        fragments.append((style, f"{marker} {label}{suffix}\n"))
    return fragments


def message_rows(state: WorkbenchState, *, width: int, focused: bool) -> StyleAndTextTuples:
    filter_text = f" · /{terminal_line(state.message_filter)}" if state.message_filter else ""
    title_style = "class:panel.title.focused" if focused else "class:panel.title"
    fragments: StyleAndTextTuples = [
        (
            title_style,
            f" MESSAGES · {terminal_line(state.selected_folder or 'none')}{filter_text}\n",
        )
    ]
    rows = visible_messages(state)
    if not rows:
        text = "Loading messages…" if state.status.startswith("Loading") else "No matching messages loaded."
        fragments.append(("class:muted", f"   {text}\n"))
        return fragments
    for index, summary in enumerate(rows):
        selected = index == state.message_index
        style = "class:list.selected" if selected and focused else ""
        sender = terminal_line(summary.sender)
        subject = terminal_line(summary.subject)
        date = terminal_line(summary.date)
        read = "Read" if b"\\Seen" in summary.flags or "\\Seen" in summary.flags else "Unread"
        status_style = "class:list.read" if read == "Read" else "class:list.unread"
        style = f"{style} {status_style}".strip()
        flagged = b"\\Flagged" in summary.flags or "\\Flagged" in summary.flags
        flag_marker = "★ " if flagged else ""
        if flagged:
            style = f"{style} class:message.flagged".strip()
        size = "?" if summary.size_bytes is None else f"{summary.size_bytes}b"
        if width >= 50:
            sender_width = max(8, width // 5)
            date_text = truncate_display_width(date, 10)
            size_text = truncate_display_width(size, 6)
            fixed = 6 + 7 + sender_width + 10 + 6 + 5 + len(flag_marker)
            subject_text = truncate_display_width(subject, max(8, width - fixed))
            line = (
                f"{flag_marker}{read:>6} {summary.uid:>7} {sender:<{sender_width}} "
                f"{subject_text} {date_text:<10} {size_text:>6}"
            )
        elif width >= 32:
            line = f"{flag_marker}{read} {sender} · {subject} · {date}"
        else:
            line = f"{flag_marker}{sender} · {subject}"
        fragments.append((style, f"{'>' if selected else ' '} {truncate_display_width(line, width - 2)}\n"))
    return fragments


def active_list_rows(state: WorkbenchState, *, width: int) -> StyleAndTextTuples:
    if state.mail_panel is MailPanel.FOLDERS:
        return folder_rows(state, width=width, focused=True)
    return message_rows(state, width=width, focused=True)
