from __future__ import annotations

from prompt_toolkit.formatted_text import StyleAndTextTuples

from ..sanitize import terminal_line, truncate_display_width
from ..state import WorkbenchState


def status_line(state: WorkbenchState, *, width: int) -> StyleAndTextTuples:
    if state.selected_folder and state.workspace.value == "mail":
        page_number = state.page.offset // max(state.page.limit, 1) + 1
        context = (
            f"{state.selected_folder} · page {page_number} · {state.page.sort} · "
            f"{state.page.limit} · {len(state.rows)}/{state.page.total}"
        )
    else:
        context = state.connection_status
    if state.status:
        context = f"{context} · {state.status}"
    return [("class:status", truncate_display_width(terminal_line(context), max(1, width - 2)))]
