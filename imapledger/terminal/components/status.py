from __future__ import annotations

from prompt_toolkit.formatted_text import StyleAndTextTuples
from prompt_toolkit.utils import get_cwidth

from ..sanitize import terminal_line, truncate_display_width
from ..selectors import visible_messages
from ..state import EditorOverlay, NoticeLevel, WorkbenchState, Workspace


def status_line(state: WorkbenchState, *, width: int) -> StyleAndTextTuples:
    left = _workspace_context(state)
    if state.pending_key_sequence:
        left = f"{' '.join(state.pending_key_sequence)} … · {left}"
    active_jobs = sum(job.status in {"running", "stop-requested"} for job in state.jobs)
    jobs_label = f"{active_jobs} job" if active_jobs == 1 else f"{active_jobs} jobs"
    right = (
        f"{state.connection_status} · JEV {'ready' if state.rule_service_available else 'unavailable'} · "
        f"{jobs_label}"
    )
    available = max(width - 2, 1)
    right_width = min(get_cwidth(right), max(1, available // 2))
    left_width = max(1, available - right_width - 3)
    rendered = (
        f"{truncate_display_width(terminal_line(left), left_width)} · "
        f"{truncate_display_width(terminal_line(right), right_width)}"
    )
    return [("class:status", truncate_display_width(rendered, available))]


def notice_line(state: WorkbenchState, *, width: int) -> StyleAndTextTuples:
    if (
        state.notice is None
        and isinstance(state.overlay, EditorOverlay)
        and state.overlay.validation_error
    ):
        return []
    message = state.notice.message if state.notice is not None else state.status
    if not message:
        return []
    level = state.notice.level if state.notice is not None else NoticeLevel.INFO
    style = f"class:notice.{level.value}"
    return [(style, truncate_display_width(terminal_line(message), max(width - 2, 1)))]


def _workspace_context(state: WorkbenchState) -> str:
    if state.workspace is Workspace.MAIL:
        if not state.selected_folder:
            return "No mailbox folder selected"
        messages = visible_messages(state)
        position = min(state.page.offset + len(messages), state.page.total)
        context = f"{state.selected_folder} · {position}/{state.page.total}"
        if state.server_search_query:
            context += f" · search {state.server_search_query}"
        if 0 <= state.message_index < len(messages):
            selected = messages[state.message_index]
            unread = "unread" if "\\Seen" not in selected.flags else "read"
            context += f" · UID {selected.uid} · {unread}"
        return context

    if state.workspace is Workspace.RULES:
        rules = state.routing_rules.rules
        if 0 <= state.rule_index < len(rules):
            selected = rules[state.rule_index]
            status = "enabled" if selected.enabled else "disabled"
            return f"{len(rules)} rules · {selected.id} · {status}"
        return f"{len(rules)} rules"

    if state.workspace is Workspace.JOBS:
        active = tuple(job for job in state.jobs if job.status in {"running", "stop-requested"})
        if active:
            job = active[0]
            scanned = sum(getattr(run, "scanned_count", 0) for _folder, run in job.progress)
            matched = sum(getattr(run, "match_count", 0) for _folder, run in job.progress)
            errors = max(job.live_error_count, sum(getattr(run, "error_count", 0) for _folder, run in job.progress))
            return f"{job.status.upper()} · {scanned} scanned · {matched} matched · {errors} errors"
        return f"No active jobs · {len(state.progress_runs)} saved runs"

    if state.workspace is Workspace.CONFIG_LEDGER:
        selected = state.config_ledger_selected_tool or "no tool selected"
        return f"Config Ledger · {selected} · {state.config_ledger_view}"

    info = state.system_info
    host = getattr(info, "host", None)
    auth_source = getattr(info, "auth_source", None)
    details = " · ".join(str(value) for value in (host, auth_source) if value)
    return f"System{f' · {details}' if details else ''}"
