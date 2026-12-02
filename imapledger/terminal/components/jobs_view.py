from __future__ import annotations

from typing import TYPE_CHECKING

from ..jobs import JobResultRow, JobState, job_items, selected_job_item
from ..sanitize import terminal_line, truncate_display_width
from ..state import WorkbenchState

if TYPE_CHECKING:
    from ..progress_store import MessageResult, ProgressRun


def jobs_rows(state: WorkbenchState, *, width: int) -> list[tuple[str, str]]:
    if state.jobs_view == "detail":
        return _detail_rows(state, width)
    if state.jobs_view == "errors":
        return _error_rows(state, width)
    return _list_rows(state, width)


def _list_rows(state: WorkbenchState, width: int) -> list[tuple[str, str]]:
    fragments: list[tuple[str, str]] = [("class:header", " Jobs · active runs and durable progress\n")]
    if state.jobs_notice:
        fragments.append(("class:success", terminal_line(state.jobs_notice) + "\n"))
    if state.jobs_filter:
        query = terminal_line(state.jobs_filter)
        fragments.append(("class:muted", f" Filter: {query}  (/ to change)\n"))
    if state.jobs_loading:
        fragments.append(("class:muted", " Loading account-scoped progress…\n"))
    if state.progress_database_path:
        path = terminal_line(state.progress_database_path)
        fragments.append(("class:muted", f" Progress database: {path}\n"))

    items = job_items(state)
    if not items:
        fragments.append(("class:muted", "\n No active jobs or saved progress runs match this filter.\n"))
        return fragments

    header = "\n   Type     Status             Source / folders                 Mode       Scanned  Errors  Run\n"
    fragments.append(("class:header", header))
    start = min(max(state.job_index - 8, 0), max(len(items) - 16, 0))
    end = min(start + 16, len(items))
    if start or end < len(items):
        fragments.append(("class:muted", f" Showing runs {start + 1}-{end} of {len(items)}.\n"))
    for index in range(start, end):
        item = items[index]
        selected = index == state.job_index
        marker = ">" if selected else " "
        if isinstance(item, JobState):
            request = item.request
            folders = ", ".join(getattr(request, "folders", ()))
            mode = "apply" if getattr(request, "apply", False) else "preview"
            scanned, errors = _job_counts(item)
            row = (
                f"{marker} active   {item.status:<18} {folders:<32.32} {mode:<10} "
                f"{scanned:>7} {errors:>7} {item.id[:8]}"
            )
        else:
            row = (
                f"{marker} saved    {getattr(item, 'status', 'unknown'):<18} "
                f"{getattr(item, 'source_folder', ''):<32.32} "
                f"{getattr(item, 'mode', 'unknown'):<10} "
                f"{getattr(item, 'scanned_count', 0):>7} "
                f"{getattr(item, 'error_count', 0):>7} {getattr(item, 'id', '')[:8]}"
            )
        style = "class:list.selected" if selected else ""
        text = truncate_display_width(terminal_line(row), width)
        fragments.append((style, text + "\n"))
    return fragments


def _detail_rows(state: WorkbenchState, width: int) -> list[tuple[str, str]]:
    item = _selected_detail_item(state)
    if item is None:
        return [("class:muted", "No job or progress run is selected.\n")]
    fragments: list[tuple[str, str]] = []
    if isinstance(item, JobState):
        request = item.request
        folders = tuple(terminal_line(str(folder)) for folder in getattr(request, "folders", ()))
        rule_scope = terminal_line(str(getattr(request, "rule_scope", None) or "all enabled"))
        mode = "apply" if getattr(request, "apply", False) else "preview"
        fragments.extend(
            [
                ("class:header", f" Active job {item.id}\n"),
                (
                    "",
                    terminal_line(f" Status: {item.status}    Started: {item.created_at}") + "\n",
                ),
                (
                    "",
                    terminal_line(f" Updated: {item.updated_at}    Mode: {mode}") + "\n",
                ),
                ("", terminal_line(f" Folders: {', '.join(folders)}") + "\n"),
                (
                    "",
                    f" Rule: {rule_scope}    "
                    f"Limit: {getattr(request, 'limit', None) or 'unlimited'}    "
                    f"Sort: {getattr(request, 'sort', 'oldest')}\n",
                ),
            ]
        )
        if item.error_title:
            title = terminal_line(item.error_title)
            detail = terminal_line(item.error_detail or "")
            fragments.append(("class:error", f" {title}\n {detail}\n"))
        for folder, run in item.progress:
            fragments.append(("class:muted", terminal_line(_progress_summary(folder, run)) + "\n"))
        rows = item.rows_slice(state.job_scroll, 20)
        if item.row_count:
            start = state.job_scroll + 1
            end = state.job_scroll + len(rows)
            fragments.append(("class:muted", f" Showing result rows {start}-{end} of {item.row_count}.\n"))
        if rows:
            heading = (
                "\n Results · source folder, UID, outcome, rule, method/provenance, "
                "action, destination, applied, confirmed, error\n"
            )
            fragments.append(("class:header", heading))
            for row in rows:
                fragments.append(_live_row(row, width))
        else:
            fragments.append(("class:muted", "\n Waiting for per-message results.\n"))
        return fragments

    run = item
    run_id = terminal_line(str(getattr(run, "id", "")))
    source_folder = terminal_line(str(getattr(run, "source_folder", "")))
    status = terminal_line(str(getattr(run, "status", "")))
    mode = terminal_line(str(getattr(run, "mode", "")))
    rule_scope = terminal_line(str(getattr(run, "rule_scope", None) or "all enabled"))
    sort_direction = terminal_line(str(getattr(run, "sort_direction", "")))
    started_at = terminal_line(str(getattr(run, "started_at", "")))
    updated_at = terminal_line(str(getattr(run, "updated_at", "")))
    completed_at = terminal_line(str(getattr(run, "completed_at", None) or "-"))
    fragments.extend(
        [
            ("class:header", f" Saved progress run {run_id}\n"),
            ("", f" Source folder: {source_folder}    Status: {status}    Mode: {mode}\n"),
            (
                "",
                f" Rule: {rule_scope}    Sort: {sort_direction}    "
                f"UIDVALIDITY: {terminal_line(str(getattr(run, 'uidvalidity', '')))}\n",
            ),
            (
                "",
                f" Range: ({terminal_line(str(getattr(run, 'lower_bound_uid', '')))}, "
                f"{terminal_line(str(getattr(run, 'high_watermark_uid', '')))}]    "
                f"Cursor: {_cursor_text(run)}\n",
            ),
            (
                "",
                f" Scanned: {getattr(run, 'scanned_count', 0)}    "
                f"Matched: {getattr(run, 'match_count', 0)}    "
                f"Moved: {getattr(run, 'moved_count', 0)}    "
                f"Deleted: {getattr(run, 'deleted_count', 0)}    "
                f"Kept: {getattr(run, 'kept_count', 0)}    "
                f"Errors: {getattr(run, 'error_count', 0)}\n",
            ),
            (
                "class:muted",
                f" Started: {started_at}    Updated: {updated_at}    Completed: {completed_at}\n",
            ),
        ]
    )
    if state.job_detail_loading:
        fragments.append(("class:muted", " Loading stored results…\n"))
    rows = state.progress_results[state.job_scroll : state.job_scroll + 20]
    if state.progress_results:
        fragments.append(("class:header", "\n Stored results · method/provenance is unknown\n"))
        if state.progress_results_limit_reached:
            fragments.append(("class:muted", " Stored result rows are capped at 500 in this view.\n"))
        start = state.job_scroll + 1
        end = state.job_scroll + len(rows)
        fragments.append(("class:muted", f" Showing result rows {start}-{end} of {len(state.progress_results)}.\n"))
        for result in rows:
            fragments.append(_stored_row(run, result, width))
    elif not state.job_detail_loading:
        fragments.append(("class:muted", "\n No per-message results are stored for this run.\n"))
    return fragments


def _error_rows(state: WorkbenchState, width: int) -> list[tuple[str, str]]:
    item = _selected_detail_item(state)
    fragments: list[tuple[str, str]] = [("class:header", " Stored errors · safe error codes only\n")]
    if isinstance(item, JobState):
        error_count = item.live_error_count
        visible = item.error_rows_slice(state.job_scroll, 20)
        source = None
    else:
        errors = state.progress_errors
        error_count = len(errors)
        visible = errors[state.job_scroll : state.job_scroll + 20]
        source = getattr(item, "source_folder", "")
        if state.job_detail_loading:
            fragments.append(("class:muted", " Loading stored errors…\n"))
        if state.progress_errors_limit_reached:
            fragments.append(("class:muted", " Stored error rows are capped at 500 in this view.\n"))
    if error_count:
        start = state.job_scroll + 1
        end = state.job_scroll + len(visible)
        fragments.append(("class:muted", f" Showing errors {start}-{end} of {error_count}.\n"))
        for error in visible:
            text = _error_text(error, source)
            fragments.append(("class:error", truncate_display_width(terminal_line(text), width) + "\n"))
    elif not state.job_detail_loading:
        fragments.append(("class:muted", " No stored errors for this selection.\n"))
    return fragments


def _selected_detail_item(state: WorkbenchState) -> object | None:
    if state.jobs_view == "errors" and state.selected_progress_run_id:
        return next(
            (run for run in state.progress_runs if getattr(run, "id", None) == state.selected_progress_run_id),
            None,
        )
    item = selected_job_item(state)
    if state.selected_progress_run_id:
        return next(
            (run for run in state.progress_runs if getattr(run, "id", None) == state.selected_progress_run_id),
            item,
        )
    return item


def _job_counts(job: JobState) -> tuple[int, int]:
    scanned = sum(getattr(run, "scanned_count", 0) for _folder, run in job.progress)
    errors = sum(getattr(run, "error_count", 0) for _folder, run in job.progress)
    return scanned, errors


def _progress_summary(folder: str, run: object) -> str:
    return (
        f" {folder}: {getattr(run, 'status', 'unknown')} · "
        f"scanned {getattr(run, 'scanned_count', 0)} · "
        f"matched {getattr(run, 'match_count', 0)} · "
        f"moved {getattr(run, 'moved_count', 0)} · "
        f"errors {getattr(run, 'error_count', 0)}"
    )


def _cursor_text(run: ProgressRun) -> str:
    cursor = getattr(run, "cursor_uid", None)
    return str(cursor) if cursor is not None else "-"


def _live_row(row: JobResultRow, width: int) -> tuple[str, str]:
    method_text = f"{row.method} ({row.provenance})" if row.method == "Matcher" else row.method
    text = (
        f" {row.source_folder}  UID {row.uid}  {row.outcome}  {row.rule_id or '-'}  "
        f"{method_text}  {row.action}  {row.destination or '-'}  "
        f"applied={row.applied} confirmed={row.confirmed}  {row.error_code or '-'}"
    )
    style = "class:error" if row.error_code else ""
    return style, truncate_display_width(terminal_line(text), width) + "\n"


def _stored_row(run: ProgressRun, result: MessageResult, width: int) -> tuple[str, str]:
    action = getattr(result, "configured_action", None)
    action_text = getattr(action, "value", "-") if action is not None else "-"
    text = (
        f" {run.source_folder}  UID {result.uid}  {result.outcome}  {result.winner_rule_id or '-'}  "
        f"Unknown  {action_text}  {result.destination or '-'}  "
        f"applied={result.applied} confirmed={result.confirmed}  {result.error_code or '-'}"
    )
    style = "class:error" if result.error_code else ""
    return style, truncate_display_width(terminal_line(text), width) + "\n"


def _error_text(error: object, source_folder: str | None) -> str:
    if isinstance(error, JobResultRow):
        return f" {error.source_folder}  UID {error.uid}  {error.outcome}  {error.error_code}"
    return (
        f" {source_folder or ''}  UID {getattr(error, 'uid', '')}  "
        f"{getattr(error, 'outcome', 'error')}  {getattr(error, 'error_code', None) or 'unknown'}"
    )
