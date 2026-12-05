from __future__ import annotations

from typing import TYPE_CHECKING

from ..jobs import (
    LIVE_RESULT_RETENTION,
    PROGRESS_RESULT_PAGE_SIZE,
    JobResultRow,
    JobState,
    job_items,
    selected_job_item,
)
from ..sanitize import terminal_line, truncate_display_width
from ..state import WorkbenchState

if TYPE_CHECKING:
    from ..progress_store import MessageResult, ProgressRun


def jobs_rows(state: WorkbenchState, *, width: int, height: int = 24) -> list[tuple[str, str]]:
    visible_rows = visible_result_capacity(state, height)
    if state.jobs_view == "detail":
        return _detail_rows(state, width, visible_rows)
    if state.jobs_view == "errors":
        return _error_rows(state, width, visible_rows)
    return _list_rows(state, width)


def visible_result_capacity(state: WorkbenchState, height: int) -> int:
    item = _selected_detail_item(state)
    if state.jobs_view == "detail":
        discovery_lines = (
            1 + (0 if item.status in {"running", "stop-requested"} else 1 + bool(item.discovery_proposal_ids))
            if isinstance(item, JobState) and getattr(item.request, "purpose", "route") == "discover"
            else 0
        )
        header_lines = (
            10 + len(item.progress) + bool(item.row_count_dropped) + discovery_lines
            if isinstance(item, JobState)
            else 9
        )
    elif state.jobs_view == "errors":
        header_lines = 4 + bool(item.row_count_dropped) if isinstance(item, JobState) else 3
    else:
        header_lines = 6
    return max(5, height - 3 - header_lines)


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

    header = (
        "\n   Type     Status             Source / folders                 Mode       "
        "Processed / scanned  Errors  Run\n"
    )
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
            mode = (
                "discover"
                if getattr(request, "purpose", "route") == "discover"
                else "apply"
                if getattr(request, "apply", False)
                else "preview"
            )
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
        if isinstance(item, JobState):
            apply = getattr(item.request, "apply", False)
        else:
            apply = str(getattr(item, "mode", "preview")).lower() == "apply"
        mode_style = "class:job.apply" if apply else "class:job.preview"
        style = " ".join(filter(None, ("class:list.selected" if selected else "", mode_style)))
        text = truncate_display_width(terminal_line(row), width)
        fragments.append((style, text + "\n"))
    return fragments


def _detail_rows(state: WorkbenchState, width: int, visible_rows: int) -> list[tuple[str, str]]:
    item = _selected_detail_item(state)
    if item is None:
        return [("class:muted", "No job or progress run is selected.\n")]
    fragments: list[tuple[str, str]] = []
    if isinstance(item, JobState):
        request = item.request
        folders = tuple(terminal_line(str(folder)) for folder in getattr(request, "folders", ()))
        rule_scope = terminal_line(str(getattr(request, "rule_scope", None) or "all enabled"))
        mode = (
            "DISCOVER"
            if getattr(request, "purpose", "route") == "discover"
            else "APPLY"
            if getattr(request, "apply", False)
            else "PREVIEW"
        )
        status = item.status.replace("-", " ").upper()
        limit = getattr(request, "limit", None)
        limit_text = f"{limit} per folder" if limit is not None else "unlimited per folder"
        processed, matched, moved, errors = _job_totals(item)
        if limit is None or not folders:
            processed_text = f"{processed} processed"
        elif len(folders) == 1:
            processed_text = f"{processed} / {limit} processed"
        else:
            processed_text = f"{processed} / max {limit * len(folders)} processed"
        fragments.extend(
            [
                ("class:header", f" Active job {item.id} · {status}\n"),
                ("", terminal_line(f" Started: {item.created_at}    Updated: {item.updated_at}") + "\n"),
                ("", f" Mode: {mode}    Folders: {', '.join(folders)}\n"),
                (
                    "",
                    f" Rule: {rule_scope}    Limit: {limit_text}    Sort: "
                    f"{terminal_line(str(getattr(request, 'sort', 'oldest')))}\n",
                ),
                (
                    "",
                    f" Progress: {processed_text} · {matched} matched · {moved} moved · {errors} errors\n",
                ),
            ]
        )
        if getattr(request, "purpose", "route") == "discover":
            fragments.append(
                (
                    "class:muted",
                    " Classification: "
                    f"{item.jev_classification_count} JEV · {item.matcher_classification_count} Matcher · "
                    f"{item.no_match_count} no match\n",
                )
            )
            if item.status not in {"running", "stop-requested"}:
                fragments.append(
                    (
                        "class:muted",
                        " Discovery: "
                        f"{item.discovery_candidate_groups} candidate groups / "
                        f"{item.discovery_repeated_groups} repeated · "
                        f"{item.discovery_checks} JEV checks · {item.discovery_suggestions} suggestions · "
                        f"{item.discovery_deferred} deferred · {item.discovery_conflicts} conflicts\n",
                    )
                )
                if item.discovery_proposal_ids:
                    short_ids = ", ".join(proposal_id[:16] for proposal_id in item.discovery_proposal_ids[:3])
                    remaining = len(item.discovery_proposal_ids) - 3
                    suffix = f", +{remaining} more" if remaining > 0 else ""
                    fragments.append(("class:muted", f" Proposal IDs: {short_ids}{suffix}\n"))
        if item.error_title:
            title = terminal_line(item.error_title)
            detail = terminal_line(item.error_detail or "")
            fragments.append(("class:error", f" {title}\n {detail}\n"))
        if item.row_count_dropped:
            fragments.append(
                (
                    "class:warning",
                    f" Live view retains newest {LIVE_RESULT_RETENTION:,} of {item.row_count_total:,} results. "
                    "Use the saved run after completion to page through full history.\n",
                )
            )
        for folder, run in item.progress:
            fragments.append(("class:muted", terminal_line(_progress_summary(folder, run)) + "\n"))
        if state.job_follow_tail:
            follow_text = (
                " LIVE · following newest results\n"
                if item.status in {"running", "stop-requested"}
                else " TAIL · showing newest results\n"
            )
        else:
            follow_text = f" PAUSED · {state.job_new_rows_while_paused} newer results · G follow live\n"
        fragments.append(("class:muted", follow_text))
        maximum = max(item.row_count - visible_rows, 0)
        start_offset = maximum if state.job_follow_tail else min(state.job_scroll, maximum)
        rows = item.rows_slice(start_offset, visible_rows)
        if item.row_count:
            range_text = (
                f" Showing retained result rows {start_offset + 1}-{start_offset + len(rows)} "
                f"of {item.row_count} ({item.row_count_total} total).\n"
                if item.row_count_dropped
                else f" Showing result rows {start_offset + 1}-{start_offset + len(rows)} of {item.row_count_total}.\n"
            )
            fragments.append(("class:muted", range_text))
        if rows:
            heading = (
                "\n Results · source folder, UID, outcome, rule, method/provenance, "
                "action, destination, applied, confirmed, error\n"
            )
            fragments.append(("class:header", heading))
            for row in rows:
                fragments.append(_live_row(row, width))
        else:
            if item.status in {"running", "stop-requested"}:
                empty_message = "Waiting for per-message results."
            elif item.status == "failed":
                empty_message = "No per-message results were emitted before the job failed."
            else:
                empty_message = "No per-message results were emitted for this run."
            fragments.append(("class:muted", f"\n {empty_message}\n"))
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
    rows = state.progress_results[state.job_scroll : state.job_scroll + visible_rows]
    if rows or state.progress_results_total:
        page_start = state.progress_results_offset + 1
        page_end = min(state.progress_results_offset + PROGRESS_RESULT_PAGE_SIZE, state.progress_results_total)
        page_number = state.progress_results_offset // PROGRESS_RESULT_PAGE_SIZE + 1
        page_count = (state.progress_results_total + PROGRESS_RESULT_PAGE_SIZE - 1) // PROGRESS_RESULT_PAGE_SIZE
        fragments.append(
            (
                "class:header",
                f"\n Stored results {page_start:,}–{page_end:,} of {state.progress_results_total:,} · "
                f"page {page_number}/{page_count} · method/provenance is unknown\n",
            )
        )
    if rows:
        start = state.progress_results_offset + state.job_scroll + 1
        end = state.progress_results_offset + state.job_scroll + len(rows)
        fragments.append(("class:muted", f" Showing rows {start}-{end} within this page.\n"))
        for result in rows:
            fragments.append(_stored_row(run, result, width))
    elif not state.job_detail_loading and not state.progress_results_total:
        fragments.append(("class:muted", "\n No per-message results are stored for this run.\n"))
    return fragments


def _error_rows(state: WorkbenchState, width: int, visible_rows: int) -> list[tuple[str, str]]:
    item = _selected_detail_item(state)
    fragments: list[tuple[str, str]] = [("class:header", " Errors · safe error codes only\n")]
    if isinstance(item, JobState):
        retained_count = item.retained_error_count
        total_count = item.error_count
        source = None
        maximum = max(retained_count - visible_rows, 0)
        start_offset = maximum if state.job_follow_tail else min(state.job_scroll, maximum)
        visible = item.error_rows_slice(start_offset, visible_rows)
        if item.row_count_dropped:
            fragments.append(
                (
                    "class:warning",
                    f" Live view retains newest {LIVE_RESULT_RETENTION:,} of {item.row_count_total:,} results. "
                    "Use the saved run after completion to page through full history.\n",
                )
            )
        follow_text = (
            " LIVE · following newest errors\n"
            if state.job_follow_tail
            else f" PAUSED · {state.job_new_rows_while_paused} newer results · G follow live\n"
        )
        fragments.append(("class:muted", follow_text))
        if retained_count:
            range_text = (
                f" Showing retained errors {start_offset + 1}-{start_offset + len(visible)} of "
                f"{retained_count} ({total_count} total).\n"
                if item.row_count_dropped
                else f" Showing errors {start_offset + 1}-{start_offset + len(visible)} of {total_count}.\n"
            )
            fragments.append(("class:muted", range_text))
    else:
        errors = state.progress_errors
        visible = errors[state.job_scroll : state.job_scroll + visible_rows]
        source = getattr(item, "source_folder", "")
        if state.job_detail_loading:
            fragments.append(("class:muted", " Loading stored errors…\n"))
        if state.progress_errors_total:
            page_start = state.progress_errors_offset + 1
            page_end = min(state.progress_errors_offset + PROGRESS_RESULT_PAGE_SIZE, state.progress_errors_total)
            page_number = state.progress_errors_offset // PROGRESS_RESULT_PAGE_SIZE + 1
            page_count = (state.progress_errors_total + PROGRESS_RESULT_PAGE_SIZE - 1) // PROGRESS_RESULT_PAGE_SIZE
            fragments.append(
                (
                    "class:muted",
                    f" Stored errors {page_start:,}–{page_end:,} of {state.progress_errors_total:,} · "
                    f"page {page_number}/{page_count}.\n",
                )
            )
        if visible:
            start_offset = state.progress_errors_offset + state.job_scroll
            fragments.append(
                (
                    "class:muted",
                    f" Showing error rows {start_offset + 1}-{start_offset + len(visible)} within this page.\n",
                )
            )
    for error in visible:
        text = _error_text(error, source)
        fragments.append(("class:outcome.error class:error", truncate_display_width(terminal_line(text), width) + "\n"))
    if not visible and not state.job_detail_loading:
        fragments.append(("class:muted", " No errors are available for this selection.\n"))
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


def _job_totals(job: JobState) -> tuple[int, int, int, int]:
    return job.processed_count, job.matched_count, job.moved_count, job.error_count


def _job_counts(job: JobState) -> tuple[int, int]:
    return job.processed_count, job.error_count


def _progress_summary(folder: str, run: object) -> str:
    return (
        f" Saved run · {folder}: {getattr(run, 'status', 'unknown')} · "
        f"scanned total {getattr(run, 'scanned_count', 0)} · "
        f"matched total {getattr(run, 'match_count', 0)} · "
        f"moved total {getattr(run, 'moved_count', 0)} · "
        f"errors total {getattr(run, 'error_count', 0)}"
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
    outcome = row.outcome.lower().replace("_", "-")
    outcome_style = (
        "class:outcome.error"
        if row.error_code
        else {
            "match": "class:outcome.match",
            "no-match": "class:outcome.no-match",
            "would-move": "class:outcome.would-move",
            "moved": "class:outcome.moved",
        }.get(outcome, "class:status")
    )
    mode_style = "class:job.apply" if row.applied else "class:job.preview"
    style = f"{mode_style} {outcome_style}"
    if row.error_code:
        style += " class:error"
    return style, truncate_display_width(terminal_line(text), width) + "\n"


def _stored_row(run: ProgressRun, result: MessageResult, width: int) -> tuple[str, str]:
    action = getattr(result, "configured_action", None)
    action_text = getattr(action, "value", "-") if action is not None else "-"
    text = (
        f" {run.source_folder}  UID {result.uid}  {result.outcome}  {result.winner_rule_id or '-'}  "
        f"Unknown  {action_text}  {result.destination or '-'}  "
        f"applied={result.applied} confirmed={result.confirmed}  {result.error_code or '-'}"
    )
    outcome = result.outcome.lower().replace("_", "-")
    outcome_style = (
        "class:outcome.error"
        if result.error_code
        else {
            "match": "class:outcome.match",
            "no-match": "class:outcome.no-match",
            "would-move": "class:outcome.would-move",
            "moved": "class:outcome.moved",
        }.get(outcome, "class:status")
    )
    mode_style = "class:job.apply" if result.applied else "class:job.preview"
    style = f"{mode_style} {outcome_style}"
    if result.error_code:
        style += " class:error"
    return style, truncate_display_width(terminal_line(text), width) + "\n"


def _error_text(error: object, source_folder: str | None) -> str:
    if isinstance(error, JobResultRow):
        return f" {error.source_folder}  UID {error.uid}  {error.outcome}  {error.error_code}"
    return (
        f" {source_folder or ''}  UID {getattr(error, 'uid', '')}  "
        f"{getattr(error, 'outcome', 'error')}  {getattr(error, 'error_code', None) or 'unknown'}"
    )
