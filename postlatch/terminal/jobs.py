from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from threading import Event
from typing import TYPE_CHECKING, Literal

if TYPE_CHECKING:
    from ..processing_engine import ProcessedMessage
    from ..routing_models import RuleSet
    from .state import WorkbenchState


JobStatus = Literal["running", "stop-requested", "completed", "stopped", "failed"]


JOB_STREAM_BATCH_ROWS = 20
JOB_STREAM_FLUSH_SECONDS = 0.15
JOB_STREAM_QUEUE_SIZE = 4

JOB_LIVE_VISIBLE_ROWS = 20
PROGRESS_RESULT_PAGE_SIZE = 100

LIVE_RESULT_RETENTION = 5000


@dataclass(frozen=True, slots=True)
class JobResultRow:
    source_folder: str
    uid: int
    outcome: str
    rule_id: str | None
    method: str
    provenance: str
    action: str
    destination: str | None
    error_code: str | None
    applied: bool
    confirmed: bool


@dataclass(frozen=True, slots=True)
class JobState:
    id: str
    request: object = field(repr=False)
    status: JobStatus = "running"
    created_at: str = ""
    updated_at: str = ""
    progress: tuple[tuple[str, object], ...] = ()
    row_batches: tuple[tuple[JobResultRow, ...], ...] = ()
    row_count_dropped: int = 0
    processed_count: int = 0
    matched_count: int = 0
    moved_count: int = 0
    deleted_count: int = 0
    kept_count: int = 0
    error_count: int = 0
    jev_classification_count: int = 0
    matcher_classification_count: int = 0
    no_match_count: int = 0
    discovery_candidate_groups: int = 0
    discovery_repeated_groups: int = 0
    discovery_conflicts: int = 0
    discovery_checks: int = 0
    discovery_suggestions: int = 0
    discovery_deferred: int = 0
    discovery_proposal_ids: tuple[str, ...] = ()
    error_title: str | None = None
    error_detail: str | None = None
    cancel_event: Event = field(default_factory=Event, repr=False, compare=False)

    @property
    def rows(self) -> tuple[JobResultRow, ...]:
        return tuple(row for batch in self.row_batches for row in batch)

    @property
    def row_count(self) -> int:
        return sum(len(batch) for batch in self.row_batches)

    @property
    def row_count_total(self) -> int:
        return self.row_count + self.row_count_dropped

    @property
    def retained_error_count(self) -> int:
        return sum(bool(row.error_code) for batch in self.row_batches for row in batch)

    def append_rows(self, rows: tuple[JobResultRow, ...]) -> JobState:
        dropped = max(self.row_count + len(rows) - LIVE_RESULT_RETENTION, 0)
        batches = (*self.row_batches, rows)
        remaining = dropped
        while remaining:
            first = batches[0]
            if remaining >= len(first):
                remaining -= len(first)
                batches = batches[1:]
            else:
                batches = (first[remaining:], *batches[1:])
                remaining = 0
        return replace(
            self,
            row_batches=batches,
            row_count_dropped=self.row_count_dropped + dropped,
        )

    def with_result_batch(self, rows: tuple[JobResultRow, ...]) -> JobState:
        return replace(
            self,
            processed_count=self.processed_count + len(rows),
            matched_count=self.matched_count + sum(row.rule_id is not None for row in rows),
            jev_classification_count=self.jev_classification_count + sum(row.method == "JEV" for row in rows),
            matcher_classification_count=self.matcher_classification_count
            + sum(row.method == "Matcher" for row in rows),
            no_match_count=self.no_match_count + sum(row.method == "None" for row in rows),
            moved_count=self.moved_count + sum(row.outcome == "moved" for row in rows),
            deleted_count=self.deleted_count + sum(row.outcome == "deleted" for row in rows),
            kept_count=self.kept_count + sum(row.outcome in {"kept", "already_there"} for row in rows),
            error_count=self.error_count + sum(bool(row.error_code) for row in rows),
        ).append_rows(rows)

    def rows_slice(self, start: int, count: int) -> tuple[JobResultRow, ...]:
        selected = []
        skipped = 0
        for batch in self.row_batches:
            if skipped + len(batch) <= start:
                skipped += len(batch)
                continue
            offset = max(start - skipped, 0)
            selected.extend(batch[offset : offset + count - len(selected)])
            skipped += len(batch)
            if len(selected) >= count:
                break
        return tuple(selected)

    def error_rows_slice(self, start: int, count: int) -> tuple[JobResultRow, ...]:
        selected = []
        for batch in self.row_batches:
            for row in batch:
                if not row.error_code:
                    continue
                if start:
                    start -= 1
                    continue
                selected.append(row)
                if len(selected) >= count:
                    return tuple(selected)
        return tuple(selected)


def timestamp_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def result_row(folder: str, message: ProcessedMessage, rules: RuleSet) -> JobResultRow:
    plan = message.plan
    rule_id = plan.winner_rule_id if plan is not None else None
    method_value = getattr(plan.classification_method, "value", "unknown") if plan is not None else "unknown"
    if method_value == "matcher":
        method = "Matcher"
        origin = None
        if plan is not None and rule_id is not None and plan.winner_matcher_id is not None:
            rule = next((item for item in rules.rules if item.id == rule_id), None)
            matcher = (
                next(
                    (item for item in rule.matchers if item.id == plan.winner_matcher_id),
                    None,
                )
                if rule is not None
                else None
            )
            origin = getattr(getattr(matcher, "origin", None), "value", None)
        provenance = origin or "unknown"
    elif method_value == "jev":
        method = "JEV"
        provenance = "-"
    elif method_value == "none":
        method = "None"
        provenance = "-"
    else:
        method = "Unknown"
        provenance = "unknown"

    action = "-"
    destination = message.destination
    if plan is not None:
        action = plan.action.value
        destination = plan.destination

    return JobResultRow(
        source_folder=folder,
        uid=message.uid,
        outcome=message.outcome,
        rule_id=rule_id,
        method=method,
        provenance=provenance,
        action=action,
        destination=destination,
        error_code=message.error_code,
        applied=message.applied,
        confirmed=message.confirmed,
    )


def job_items(state: WorkbenchState) -> tuple[JobState | object, ...]:
    active = tuple(reversed(state.jobs))
    active_run_ids = {run.id for job in active for _folder, run in job.progress if getattr(run, "id", None) is not None}
    history = tuple(run for run in state.progress_runs if getattr(run, "id", None) not in active_run_ids)
    items: tuple[JobState | object, ...] = (*active, *history)
    query = state.jobs_filter.strip().casefold()
    if not query:
        return items
    filtered = []
    for item in items:
        if isinstance(item, JobState):
            request = item.request
            text = " ".join(
                (
                    item.id,
                    item.status,
                    " ".join(getattr(request, "folders", ())),
                    str(getattr(request, "rule_scope", "") or ""),
                )
            )
        else:
            text = " ".join(
                str(getattr(item, attribute, "") or "")
                for attribute in ("id", "source_folder", "mode", "rule_scope", "status")
            )
        if query in text.casefold():
            filtered.append(item)
    return tuple(filtered)


def selected_job_item(state: WorkbenchState) -> JobState | object | None:
    items = job_items(state)
    if not items:
        return None
    index = min(max(state.job_index, 0), len(items) - 1)
    return items[index]
