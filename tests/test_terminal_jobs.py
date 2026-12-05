from __future__ import annotations

import asyncio
import threading
from dataclasses import replace
from types import SimpleNamespace

from postlatch.mailbox import FolderInfo
from postlatch.processing_engine import ProcessedMessage
from postlatch.routing_actions import RuleAction
from postlatch.routing_models import (
    ClassificationMethod,
    MatcherOrigin,
    RoutingPlan,
    RoutingRule,
    RuleMatch,
    RuleMatcher,
    RuleSet,
    RuleType,
)
from postlatch.terminal.actions import action_for_key, resolve_key
from postlatch.terminal.app import _JobResultBridge
from postlatch.terminal.components.jobs_view import jobs_rows
from postlatch.terminal.effects import Effect, EffectEvent
from postlatch.terminal.events import (
    JobProgressBatch,
    ProgressErrorsOutcome,
    ProgressInspectOutcome,
    ProgressPageRequest,
    RuleRunEffectRequest,
    RuleRunExecutionOutcome,
    RuleRunPreflightOutcome,
)
from postlatch.terminal.jobs import (
    JOB_STREAM_BATCH_ROWS,
    JOB_STREAM_QUEUE_SIZE,
    LIVE_RESULT_RETENTION,
    PROGRESS_RESULT_PAGE_SIZE,
    JobResultRow,
    JobState,
    result_row,
)
from postlatch.terminal.reducer import reduce, reduce_event
from postlatch.terminal.state import (
    ConfirmOverlay,
    MailPanel,
    MessageRef,
    PageState,
    RequestToken,
    UiMode,
    WorkbenchState,
    Workspace,
    initial_state,
)


def _connected_state() -> WorkbenchState:
    return replace(
        initial_state("CONNECTED", account_key="account-key"),
        folders=(
            FolderInfo("INBOX", ".", frozenset(), None, None),
            FolderInfo("Archive", ".", frozenset(), None, None),
        ),
        routing_rules=RuleSet(),
    )


def test_preview_shortcut_preflights_then_creates_a_tracked_job() -> None:
    state = _connected_state()
    assert action_for_key("x", state).id == "mail.preview-rules"
    assert action_for_key("X", state).id == "mail.rule-run"
    assert action_for_key("X", state).label == "Run rules…"
    transition = reduce(_connected_state(), "mail.preview-rules")

    assert transition.effects[0].kind == "jobs.rule-run.preflight"
    assert transition.state.rule_run_preflight_running
    payload = transition.effects[0].payload
    assert payload.request.folders == ("INBOX",)
    assert payload.request.limit == 10
    assert payload.request.apply is False

    event = EffectEvent(
        "jobs.rule-run.preflight",
        payload,
        transition.effects[0].token,
        result=RuleRunPreflightOutcome(payload.request_id, (), False, ("INBOX: destinations none",)),
    )
    started = reduce_event(transition.state, event)

    assert started.state.workspace is Workspace.JOBS
    assert started.state.jobs_view == "detail"
    assert started.effects[0].kind == "jobs.rule-run.execute"
    assert started.effects[0].payload.request.folders == ("INBOX",)
    assert started.effects[0].payload.cancel_event is started.state.jobs[0].cancel_event


def test_apply_rule_run_requires_delete_authorization_then_y_confirmation() -> None:
    state = _connected_state()
    open_action = action_for_key("X", state)
    opened = reduce(state, open_action.id)
    assert opened.state.mode is UiMode.FORM
    draft = replace(
        opened.state.overlay.draft,
        folders=("INBOX", "Archive"),
        apply=True,
        limit=50,
        field_index=6,
    )
    form_state = replace(opened.state, overlay=replace(opened.state.overlay, draft=draft))
    submit_action = action_for_key("enter", form_state)
    assert submit_action.id == "rule-run-form.submit"
    preflight = reduce(form_state, submit_action.id)
    assert preflight.effects[0].kind == "jobs.rule-run.preflight"
    payload = preflight.effects[0].payload
    assert payload.request.folders == ("INBOX", "Archive")
    assert payload.request.apply is True
    assert payload.request.limit == 50
    event = EffectEvent(
        "jobs.rule-run.preflight",
        payload,
        preflight.effects[0].token,
        result=RuleRunPreflightOutcome(
            payload.request_id,
            ("Archive",),
            True,
            ("INBOX: DELETE required", "Archive: destinations Archive"),
        ),
    )
    confirmation = reduce_event(preflight.state, event)

    assert isinstance(confirmation.state.overlay, ConfirmOverlay)
    assert confirmation.state.overlay.destructive
    assert action_for_key("d", confirmation.state).id == "confirm.authorize-delete"

    unconfirmed = reduce(confirmation.state, "confirm.yes")
    assert not unconfirmed.effects
    assert unconfirmed.state.mode is UiMode.CONFIRM

    authorized = reduce(confirmation.state, "confirm.authorize-delete")
    started = reduce(authorized.state, "confirm.yes")

    assert started.effects[0].kind == "jobs.rule-run.execute"
    assert started.effects[0].payload.request.allow_delete is True
    assert started.state.jobs[0].request.folders == ("INBOX", "Archive")
    assert started.state.workspace is Workspace.JOBS
    assert started.state.job_follow_tail
    assert started.state.job_new_rows_while_paused == 0


def test_rule_run_results_retain_source_folder_and_matcher_provenance() -> None:
    matcher = RuleMatcher(
        "learned-match",
        True,
        MatcherOrigin.LEARNED,
        RuleMatch(subject="invoice"),
        learned_for=f"sha256:{'a' * 64}",
    )
    rule = RoutingRule(
        id="invoice",
        enabled=True,
        type=RuleType.SEMANTIC,
        action=RuleAction.MOVE,
        destination="Archive",
        definition="Invoice messages",
        matchers=(matcher,),
    )
    rules = RuleSet((rule,))

    def row(source_folder: str, uid: int):
        plan = RoutingPlan(
            folder=source_folder,
            uid=uid,
            rule_results=(),
            winner_rule_id="invoice",
            destination="Archive",
            mode="full",
            rules_fingerprint="fingerprint",
            configured_action=RuleAction.MOVE,
            classification_method=ClassificationMethod.MATCHER,
            winner_matcher_id="learned-match",
        )
        return result_row(
            source_folder,
            ProcessedMessage(uid, "moved", plan=plan, destination="Archive", applied=True, confirmed=True),
            rules,
        )

    assert (row("INBOX", 10).source_folder, row("Archive", 20).source_folder) == ("INBOX", "Archive")
    assert row("INBOX", 10).provenance == "learned"


def test_live_progress_batches_update_counters_and_keep_each_source_folder() -> None:
    request = SimpleNamespace(folders=("INBOX", "Archive"), apply=False)
    job = JobState("job-id", request)
    state = replace(initial_state(), jobs=(job,), workspace=Workspace.JOBS)
    rows = (
        JobResultRow("INBOX", 1, "moved", "newsletter", "JEV", "-", "move", "Archive", None, False, False),
        JobResultRow("Archive", 2, "kept", None, "None", "-", "keep", None, "TimeoutError", False, False),
    )
    progress = (
        ("INBOX", SimpleNamespace(id="run-inbox", scanned_count=1)),
        ("Archive", SimpleNamespace(id="run-archive", scanned_count=1)),
    )
    payload = RuleRunEffectRequest("request-id", request, RuleSet(), job_id="job-id")
    event = EffectEvent(
        "jobs.rule-run.progress",
        payload,
        RequestToken(session_generation=state.session_generation),
        result=JobProgressBatch("job-id", rows, progress),
    )

    updated = reduce_event(state, event).state

    assert [row.source_folder for row in updated.jobs[0].rows] == ["INBOX", "Archive"]
    assert [folder for folder, _run in updated.jobs[0].progress] == ["INBOX", "Archive"]
    assert updated.jobs[0].processed_count == 2
    assert updated.jobs[0].matched_count == 1
    assert updated.jobs[0].moved_count == 1
    assert updated.jobs[0].deleted_count == 0
    assert updated.jobs[0].kept_count == 1
    assert updated.jobs[0].error_count == 1


def test_live_job_follow_pauses_on_manual_scroll_and_resumes_at_new_tail() -> None:
    rows = tuple(
        JobResultRow("INBOX", uid, "kept", None, "None", "-", "keep", None, None, False, False) for uid in range(1, 26)
    )
    job = JobState("job-id", SimpleNamespace(folders=("INBOX",), apply=False), row_batches=(rows,))
    state = replace(
        initial_state(),
        workspace=Workspace.JOBS,
        jobs_view="detail",
        jobs=(job,),
        job_follow_tail=True,
    )
    assert action_for_key("G", state).id == "jobs.follow"

    batch = JobProgressBatch(
        "job-id",
        tuple(
            JobResultRow("INBOX", uid, "kept", None, "None", "-", "keep", None, None, False, False)
            for uid in range(1, 3)
        ),
        (),
    )
    event = EffectEvent("jobs.rule-run.progress", None, RequestToken(0), result=batch)
    following = reduce_event(state, event).state
    assert following.job_scroll == 0
    assert following.job_follow_tail

    paused = reduce(following, "jobs.detail.up").state
    assert paused.job_scroll == 6
    assert not paused.job_follow_tail

    more = JobProgressBatch(
        "job-id",
        tuple(
            JobResultRow("INBOX", uid, "kept", None, "None", "-", "keep", None, None, False, False)
            for uid in range(26, 29)
        ),
        (),
    )
    paused = reduce_event(paused, replace(event, result=more)).state
    assert paused.job_scroll == 6
    assert paused.job_new_rows_while_paused == 3

    resumed = reduce(paused, "jobs.follow").state
    assert resumed.job_scroll == 0
    assert resumed.job_follow_tail
    assert resumed.job_new_rows_while_paused == 0


def test_live_jobs_use_terminal_height_and_show_request_progress() -> None:
    rows = tuple(
        JobResultRow("INBOX", uid, "no_match", None, "JEV", "-", "keep", None, None, False, False)
        for uid in range(1, 101)
    )
    progress = SimpleNamespace(
        scanned_count=100,
        match_count=12,
        moved_count=3,
        error_count=0,
        status="running",
    )
    request = SimpleNamespace(
        folders=("INBOX", "Archive"),
        apply=False,
        limit=1000,
        rule_scope=None,
        sort="oldest",
    )
    job = JobState(
        "job-id",
        request,
        progress=(("INBOX", progress), ("Archive", progress)),
        row_batches=(rows,),
        processed_count=100,
        matched_count=12,
        moved_count=3,
    )
    state = replace(
        initial_state(),
        workspace=Workspace.JOBS,
        jobs_view="detail",
        jobs=(job,),
        job_follow_tail=True,
    )

    tall = "".join(text for _style, text in jobs_rows(state, width=120, height=60))
    short = "".join(text for _style, text in jobs_rows(state, width=120, height=24))

    assert tall.count("UID ") > 20
    assert short.count("UID ") < tall.count("UID ")
    assert "UID 100" in tall and "UID 100" in short
    assert "PREVIEW" in tall
    assert "INBOX, Archive" in tall
    assert "1000 per folder" in tall
    assert "100 / max 2000 processed" in tall
    assert "12 matched" in tall and "3 moved" in tall
    assert "LIVE · following newest results" in tall


def test_job_detail_separates_current_counters_from_saved_run_totals() -> None:
    durable = SimpleNamespace(
        status="active",
        scanned_count=2889,
        match_count=2500,
        moved_count=2400,
        error_count=31,
    )
    job = JobState(
        "job-id",
        SimpleNamespace(folders=("INBOX.Junk",), apply=False, limit=1000, sort="oldest"),
        progress=(("INBOX.Junk", durable),),
        processed_count=742,
        matched_count=621,
        moved_count=603,
        error_count=5,
    )
    state = replace(
        initial_state(),
        workspace=Workspace.JOBS,
        jobs_view="detail",
        jobs=(job,),
    )

    rendered = "".join(text for _style, text in jobs_rows(state, width=120, height=40))

    assert "Progress: 742 / 1000 processed · 621 matched · 603 moved · 5 errors" in rendered
    assert "Saved run · INBOX.Junk: active · scanned total 2889 · matched total 2500" in rendered
    assert "2889 scanned / max 1000" not in rendered


def test_live_job_retention_is_bounded_and_reported() -> None:
    rows = tuple(
        JobResultRow("INBOX", uid, "no_match", None, "JEV", "-", "keep", None, None, False, False)
        for uid in range(1, LIVE_RESULT_RETENTION + 6)
    )
    job = JobState("job-id", SimpleNamespace(folders=("INBOX",), apply=False))
    state = replace(
        initial_state(),
        workspace=Workspace.JOBS,
        jobs_view="detail",
        jobs=(job,),
        job_follow_tail=True,
    )
    event = EffectEvent(
        "jobs.rule-run.progress",
        None,
        RequestToken(0),
        result=JobProgressBatch("job-id", rows, ()),
    )

    updated = reduce_event(state, event).state
    retained_job = updated.jobs[0]
    rendered = "".join(text for _style, text in jobs_rows(updated, width=120, height=30))

    assert retained_job.row_count == LIVE_RESULT_RETENTION
    assert retained_job.row_count_dropped == 5
    assert retained_job.row_count_total == LIVE_RESULT_RETENTION + 5
    assert retained_job.rows_slice(0, 1)[0].uid == 6
    assert "newest 5,000 of 5,005 results" in rendered
    assert "Use the saved run after completion" in rendered
    assert "UID 5005" in rendered
    assert rendered.count("UID ") < LIVE_RESULT_RETENTION


def test_invocation_counters_survive_retention_across_streamed_batches() -> None:
    rows = tuple(
        JobResultRow(
            "INBOX",
            uid,
            ("moved", "deleted", "kept", "already_there", "no_match")[(uid - 1) % 5],
            "newsletter" if uid % 2 else None,
            "JEV",
            "-",
            "keep",
            None,
            "TimeoutError" if uid % 997 == 1 else None,
            False,
            False,
        )
        for uid in range(1, 10_001)
    )
    job = JobState("job-id", SimpleNamespace(folders=("INBOX",), apply=False))
    state = replace(initial_state(), workspace=Workspace.JOBS, jobs=(job,))

    for start in range(0, len(rows), JOB_STREAM_BATCH_ROWS):
        batch = JobProgressBatch("job-id", rows[start : start + JOB_STREAM_BATCH_ROWS], ())
        event = EffectEvent("jobs.rule-run.progress", None, RequestToken(0), result=batch)
        state = reduce_event(state, event).state

    result = state.jobs[0]
    assert result.processed_count == 10_000
    assert result.matched_count == 5_000
    assert result.moved_count == 2_000
    assert result.deleted_count == 2_000
    assert result.kept_count == 4_000
    assert result.error_count == 11
    assert result.row_count == LIVE_RESULT_RETENTION
    assert result.row_count_dropped == 5_000
    assert result.rows_slice(0, 1)[0].uid == 5_001


def test_stop_requests_are_cooperative_and_persist_in_job_state() -> None:
    job = JobState("job-id", SimpleNamespace(folders=("INBOX",), apply=True))
    state = replace(initial_state(), workspace=Workspace.JOBS, jobs=(job,), jobs_view="detail")

    stopped = reduce(state, "jobs.stop")

    assert stopped.state.jobs[0].status == "stop-requested"
    assert stopped.effects[0].kind == "jobs.stop"
    assert stopped.effects[0].payload is job.cancel_event
    resolution = resolve_key("s", stopped.state)
    assert resolution is not None and resolution.spec.id == "jobs.stop" and not resolution.enabled
    for action in ("system.disconnect", "system.reload", "global.quit"):
        guarded = reduce(stopped.state, action)
        assert not guarded.effects and not guarded.state.quitting
        assert guarded.state.session_generation == stopped.state.session_generation


def test_active_rule_job_blocks_active_config_pull_confirmation() -> None:
    from pathlib import Path

    from postlatch.terminal.config_ledger import ConfigPullToken
    from postlatch.terminal.state import ConfirmOverlay

    job = JobState("job-id", SimpleNamespace(folders=("INBOX",), apply=True), status="stop-requested")
    token = ConfigPullToken("example-tool", "v1", Path("/tmp/config.toml"), "hash", True, "old", False)
    state = replace(
        initial_state("CONNECTED"),
        workspace=Workspace.CONFIG_LEDGER,
        jobs=(job,),
        mode=UiMode.CONFIRM,
        overlay=ConfirmOverlay("Pull", (), "config.pull.apply", token),
        config_ledger_pending_pull=token,
    )
    blocked = reduce(state, "confirm.yes")
    assert not blocked.effects
    assert blocked.state.session_generation == state.session_generation
    assert "rule job is still running" in blocked.state.status


def test_rule_run_execution_failure_retains_apply_reconciliation_warning() -> None:
    job = JobState("job-id", SimpleNamespace(folders=("INBOX",), apply=True))
    state = replace(initial_state(), jobs=(job,), workspace=Workspace.JOBS)
    payload = RuleRunEffectRequest("request-id", job.request, RuleSet(), job_id=job.id)
    event = EffectEvent(
        "jobs.rule-run.execute",
        payload,
        RequestToken(session_generation=state.session_generation),
        error_type="RuntimeError",
    )

    failed = reduce_event(state, event).state.jobs[0]

    assert failed.status == "failed"
    assert "previously confirmed actions may already have completed" in failed.error_detail.lower()


def test_rule_run_completion_reports_message_selection_statistics() -> None:
    report = SimpleNamespace(
        run=object(),
        stopped_on_ambiguous_move=False,
        stopped_by_user=False,
        processed_count=8,
        discovered_count=15,
        skipped_history_count=7,
    )
    result = SimpleNamespace(results=(("INBOX", SimpleNamespace(report=report)),))
    job = JobState("job-id", SimpleNamespace(folders=("INBOX",), apply=False))
    state = replace(initial_state(), jobs=(job,))
    outcome = RuleRunExecutionOutcome("job-id", result)
    event = EffectEvent(
        "jobs.rule-run.execute",
        None,
        RequestToken(session_generation=state.session_generation),
        result=outcome,
    )

    completed = reduce_event(state, event)

    assert completed.state.status == ("Rule run completed: INBOX; processed=8 discovered=15 skipped_history=7")
    assert completed.effects == ()


def test_discovery_completion_stores_and_renders_job_telemetry() -> None:
    request = SimpleNamespace(
        folders=("INBOX",),
        apply=False,
        purpose="discover",
        limit=5000,
        sort="oldest",
        rule_scope=None,
    )
    report = SimpleNamespace(
        run=object(),
        stopped_on_ambiguous_move=False,
        stopped_by_user=False,
        processed_count=6,
        discovered_count=8,
        skipped_history_count=2,
        discovery_candidate_groups=4,
        discovery_repeated_groups=3,
        discovery_conflicts=1,
        discovery_checks=2,
        discovery_suggestions=2,
        discovery_deferred=1,
        discovery_proposal_ids=("sha256:" + "a" * 64, "sha256:" + "b" * 64),
    )
    result = SimpleNamespace(results=(("INBOX", SimpleNamespace(report=report)),))
    job = JobState("discovery-job", request, status="running").with_result_batch(
        (
            JobResultRow("INBOX", 1, "kept", "newsletter", "JEV", "-", "-", None, None, False, False),
            JobResultRow("INBOX", 2, "kept", "newsletter", "Matcher", "manual", "-", None, None, False, False),
            JobResultRow("INBOX", 3, "kept", None, "None", "-", "-", None, None, False, False),
        )
    )
    state = replace(
        initial_state(),
        jobs=(job,),
        workspace=Workspace.JOBS,
        jobs_view="detail",
    )
    active_detail = "".join(text for _style, text in jobs_rows(state, width=120, height=30))
    assert "Classification: 1 JEV · 1 Matcher · 1 no match" in active_detail
    assert "Discovery:" not in active_detail
    event = EffectEvent(
        "jobs.rule-run.execute",
        None,
        RequestToken(session_generation=state.session_generation),
        result=RuleRunExecutionOutcome(job.id, result),
    )

    completed = reduce_event(state, event)
    job_state = completed.state.jobs[0]

    assert job_state.discovery_candidate_groups == 4
    assert job_state.jev_classification_count == 1
    assert job_state.matcher_classification_count == 1
    assert job_state.no_match_count == 1
    assert job_state.discovery_repeated_groups == 3
    assert job_state.discovery_conflicts == 1
    assert job_state.discovery_checks == 2
    assert job_state.discovery_suggestions == 2
    assert job_state.discovery_deferred == 1
    assert job_state.discovery_proposal_ids == report.discovery_proposal_ids
    assert completed.state.status.startswith("Matcher discovery completed: INBOX;")
    detail = "".join(text for _style, text in jobs_rows(completed.state, width=120, height=30))
    assert "Mode: DISCOVER" in detail
    assert "Classification: 1 JEV · 1 Matcher · 1 no match" in detail
    assert "2 JEV checks · 2 suggestions · 1 deferred · 1 conflicts" in detail
    assert report.discovery_proposal_ids[0][:16] in detail
    listing = "".join(text for _style, text in jobs_rows(replace(completed.state, jobs_view="list"), width=120))
    assert "discover" in listing


def _apply_job_fixture(*, apply: bool = True, rule_scope: str | None = "move-to-trash"):
    request = SimpleNamespace(folders=("INBOX.Junk",), apply=apply, rule_scope=rule_scope)
    rules = RuleSet(
        (
            RoutingRule(
                "move-to-trash",
                True,
                RuleType.HEADER,
                action=RuleAction.MOVE,
                destination="INBOX.Trash",
                match=RuleMatch(subject="spam"),
            ),
            RoutingRule(
                "move-elsewhere",
                True,
                RuleType.HEADER,
                action=RuleAction.MOVE,
                destination="Other",
                match=RuleMatch(subject="other"),
            ),
        )
    )
    job = JobState("job-id", request, status="running")
    payload = RuleRunEffectRequest("request-id", request, rules, job_id=job.id)
    ref = MessageRef("account-key", "INBOX.Junk", 7, 42)
    state = replace(
        initial_state("CONNECTED", account_key="account-key"),
        workspace=Workspace.JOBS,
        mail_panel=MailPanel.DETAIL,
        folders=(
            FolderInfo("INBOX.Junk", ".", frozenset(), 20, 2),
            FolderInfo("INBOX.Trash", ".", frozenset(), 10, 0),
            FolderInfo("Other", ".", frozenset(), 5, 0),
        ),
        selected_folder="INBOX.Junk",
        page=PageState(folder="INBOX.Junk", uidvalidity=7, offset=25, limit=10, total=20),
        server_search_query="invoice",
        opened_message=ref,
        opened_detail=object(),
        folder_generation=2,
        jobs=(job,),
        jobs_view="detail",
    )
    return state, payload


def _rule_run_event(state, payload, *, touched_folders, stopped=False, ambiguous=False):
    report = SimpleNamespace(
        run=object(),
        stopped_on_ambiguous_move=ambiguous,
        stopped_by_user=stopped,
        processed_count=5,
        discovered_count=8,
        skipped_history_count=3,
    )
    result = SimpleNamespace(
        results=(("INBOX.Junk", SimpleNamespace(report=report)),),
        touched_folders=touched_folders,
    )
    return EffectEvent(
        "jobs.rule-run.execute",
        payload,
        RequestToken(session_generation=state.session_generation),
        result=RuleRunExecutionOutcome("job-id", result),
    )


def test_apply_rule_run_completion_refreshes_exact_folders_and_keeps_jobs_visible() -> None:
    state, payload = _apply_job_fixture()
    event = _rule_run_event(state, payload, touched_folders=("INBOX.Junk", "INBOX.Trash"))

    completed = reduce_event(state, event)

    assert completed.state.workspace is Workspace.JOBS
    assert completed.state.jobs[0].status == "completed"
    assert completed.state.status.startswith("Rule run completed: INBOX.Junk;")
    assert [effect.kind for effect in completed.effects] == ["mail.folder_counts", "mail.refresh_messages"]
    assert completed.effects[0].payload == ("INBOX.Junk", "INBOX.Trash")
    assert completed.effects[1].payload == ("INBOX.Junk", 10, 25, "newest", "invoice")
    assert completed.state.folder_generation == state.folder_generation + 1
    assert completed.state.opened_message is None
    assert completed.state.opened_detail is None
    assert completed.state.mail_panel is MailPanel.MESSAGES


def test_stopped_and_ambiguous_apply_rule_runs_refresh_mailbox_state() -> None:
    state, payload = _apply_job_fixture()
    stopped = reduce_event(
        state,
        _rule_run_event(state, payload, touched_folders=(), stopped=True),
    )
    assert stopped.state.jobs[0].status == "stopped"
    assert stopped.state.status.startswith("Rule run stopped:")
    assert [effect.kind for effect in stopped.effects] == ["mail.folder_counts", "mail.refresh_messages"]
    assert stopped.effects[0].payload == ("INBOX.Junk",)

    state, payload = _apply_job_fixture()
    ambiguous = reduce_event(
        state,
        _rule_run_event(
            state,
            payload,
            touched_folders=("INBOX.Junk", "INBOX.Trash"),
            ambiguous=True,
        ),
    )
    assert ambiguous.state.jobs[0].status == "failed"
    assert "MOVE reconciliation" in ambiguous.state.jobs[0].error_title
    assert [effect.kind for effect in ambiguous.effects] == ["mail.folder_counts", "mail.refresh_messages"]
    assert ambiguous.effects[0].payload == ("INBOX.Junk", "INBOX.Trash")


def test_apply_rule_run_exception_refreshes_sources_and_scoped_move_destinations() -> None:
    state, payload = _apply_job_fixture()
    event = EffectEvent(
        "jobs.rule-run.execute",
        payload,
        RequestToken(session_generation=state.session_generation),
        error_type="LookupError",
    )

    failed = reduce_event(state, event)

    assert failed.state.workspace is Workspace.JOBS
    assert failed.state.jobs[0].status == "failed"
    assert failed.state.status == "Rule run failed (LookupError)"
    assert [effect.kind for effect in failed.effects] == ["mail.folder_counts", "mail.refresh_messages"]
    assert failed.effects[0].payload == ("INBOX.Junk", "INBOX.Trash")
    assert failed.effects[1].payload == ("INBOX.Junk", 10, 25, "newest", "invoice")
    assert failed.state.opened_message is None
    assert failed.state.opened_detail is None


def test_preview_rule_run_exception_does_not_refresh_mailbox() -> None:
    state, payload = _apply_job_fixture(apply=False)
    event = EffectEvent(
        "jobs.rule-run.execute",
        payload,
        RequestToken(session_generation=state.session_generation),
        error_type="LookupError",
    )

    failed = reduce_event(state, event)

    assert failed.state.jobs[0].status == "failed"
    assert failed.effects == ()


def test_history_retry_targets_the_saved_source_folder_and_only_errors() -> None:
    run = SimpleNamespace(
        id="run-id",
        source_folder="Archive",
        error_count=2,
        sort_direction="newest",
        rule_scope="priority",
    )
    state = replace(
        _connected_state(),
        workspace=Workspace.JOBS,
        progress_runs=(run,),
    )

    retry = reduce(state, "jobs.retry")

    request = retry.effects[0].payload.request
    assert retry.effects[0].kind == "jobs.rule-run.preflight"
    assert request.folders == ("Archive",)
    assert request.retry_errors is True
    assert request.apply is True
    assert request.sort == "newest"
    assert request.rule_scope == "priority"


def test_progress_reset_requires_confirmation_and_targets_only_the_folder() -> None:
    first = SimpleNamespace(id="run-1", source_folder="Archive", error_count=0)
    second = SimpleNamespace(id="run-2", source_folder="Archive", error_count=1)
    state = replace(
        _connected_state(),
        workspace=Workspace.JOBS,
        progress_runs=(first, second),
    )

    confirmation = reduce(state, "jobs.reset")
    assert confirmation.state.mode is UiMode.CONFIRM
    assert confirmation.state.overlay.lines[0] == "Folder: Archive"

    reset = reduce(confirmation.state, "confirm.yes")
    assert reset.effects[0].kind == "jobs.progress.reset"
    assert reset.effects[0].payload == "Archive"


def test_saved_job_detail_sanitizes_folders_and_marks_provenance_unknown() -> None:
    run = SimpleNamespace(
        id="run-id",
        source_folder="INBOX\nInjected",
        status="completed",
        mode="apply",
        rule_scope="priority",
        sort_direction="oldest",
        uidvalidity=7,
        lower_bound_uid=0,
        high_watermark_uid=12,
        cursor_uid=12,
        scanned_count=1,
        match_count=1,
        moved_count=1,
        deleted_count=0,
        kept_count=0,
        error_count=0,
        started_at="started",
        updated_at="updated",
        completed_at="completed",
    )
    result = SimpleNamespace(
        uid=10,
        outcome="moved",
        winner_rule_id="priority",
        destination="Archive",
        configured_action=RuleAction.MOVE,
        applied=True,
        confirmed=True,
        error_code=None,
    )
    state = replace(
        initial_state(),
        workspace=Workspace.JOBS,
        jobs_view="detail",
        progress_runs=(run,),
        selected_progress_run_id=run.id,
        progress_results=(result,),
        progress_results_total=1,
    )

    text = "".join(fragment for _style, fragment in jobs_rows(state, width=120))

    assert "INBOX Injected" in text
    assert "INBOX\nInjected" not in text
    assert "Unknown" in text


def test_saved_result_pages_reach_first_last_and_keep_only_finite_rows() -> None:
    run = SimpleNamespace(
        id="saved-run",
        source_folder="INBOX",
        status="completed",
        mode="full",
        rule_scope=None,
        sort_direction="oldest",
        uidvalidity=7,
        lower_bound_uid=0,
        high_watermark_uid=1000,
        cursor_uid=1000,
        scanned_count=1000,
        match_count=0,
        moved_count=0,
        deleted_count=0,
        kept_count=0,
        error_count=250,
        started_at="started",
        updated_at="updated",
        completed_at="completed",
    )
    state = replace(
        initial_state(),
        workspace=Workspace.JOBS,
        progress_runs=(run,),
    )

    def rows(start: int, stop: int, *, error: bool = False):
        return tuple(
            SimpleNamespace(
                uid=uid,
                outcome="error" if error else "no_match",
                winner_rule_id=None,
                destination=None,
                configured_action=None,
                applied=False,
                confirmed=False,
                error_code="TimeoutError" if error else None,
            )
            for uid in range(start, stop)
        )

    def finish_page(transition, outcome):
        effect = transition.effects[0]
        return reduce_event(
            transition.state,
            EffectEvent(effect.kind, effect.payload, effect.token, result=outcome),
        )

    selected = reduce(state, "jobs.select")
    request = selected.effects[0].payload
    assert request == ProgressPageRequest(run.id, 0)
    first_outcome = ProgressInspectOutcome(run.id, 0, PROGRESS_RESULT_PAGE_SIZE, 1000, rows(1, 101))
    assert first_outcome.has_next and not first_outcome.has_previous
    first_page = finish_page(selected, first_outcome).state
    assert tuple(row.uid for row in first_page.progress_results) == tuple(range(1, 101))
    assert len(first_page.progress_results) == PROGRESS_RESULT_PAGE_SIZE

    next_action = action_for_key("]", first_page)
    assert next_action.id == "jobs.page.next"
    next_page_request = reduce(first_page, next_action.id)
    assert next_page_request.effects[0].payload.offset == 100
    stale_page = reduce_event(
        next_page_request.state,
        EffectEvent(
            "jobs.progress.inspect",
            request,
            selected.effects[0].token,
            result=first_outcome,
        ),
    )
    assert stale_page.state.progress_results == ()
    second_page = finish_page(
        next_page_request,
        ProgressInspectOutcome(run.id, 100, PROGRESS_RESULT_PAGE_SIZE, 1000, rows(101, 201)),
    ).state
    assert tuple(row.uid for row in second_page.progress_results) == tuple(range(101, 201))
    previous_action = action_for_key("pageup", second_page)
    assert previous_action.id == "jobs.page.previous"
    previous_request = reduce(second_page, previous_action.id)
    assert previous_request.effects[0].payload.offset == 0

    last_action = action_for_key("G", second_page)
    assert last_action.id == "jobs.page.last"
    last_request = reduce(second_page, last_action.id)
    assert last_request.effects[0].payload.offset == 900
    last_outcome = ProgressInspectOutcome(run.id, 900, PROGRESS_RESULT_PAGE_SIZE, 1000, rows(901, 1001))
    assert last_outcome.has_previous and not last_outcome.has_next
    last_page = finish_page(last_request, last_outcome).state
    assert len(last_page.progress_results) == PROGRESS_RESULT_PAGE_SIZE
    assert last_page.progress_results[-1].uid == 1000
    rendered = "".join(text for _style, text in jobs_rows(last_page, width=120, height=30))
    assert "Stored results 901–1,000 of 1,000" in rendered

    first_action = action_for_key("gg", last_page)
    assert first_action.id == "jobs.page.first"
    first_request = reduce(last_page, first_action.id)
    assert first_request.effects[0].payload.offset == 0

    error_transition = reduce(last_page, "jobs.errors")
    error_request = error_transition.effects[0].payload
    assert error_request == ProgressPageRequest(run.id, 0, errors=True)
    error_page = finish_page(
        error_transition,
        ProgressErrorsOutcome(run.id, 0, PROGRESS_RESULT_PAGE_SIZE, 250, rows(1, 101, error=True)),
    ).state
    assert len(error_page.progress_errors) == PROGRESS_RESULT_PAGE_SIZE
    error_last_transition = reduce(error_page, action_for_key("G", error_page).id)
    assert error_last_transition.effects[0].payload.offset == 200
    final_errors = finish_page(
        error_last_transition,
        ProgressErrorsOutcome(run.id, 200, PROGRESS_RESULT_PAGE_SIZE, 250, rows(201, 251, error=True)),
    ).state
    assert tuple(row.uid for row in final_errors.progress_errors) == tuple(range(201, 251))
    assert len(final_errors.progress_errors) == 50
    error_rendered = "".join(text for _style, text in jobs_rows(final_errors, width=120, height=30))
    assert "Stored errors 201–250 of 250" in error_rendered


def test_job_result_bridge_publishes_first_row_before_finish_and_preserves_threaded_rows(monkeypatch) -> None:
    async def verify() -> None:
        loop = asyncio.get_running_loop()
        owner_thread = threading.current_thread()
        events = []
        dispatch_threads = []
        first_added = threading.Event()
        release_finish = threading.Event()

        def dispatch(event) -> None:
            events.append(event)
            dispatch_threads.append(threading.current_thread())

        runtime = SimpleNamespace(_event_loop=loop, _dispatch_effect_event=dispatch)
        effect = Effect("jobs.rule-run.execute", token=RequestToken(9))
        request = SimpleNamespace(job_id="job-id", rules=None)
        bridge = _JobResultBridge(runtime, effect, request)
        monkeypatch.setattr(
            "postlatch.terminal.app.result_row",
            lambda folder, message, _rules: (folder, message),
        )

        def produce() -> None:
            bridge.add("Archive", 0, object())
            first_added.set()
            release_finish.wait()
            for uid in range(1, 250):
                bridge.add("Archive", uid, object())
            bridge.finish()

        worker = threading.Thread(target=produce)
        worker.start()
        assert await asyncio.to_thread(first_added.wait, 3)
        for _ in range(100):
            if events:
                break
            await asyncio.sleep(0.01)
        first_row_delivered_before_finish = bool(events) and worker.is_alive()
        release_finish.set()
        await asyncio.to_thread(worker.join, 3)
        for _ in range(100):
            if sum(len(event.result.rows) for event in events) == 250:
                break
            await asyncio.sleep(0.01)

        assert not worker.is_alive()
        assert first_row_delivered_before_finish
        assert len(events[0].result.rows) == 1
        assert all(len(event.result.rows) <= JOB_STREAM_BATCH_ROWS for event in events)
        assert bridge._queue.maxsize == JOB_STREAM_QUEUE_SIZE
        assert sum(len(event.result.rows) for event in events) == 250
        assert all(thread is owner_thread for thread in dispatch_threads)
        assert [row[1] for event in events for row in event.result.rows] == list(range(250))

    asyncio.run(verify())


def test_empty_live_job_results_show_status_aware_messages() -> None:
    cases = (
        ("running", "Waiting for per-message results."),
        ("stop-requested", "Waiting for per-message results."),
        ("failed", "No per-message results were emitted before the job failed."),
        ("completed", "No per-message results were emitted for this run."),
        ("stopped", "No per-message results were emitted for this run."),
    )
    for status, expected in cases:
        job = JobState("job-id", SimpleNamespace(folders=("INBOX",), apply=True), status=status)
        state = replace(
            initial_state(),
            workspace=Workspace.JOBS,
            jobs_view="detail",
            jobs=(job,),
        )

        rendered = "".join(text for _style, text in jobs_rows(state, width=120))

        assert expected in rendered
        if status not in {"running", "stop-requested"}:
            assert "Waiting for per-message results." not in rendered
