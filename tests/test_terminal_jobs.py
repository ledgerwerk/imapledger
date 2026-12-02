from __future__ import annotations

import asyncio
import threading
from dataclasses import replace
from types import SimpleNamespace

from imapledger.mailbox import FolderInfo
from imapledger.processing_engine import ProcessedMessage
from imapledger.routing_actions import RuleAction
from imapledger.routing_models import (
    ClassificationMethod,
    MatcherOrigin,
    RoutingPlan,
    RoutingRule,
    RuleMatch,
    RuleMatcher,
    RuleSet,
    RuleType,
)
from imapledger.terminal.actions import action_for_key, resolve_key
from imapledger.terminal.app import _JobResultBridge
from imapledger.terminal.components.jobs_view import jobs_rows
from imapledger.terminal.effects import Effect, EffectEvent
from imapledger.terminal.events import (
    JobProgressBatch,
    RuleRunEffectRequest,
    RuleRunPreflightOutcome,
)
from imapledger.terminal.jobs import JobState, result_row
from imapledger.terminal.reducer import reduce, reduce_event
from imapledger.terminal.rule_run_editor import parse_rule_run_editor, rule_run_editor_text
from imapledger.terminal.state import (
    ConfirmOverlay,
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


def test_rule_run_editor_round_trips_multi_folder_options() -> None:
    request = parse_rule_run_editor(
        'folders = ["INBOX", "Archive"]\n'
        "apply = true\n"
        'limit = ""\n'
        'sort = "newest"\n'
        'rule_scope = "priority"\n'
        "new_run = true\n"
        "retry_errors = false\n"
    )

    assert request.folders == ("INBOX", "Archive")
    assert request.apply is True
    assert request.limit is None
    assert request.sort == "newest"
    assert request.rule_scope == "priority"
    assert request.new_run is True
    assert parse_rule_run_editor(rule_run_editor_text(request)).folders == ("INBOX", "Archive")


def test_preview_shortcut_preflights_then_creates_a_tracked_job() -> None:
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
    editor = reduce(_connected_state(), "mail.rule-run")
    assert editor.state.mode is UiMode.EDIT
    request_text = (
        'folders = ["INBOX", "Archive"]\n'
        "apply = true\n"
        "limit = 5\n"
        'sort = "oldest"\n'
        'rule_scope = ""\n'
        "new_run = false\n"
        "retry_errors = false\n"
    )
    preflight = reduce(editor.state, "editor.submit", request_text)
    payload = preflight.effects[0].payload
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
        SimpleNamespace(source_folder="INBOX", error_code=None),
        SimpleNamespace(source_folder="Archive", error_code="TimeoutError"),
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

    from imapledger.terminal.config_ledger import ConfigPullToken
    from imapledger.terminal.state import ConfirmOverlay

    job = JobState("job-id", SimpleNamespace(folders=("INBOX",), apply=True), status="stop-requested")
    token = ConfigPullToken("imapledger", "v1", Path("/tmp/config.toml"), "hash", True, "old", False)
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
    )

    text = "".join(fragment for _style, fragment in jobs_rows(state, width=120))

    assert "INBOX Injected" in text
    assert "INBOX\nInjected" not in text
    assert "Unknown" in text


def test_job_result_bridge_applies_backpressure_without_losing_threaded_rows(monkeypatch) -> None:
    async def verify() -> None:
        loop = asyncio.get_running_loop()
        owner_thread = threading.current_thread()
        events = []
        dispatch_threads = []

        def dispatch(event) -> None:
            events.append(event)
            dispatch_threads.append(threading.current_thread())

        runtime = SimpleNamespace(_event_loop=loop, _dispatch_effect_event=dispatch)
        effect = Effect("jobs.rule-run.execute", token=RequestToken(9))
        request = SimpleNamespace(job_id="job-id", rules=None)
        bridge = _JobResultBridge(runtime, effect, request)
        monkeypatch.setattr(
            "imapledger.terminal.app.result_row",
            lambda folder, message, _rules: (folder, message),
        )

        def produce() -> None:
            for uid in range(250):
                bridge.add("Archive", uid, object())
            bridge.finish()

        worker = threading.Thread(target=produce)

        worker.start()
        await asyncio.to_thread(worker.join, 3)
        for _ in range(100):
            if len(events) == 3:
                break
            await asyncio.sleep(0.01)

        assert not worker.is_alive()
        assert len(events) == 3
        assert all(thread is owner_thread for thread in dispatch_threads)
        batches = [event.result for event in events]
        assert [len(batch.rows) for batch in batches] == [100, 100, 50]
        assert [row[1] for batch in batches for row in batch.rows] == list(range(250))

    asyncio.run(verify())
