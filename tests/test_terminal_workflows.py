from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace

from imapledger.mail_service import MessageDetail
from imapledger.mailbox import MailboxItem
from imapledger.message import MailImage, MailMessage, RemoteImageRef
from imapledger.routing_actions import RuleAction
from imapledger.routing_models import (
    ClassificationMethod,
    EvaluationState,
    MatcherOrigin,
    RoutingPlan,
    RuleEvaluation,
    RuleSet,
)
from imapledger.terminal.actions import action_for_key
from imapledger.terminal.app import TerminalRuntime
from imapledger.terminal.components.confirm import confirm_fragments
from imapledger.terminal.components.detail_view import detail_rows
from imapledger.terminal.effects import Effect, EffectEvent
from imapledger.terminal.events import (
    ApplyOutcome,
    ApplyRequest,
    EvaluationOutcome,
    EvaluationRequest,
    ImageAnalysisOutcome,
    ImageAnalysisRequest,
)
from imapledger.terminal.reducer import reduce, reduce_event
from imapledger.terminal.selectors import apply_unavailable_reason
from imapledger.terminal.state import ConfirmOverlay, MailPanel, MessageRef, UiMode, WorkbenchState


def _image(index: int = 1) -> MailImage:
    return MailImage(index, "image/png", "receipt.png", "", "attachment", b"png", 3, True)


def _message(uid: int = 17, *, with_images: bool = False, with_remote: bool = False) -> MailMessage:
    return MailMessage(
        uid=uid,
        subject="subject",
        sender="sender@example.org",
        recipients=(),
        date="date",
        body="body",
        images=(_image(),) if with_images else (),
        remote_images=(RemoteImageRef(1, "https://images.example.org/pixel.png", "images.example.org", "logo"),)
        if with_remote
        else (),
    )


def _ref(uid: int = 17) -> MessageRef:
    return MessageRef("account-hash", "INBOX", 42, uid)


def _detail(ref: MessageRef, *, with_images: bool = False, with_remote: bool = False) -> MessageDetail:
    return MessageDetail(
        ref.folder,
        ref.uidvalidity,
        MailboxItem(ref.uid, _message(ref.uid, with_images=with_images, with_remote=with_remote)),
    )


def _state(
    *,
    ref: MessageRef | None = None,
    detail: MessageDetail | None = None,
    evaluation: RoutingPlan | None = None,
    evaluation_ref: MessageRef | None = None,
) -> WorkbenchState:
    ref = _ref() if ref is None else ref
    detail = _detail(ref) if detail is None else detail
    return WorkbenchState(
        connection_status="CONNECTED",
        account_key=ref.account_key,
        mail_panel=MailPanel.DETAIL,
        opened_message=ref,
        opened_detail=detail,
        evaluation=evaluation,
        evaluation_ref=evaluation_ref,
    )


def _plan(action: RuleAction, *, state: EvaluationState = EvaluationState.MATCH) -> RoutingPlan:
    result = RuleEvaluation("spam", state, 0.99, "matched", ("matcher",))
    return RoutingPlan(
        folder="INBOX",
        uid=17,
        rule_results=(result,),
        winner_rule_id="spam",
        destination="Junk" if action is RuleAction.MOVE else None,
        mode="full",
        rules_fingerprint="rules-fingerprint",
        configured_action=action,
        classification_method=ClassificationMethod.MATCHER,
        winner_matcher_id="matcher",
    )


def test_evaluation_freezes_open_message_and_rejects_late_plan() -> None:
    state = _state()
    started = reduce(state, "mail.evaluate")
    request = started.effects[0].payload

    assert started.effects[0].kind == "mail.evaluate"
    assert isinstance(request, EvaluationRequest)
    assert request.ref == state.opened_message
    assert request.detail is state.opened_detail
    assert started.state.evaluation_running

    other = replace(started.state, opened_message=_ref(18), message_generation=1)
    plan = _plan(RuleAction.MOVE)
    event = EffectEvent(
        "mail.evaluate",
        request,
        started.effects[0].token,
        EvaluationOutcome(request.ref, plan, (("matcher", "learned"),)),
    )

    assert reduce_event(other, event).state is other


def test_evaluation_results_include_snapshot_matcher_provenance_and_explain_is_local() -> None:
    state = _state()
    started = reduce(state, "mail.evaluate")
    request = started.effects[0].payload
    plan = _plan(RuleAction.MOVE)
    outcome = EvaluationOutcome(request.ref, plan, (("matcher", MatcherOrigin.LEARNED.value),))
    event = EffectEvent("mail.evaluate", request, started.effects[0].token, outcome)
    evaluated = reduce_event(started.state, event)

    explained = reduce(evaluated.state, "mail.explain")
    rendered = "".join(text for _, text in detail_rows(explained.state, width=80))

    assert evaluated.state.evaluation is plan
    assert evaluated.state.evaluation_ref == request.ref
    assert evaluated.state.evaluation_origins == (("matcher", "learned"),)
    assert explained.effects == ()
    assert "No new analysis was run" in explained.state.status
    assert "Winner: spam" in rendered
    assert "Winning Matcher: matcher · learned" in rendered
    assert "99% confidence" in rendered


def test_apply_confirmation_binds_plan_and_opened_uid_not_highlighted_cursor() -> None:
    plan = _plan(RuleAction.MOVE)
    state = _state(evaluation=plan, evaluation_ref=_ref())
    confirmation = reduce(state, "mail.apply")
    overlay = confirmation.state.overlay
    assert isinstance(overlay, ConfirmOverlay)
    assert isinstance(overlay.payload, ApplyRequest)
    assert overlay.payload.ref == _ref()
    assert overlay.payload.uidvalidity == 42
    assert overlay.payload.plan is plan
    assert confirmation.effects == ()

    cursor_moved = replace(confirmation.state, highlighted_message=_ref(18))
    applied = reduce(cursor_moved, "confirm.yes")
    request = applied.effects[0].payload

    assert applied.effects[0].kind == "mail.apply"
    assert isinstance(request, ApplyRequest)
    assert request.ref == _ref()
    assert request.plan is plan
    assert request.allow_delete is False
    assert applied.state.action_running


def test_apply_requires_current_actionable_evaluation_and_backend_result_clears_it() -> None:
    plan = _plan(RuleAction.MOVE)
    stale = _state(evaluation=plan, evaluation_ref=_ref(18))
    assert "different message" in apply_unavailable_reason(stale)
    assert reduce(stale, "mail.apply").effects == ()

    no_match_plan = replace(
        plan,
        rule_results=(RuleEvaluation("spam", EvaluationState.NO_MATCH),),
        winner_rule_id=None,
        destination=None,
        configured_action=None,
        classification_method=ClassificationMethod.NONE,
        winner_matcher_id=None,
    )
    no_match = _state(evaluation=no_match_plan, evaluation_ref=_ref())
    assert "keeps this message" in apply_unavailable_reason(no_match)
    assert reduce(no_match, "mail.apply").effects == ()

    state = _state(evaluation=plan, evaluation_ref=_ref())
    started = reduce(reduce(state, "mail.apply").state, "confirm.yes")
    receipt = SimpleNamespace(plan=plan, applied=True, detail=None)
    event = EffectEvent(
        "mail.apply",
        started.effects[0].payload,
        started.effects[0].token,
        ApplyOutcome(_ref(), receipt),
    )
    completed = reduce_event(started.state, event)

    assert not completed.state.action_running
    assert completed.state.evaluation is None
    assert completed.state.evaluation_ref is None
    assert "Applied MOVE" in completed.state.status


def test_delete_requires_separate_authorization_then_confirmation() -> None:
    plan = _plan(RuleAction.DELETE)
    state = _state(evaluation=plan, evaluation_ref=_ref())
    overlay_state = reduce(state, "mail.apply").state
    overlay = overlay_state.overlay
    assert isinstance(overlay, ConfirmOverlay)
    assert action_for_key("d", overlay_state).id == "confirm.authorize-delete"

    rendered = "".join(text for _, text in confirm_fragments(overlay))
    assert "Hard DELETE authorization: not granted" in rendered

    denied = reduce(overlay_state, "confirm.yes")
    assert denied.effects == ()
    assert denied.state.mode is UiMode.CONFIRM
    assert "Authorize hard DELETE" in denied.state.status

    authorized = reduce(denied.state, "confirm.authorize-delete")
    confirmed = reduce(authorized.state, "confirm.yes")
    request = confirmed.effects[0].payload

    assert isinstance(request, ApplyRequest)
    assert request.allow_delete
    assert confirmed.effects[0].kind == "mail.apply"
    assert confirmed.state.action_running


def test_stale_apply_confirmation_never_sends_backend_effect() -> None:
    plan = _plan(RuleAction.DELETE)
    state = _state(evaluation=plan, evaluation_ref=_ref())
    overlay_state = reduce(state, "mail.apply").state
    authorized = reduce(overlay_state, "confirm.authorize-delete").state
    changed = replace(authorized, opened_message=_ref(18))

    confirmed = reduce(changed, "confirm.yes")

    assert confirmed.effects == ()
    assert confirmed.state.mode is UiMode.NORMAL
    assert "No action was sent" in confirmed.state.status


def test_embedded_analysis_is_explicit_and_remote_fetch_waits_for_confirmation() -> None:
    embedded_state = _state(detail=_detail(_ref(), with_images=True))
    embedded = reduce(embedded_state, "mail.images.embedded")
    assert embedded.effects[0].kind == "mail.analyze_images"
    assert embedded.effects[0].payload.ref == _ref()
    assert embedded.state.image_running

    remote_state = _state(detail=_detail(_ref(), with_remote=True))
    review = reduce(remote_state, "mail.images.remote")
    overlay = review.state.overlay
    assert isinstance(overlay, ConfirmOverlay)
    assert overlay.confirm_kind == "mail.images.remote"
    assert isinstance(overlay.payload, ImageAnalysisRequest)
    assert overlay.payload.ref == _ref()
    assert review.effects == ()

    rendered = "".join(text for _, text in confirm_fragments(overlay))
    assert "may reveal" in rendered.lower()
    assert "No cookies or credentials" in rendered

    cancelled = reduce(review.state, "confirm.no")
    assert cancelled.effects == ()
    assert "no remote request" in cancelled.state.status

    confirmed = reduce(review.state, "confirm.yes")
    assert confirmed.effects[0].kind == "mail.analyze_remote_images"
    assert confirmed.effects[0].payload.remote
    assert confirmed.state.image_running


def test_image_results_are_bound_to_the_open_message_and_reports_are_informational() -> None:
    state = _state(detail=_detail(_ref(), with_images=True))
    started = reduce(state, "mail.images.embedded")
    request = started.effects[0].payload
    report = SimpleNamespace(
        analyzed=1,
        skipped=0,
        embedded_total=1,
        remote_total=0,
        assessments=(),
        skipped_images=(),
    )
    event = EffectEvent(
        "mail.analyze_images",
        request,
        started.effects[0].token,
        ImageAnalysisOutcome(request.ref, report),
    )
    completed = reduce_event(started.state, event)
    rendered = "".join(text for _, text in detail_rows(completed.state, width=80))

    assert completed.state.image_report is report
    assert not completed.state.image_running
    assert "informational only" in completed.state.status.lower()
    assert "Embedded image analysis: 1 analyzed, 0 skipped" in rendered

    changed = replace(started.state, opened_message=_ref(18), message_generation=1)
    assert reduce_event(changed, event).state is changed


def test_remote_image_result_shows_fetch_skips_and_loaded_assessments() -> None:
    state = _state(detail=_detail(_ref(), with_remote=True))
    review = reduce(state, "mail.images.remote")
    confirmed = reduce(review.state, "confirm.yes")
    request = confirmed.effects[0].payload
    report = SimpleNamespace(
        analyzed=1,
        skipped=0,
        embedded_total=1,
        remote_total=1,
        assessments=(),
        skipped_images=(),
    )
    fetch_skip = SimpleNamespace(index=2, content_type="image/png", size_bytes=5, reason="remote unavailable")
    event = EffectEvent(
        "mail.analyze_remote_images",
        request,
        confirmed.effects[0].token,
        ImageAnalysisOutcome(request.ref, report, 1, (fetch_skip,)),
    )

    completed = reduce_event(confirmed.state, event)
    rendered = "".join(text for _, text in detail_rows(completed.state, width=80))

    assert completed.state.remote_image_report is report
    assert completed.state.images_loaded == 1
    assert "1 fetched, 1 analyzed, 1 skipped" in completed.state.status
    assert "Remote image analysis: 1 analyzed, 0 skipped" in rendered
    assert "Fetch skipped · 2 · image/png · 5 bytes · remote unavailable" in rendered


def test_terminal_effect_executor_delegates_to_existing_services() -> None:
    ref = _ref()
    detail = _detail(ref, with_images=True, with_remote=True)
    plan = _plan(RuleAction.MOVE)
    analysis_calls = []
    action_calls = []
    image_calls = []
    fetch_calls = []
    fetched = _image(2)

    class AnalysisService:
        def analyze(self, folder, message):
            analysis_calls.append((folder, message))
            return plan

    class ActionService:
        def apply(self, received_plan, **kwargs):
            action_calls.append((received_plan, kwargs))
            return SimpleNamespace(plan=received_plan, applied=True, confirmed=True, detail=None)

    class ImageService:
        def analyze(self, message):
            image_calls.append(message)
            return SimpleNamespace(analyzed=len(message.images), skipped=0, assessments=(), skipped_images=())

    class RemoteLoader:
        def fetch_all(self, refs):
            fetch_calls.append(tuple(refs))
            return (fetched,), ()

    runtime = object.__new__(TerminalRuntime)
    runtime.session = SimpleNamespace(
        settings=object(),
        analysis_service=AnalysisService(),
        action_service=ActionService(),
        routing_rules=RuleSet(),
    )
    runtime.image_analysis_service = ImageService()
    runtime.remote_image_loader = RemoteLoader()

    evaluation = runtime._execute_effect(Effect("mail.evaluate", EvaluationRequest(ref, detail)))
    apply = runtime._execute_effect(Effect("mail.apply", ApplyRequest(ref, plan, 42, allow_delete=False)))
    embedded = runtime._execute_effect(Effect("mail.analyze_images", ImageAnalysisRequest(ref, detail)))
    remote = runtime._execute_effect(
        Effect("mail.analyze_remote_images", ImageAnalysisRequest(ref, detail, remote=True))
    )

    assert evaluation.plan is plan
    assert analysis_calls == [("INBOX", detail.item.message)]
    assert apply.ref == ref
    assert action_calls[0][0] is plan
    assert action_calls[0][1] == {"uidvalidity": 42, "confirmed_by_user": True, "allow_delete": False}
    assert embedded.report.analyzed == 1
    assert fetch_calls == [detail.item.message.remote_images]
    assert remote.images_loaded == 1
    assert image_calls[1].images == (fetched,)
    delete_plan = _plan(RuleAction.DELETE)
    delete = runtime._execute_effect(Effect("mail.apply", ApplyRequest(ref, delete_plan, 42, allow_delete=True)))

    assert delete.receipt.applied
    assert action_calls[1][1]["allow_delete"] is True


def test_apply_eligibility_rejects_stale_targets_and_non_actionable_states() -> None:
    plan = _plan(RuleAction.MOVE)
    state = _state(evaluation=plan, evaluation_ref=_ref())

    assert apply_unavailable_reason(_state()) == "Evaluate this message with c first."
    assert "read-only" in apply_unavailable_reason(replace(state, evaluation_read_only=True))
    assert "still running" in apply_unavailable_reason(replace(state, evaluation_running=True))
    assert "already running" in apply_unavailable_reason(replace(state, action_running=True))
    assert "service is unavailable" in apply_unavailable_reason(state, action_service_available=False)
    assert "target does not match" in apply_unavailable_reason(
        _state(evaluation=replace(plan, uid=18), evaluation_ref=_ref())
    )
    assert "keeps this message" in apply_unavailable_reason(
        _state(evaluation=replace(plan, configured_action=RuleAction.KEEP), evaluation_ref=_ref())
    )
    assert "already in the rule's destination" in apply_unavailable_reason(
        _state(evaluation=replace(plan, destination="INBOX"), evaluation_ref=_ref())
    )
    assert "errors" in apply_unavailable_reason(
        _state(
            evaluation=replace(plan, rule_results=(RuleEvaluation("spam", EvaluationState.ERROR),)),
            evaluation_ref=_ref(),
        )
    )
    assert "no destination" in apply_unavailable_reason(
        _state(evaluation=replace(plan, destination=None), evaluation_ref=_ref())
    )
