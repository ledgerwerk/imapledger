from __future__ import annotations

from typing import Any

import pytest
from pyjev.decisions import BundleDecision, ChoiceDecision, NoulDecision
from pyjev.results import BundleResult, ChoiceResult, NoulResult

from imapledger.config import ActionKind, MessageAction
from imapledger.message import MailMessage
from imapledger.routing_actions import RuleAction
from imapledger.routing_models import LearningMode, LearningPolicy, MatcherOrigin, RoutingRule, RuleType
from imapledger.rule_candidates import RuleCandidate, build_rule_candidates
from imapledger.rule_learning import (
    MIN_CANDIDATE_CONFIDENCE,
    MIN_GENERALIZATION_PROBABILITY,
    NONE_CANDIDATE_ID,
    learn_existing_rule_proposal,
    learn_matcher_proposal,
    learn_rule_proposal,
)
from imapledger.rules import RuleError, RuleMatch


class FakeJev:
    def __init__(
        self,
        selected: str,
        *,
        confidence: float = 0.96,
        safe: float = 0.98,
        semantic_fit: float = 0.96,
        exclusive: float = 0.99,
    ) -> None:
        self.selected = selected
        self.confidence = confidence
        self.safe = safe
        self.semantic_fit = semantic_fit
        self.exclusive = exclusive
        self.calls: list[tuple[object, dict[str, object]]] = []

    def __enter__(self) -> FakeJev:
        return self

    def __exit__(self, *_: object) -> None:
        return None

    def evaluate(self, decision: object, *, state: dict[str, object]) -> BundleResult:
        self.calls.append((decision, state))
        assert isinstance(decision, BundleDecision)
        choice = decision.questions["candidate"]
        assert isinstance(choice, ChoiceDecision)
        probabilities = {option: 0.0 for option in choice.options}
        if self.selected in probabilities:
            probabilities[self.selected] = self.confidence
        answers = {
            "semantic_fit": NoulResult(
                value=self.semantic_fit,
                model="fit-model",
                usage={},
                raw={},
                request_id="fit-request",
            ),
            "candidate": ChoiceResult(
                value=self.selected,
                confidence=self.confidence,
                probabilities=probabilities,
                model="choice-model",
                usage={},
                raw={},
                request_id="choice-request",
            ),
            "safe_to_generalize": NoulResult(
                value=self.safe,
                model="safety-model",
                usage={},
                raw={},
                request_id="safety-request",
            ),
            "exclusive_to_target": NoulResult(
                value=self.exclusive,
                model="exclusive-model",
                usage={},
                raw={},
                request_id="exclusive-request",
            ),
        }
        return BundleResult(answers, model="bundle-model", usage={}, raw={}, request_id="request-test")


class FakeMatcherJev:
    def __init__(
        self,
        selected: str,
        *,
        confidence: float = 0.98,
        safe: float = 0.99,
        exclusive: float = 0.99,
    ) -> None:
        self.selected = selected
        self.confidence = confidence
        self.safe = safe
        self.exclusive = exclusive
        self.calls: list[tuple[object, dict[str, object]]] = []

    def evaluate(self, decision: object, *, state: dict[str, object]) -> BundleResult:
        self.calls.append((decision, state))
        assert isinstance(decision, BundleDecision)
        choice = decision.questions["candidate"]
        assert isinstance(choice, ChoiceDecision)
        probabilities = {option: 0.0 for option in choice.options}
        if self.selected in probabilities:
            probabilities[self.selected] = self.confidence
        answers = {
            "candidate": ChoiceResult(
                value=self.selected,
                confidence=self.confidence,
                probabilities=probabilities,
                model="choice-model",
                usage={},
                raw={},
                request_id="choice-request",
            ),
            "safe_to_generalize": NoulResult(
                value=self.safe,
                model="safety-model",
                usage={},
                raw={},
                request_id="safety-request",
            ),
            "exclusive_to_target": NoulResult(
                value=self.exclusive,
                model="exclusive-model",
                usage={},
                raw={},
                request_id="exclusive-request",
            ),
        }
        return BundleResult(answers, model="matcher-model", usage={}, raw={}, request_id="matcher-request")


def _message(**values: Any) -> MailMessage:
    defaults: dict[str, Any] = {
        "uid": 43627,
        "subject": "Ihre E-Mail konnte nicht zugestellt werden",
        "sender": "Mailer Daemon <mailer-daemon@gmx.net>",
        "recipients": (),
        "date": "",
        "body": "SECRET BODY SHOULD NOT BE SENT",
        "from_display_name": "Mailer Daemon",
        "from_address": "mailer-daemon@gmx.net",
        "reply_to": "",
        "sender_header": "",
        "return_path": "",
        "list_id": "",
        "precedence": "",
        "auto_submitted": "",
    }
    defaults.update(values)
    return MailMessage(**defaults)


def _candidate(candidates: tuple[RuleCandidate, ...], candidate_id: str) -> RuleCandidate:
    return next(candidate for candidate in candidates if candidate.id == candidate_id)


def test_candidate_generation_uses_only_known_structured_fields() -> None:
    candidates = build_rule_candidates(
        _message(
            list_id="notices.example.org",
            return_path="bounce@example.org",
            auto_submitted="auto-replied",
        )
    )
    ids = {candidate.id for candidate in candidates}

    assert "from_address_exact" in ids
    assert "list_id_exact" in ids
    assert "return_path_address_exact" in ids
    assert "from_address_and_auto_submitted" in ids
    allowed_fields = {
        "from_address",
        "from_domain",
        "return_path",
        "return_path_domain",
        "list_id",
        "auto_submitted",
        "subject",
        "subject_prefix",
    }
    assert all(set(candidate.match.as_dict()) <= allowed_fields for candidate in candidates)
    assert all(candidate.id.isascii() for candidate in candidates)


def test_exact_sender_candidate_is_auto_safe_and_domain_candidate_is_not() -> None:
    candidates = build_rule_candidates(_message())

    assert _candidate(candidates, "from_address_exact").auto_safe
    assert not _candidate(candidates, "from_domain_exact").auto_safe


def test_composite_candidate_safety_and_fingerprints_are_deterministic() -> None:
    message = _message(list_id="alerts.example.org")
    candidates = build_rule_candidates(message)
    by_id = {candidate.id: candidate for candidate in candidates}

    assert by_id["from_address_and_list_id"].auto_safe
    assert not by_id["from_address_and_subject_prefix"].auto_safe
    assert by_id["from_address_and_list_id"].fingerprint.startswith("sha256:")
    assert by_id["from_address_and_list_id"].fingerprint == next(
        candidate.fingerprint
        for candidate in build_rule_candidates(message)
        if candidate.id == "from_address_and_list_id"
    )
    assert by_id["from_address_and_list_id"].fingerprint != by_id["from_address_exact"].fingerprint


def test_jev_selects_only_supplied_candidate_ids_and_auto_proposal_is_typed() -> None:
    message = _message(body="BODY MUST NOT BE INCLUDED")
    candidates = build_rule_candidates(message)
    jev = FakeJev("from_address_exact")
    proposal = learn_rule_proposal(
        jev,
        message=message,
        candidates=candidates,
        requested_action=MessageAction(ActionKind.MOVE, "INBOX.Trash"),
    )

    decision, state = jev.calls[0]
    assert isinstance(decision, BundleDecision)
    assert isinstance(decision.questions["candidate"], ChoiceDecision)
    assert isinstance(decision.questions["safe_to_generalize"], NoulDecision)
    candidate_choice = decision.questions["candidate"]
    assert isinstance(candidate_choice, ChoiceDecision)
    assert set(candidate_choice.options) == {candidate.id for candidate in candidates} | {NONE_CANDIDATE_ID}
    assert proposal.status == "auto"
    assert proposal.candidate == _candidate(candidates, "from_address_exact")
    assert proposal.candidate_confidence == 0.96
    assert proposal.safe_probability == 0.98
    assert proposal.model == "bundle-model"
    assert proposal.request_id == "request-test"
    assert "body" not in state["message"]
    assert "BODY MUST NOT BE INCLUDED" not in str(state)
    assert state["requested_action"] == {"kind": "move", "destination": "INBOX.Trash"}

    rule = proposal.to_rule(
        id="mailer-daemon-gmx-net",
        source_folders=("INBOX.Junk",),
        action=MessageAction(ActionKind.MOVE, "INBOX.Trash"),
    )
    assert rule.match == RuleMatch(from_address="mailer-daemon@gmx.net")
    assert rule.source_folders == ("INBOX.Junk",)


def test_low_candidate_confidence_requires_review() -> None:
    candidates = build_rule_candidates(_message())
    jev = FakeJev("from_address_exact", confidence=MIN_CANDIDATE_CONFIDENCE - 0.01)

    proposal = learn_rule_proposal(
        jev,
        message=_message(),
        candidates=candidates,
        requested_action=MessageAction(ActionKind.MOVE, "INBOX.Trash"),
    )

    assert proposal.status == "review"


def test_low_generalization_probability_requires_review() -> None:
    candidates = build_rule_candidates(_message())
    jev = FakeJev("from_address_exact", safe=MIN_GENERALIZATION_PROBABILITY - 0.01)

    proposal = learn_rule_proposal(
        jev,
        message=_message(),
        candidates=candidates,
        requested_action=MessageAction(ActionKind.MOVE, "INBOX.Trash"),
    )

    assert proposal.status == "review"


def test_domain_only_candidate_is_never_automatically_accepted() -> None:
    candidates = build_rule_candidates(_message())
    jev = FakeJev("from_domain_exact")

    proposal = learn_rule_proposal(
        jev,
        message=_message(),
        candidates=candidates,
        requested_action=MessageAction(ActionKind.MOVE, "INBOX.Trash"),
    )

    assert proposal.status == "review"
    assert proposal.candidate is not None and not proposal.candidate.auto_safe


def test_none_candidate_means_no_safe_rule() -> None:
    candidates = build_rule_candidates(_message())
    jev = FakeJev(NONE_CANDIDATE_ID)

    proposal = learn_rule_proposal(
        jev,
        message=_message(),
        candidates=candidates,
        requested_action=MessageAction(ActionKind.MOVE, "INBOX.Trash"),
    )

    assert proposal.status == "none"
    assert proposal.candidate is None


def test_unknown_model_candidate_is_rejected() -> None:
    candidates = build_rule_candidates(_message())
    jev = FakeJev("model-invented-expression")

    with pytest.raises(RuleError, match="unknown rule candidate"):
        learn_rule_proposal(
            jev,
            message=_message(),
            candidates=candidates,
            requested_action=MessageAction(ActionKind.MOVE, "INBOX.Trash"),
        )


def test_empty_candidate_set_does_not_call_jev() -> None:
    jev = FakeJev(NONE_CANDIDATE_ID)

    proposal = learn_rule_proposal(
        jev,
        message=_message(),
        candidates=(),
        requested_action=MessageAction(ActionKind.MOVE, "INBOX.Trash"),
    )

    assert proposal.status == "none"
    assert jev.calls == []


def test_requested_destination_is_not_selected_by_jev() -> None:
    candidates = build_rule_candidates(_message())
    jev = FakeJev("from_address_exact")
    learn_rule_proposal(
        jev,
        message=_message(),
        candidates=candidates,
        requested_action=MessageAction(ActionKind.MOVE, "INBOX.Trash"),
    )

    decision, state = jev.calls[0]
    assert isinstance(decision, BundleDecision)
    assert "destination" not in decision.questions["candidate"].options
    assert state["requested_action"]["destination"] == "INBOX.Trash"  # type: ignore[index]


def test_malformed_probability_distribution_is_rejected() -> None:
    candidates = build_rule_candidates(_message())

    class MalformedJev(FakeJev):
        def evaluate(self, decision: object, *, state: dict[str, object]) -> BundleResult:
            result = super().evaluate(decision, state=state)
            result.answers["candidate"].probabilities.pop(NONE_CANDIDATE_ID)  # type: ignore[union-attr]
            return result

    with pytest.raises(RuleError, match="incomplete candidate probability"):
        learn_rule_proposal(
            MalformedJev("from_address_exact"),
            message=_message(),
            candidates=candidates,
            requested_action=MessageAction(ActionKind.MOVE, "INBOX.Trash"),
        )


def test_existing_rule_learning_requires_semantic_fit_and_uses_only_supplied_matchers(monkeypatch) -> None:
    message = _message(body="BODY MUST NOT BE INCLUDED")
    candidates = build_rule_candidates(message)
    target = RoutingRule(
        id="delivery-failure",
        enabled=True,
        type=RuleType.SEMANTIC,
        destination="INBOX.Trash",
        description="Delivery failure notices",
    )
    jev = FakeJev("from_address_exact")
    factory_calls = 0

    def engine_factory():
        nonlocal factory_calls
        factory_calls += 1
        return jev

    monkeypatch.setattr("imapledger.rule_learning.new_decision_engine", engine_factory)

    proposal = learn_existing_rule_proposal(
        message=message,
        target_rule=target,
        competing_rules=(),
        candidates=candidates,
        match_threshold=0.90,
        policy=LearningPolicy(),
    )
    assert factory_calls == 1

    decision, state = jev.calls[0]
    assert isinstance(decision, BundleDecision)
    assert isinstance(decision.questions["semantic_fit"], NoulDecision)
    assert proposal.status == "auto"
    assert proposal.semantic_fit == 0.96
    assert proposal.candidate == _candidate(candidates, "from_address_exact")
    assert "BODY MUST NOT BE INCLUDED" not in str(state)
    assert "requested_action" not in state
    assert set(decision.questions["candidate"].options) == {candidate.id for candidate in candidates} | {
        NONE_CANDIDATE_ID
    }


def test_existing_rule_learning_rejects_an_example_below_semantic_threshold() -> None:
    candidates = build_rule_candidates(_message())
    target = RoutingRule(
        id="delivery-failure",
        enabled=True,
        type=RuleType.SEMANTIC,
        destination="INBOX.Trash",
        description="Delivery failure notices",
    )
    proposal = learn_existing_rule_proposal(
        message=_message(),
        target_rule=target,
        competing_rules=(),
        candidates=candidates,
        match_threshold=0.90,
        policy=LearningPolicy(),
        jev_factory=lambda: FakeJev("from_address_exact", semantic_fit=0.89),
    )

    assert proposal.status == "message-does-not-fit-rule"
    assert proposal.candidate is not None


def test_matcher_learning_is_typed_exclusive_and_fingerprinted() -> None:
    message = _message(body="PRIVATE BODY MUST NOT BE SHARED")
    candidates = build_rule_candidates(message)
    target = RoutingRule(
        "delivery-failure",
        True,
        RuleType.SEMANTIC,
        destination="INBOX.Trash",
        definition="Delivery failure notices",
        learning=LearningMode.AUTO,
    )
    competitor = RoutingRule(
        "invoice",
        True,
        RuleType.SEMANTIC,
        destination="INBOX.Invoices",
        definition="Supplier invoices",
    )
    jev = FakeMatcherJev("from_address_exact")

    proposal = learn_matcher_proposal(
        jev,
        message=message,
        target_rule=target,
        competing_rules=(target, competitor),
        candidates=candidates,
        semantic_confidence=0.99,
        policy=LearningPolicy(),
    )

    decision, state = jev.calls[0]
    assert isinstance(decision, BundleDecision)
    assert set(decision.questions) == {"candidate", "safe_to_generalize", "exclusive_to_target"}
    assert "semantic_fit" not in decision.questions
    assert proposal.status == "auto"
    assert proposal.candidate == _candidate(candidates, "from_address_exact")
    assert proposal.exclusive_probability == 0.99
    assert "PRIVATE BODY MUST NOT BE SHARED" not in str(state)
    assert state["semantic_confidence"] == 0.99
    assert state["competing_rules"][0]["id"] == "invoice"
    assert state["competing_rules"][0]["kind"] == "semantic"
    assert state["competing_rules"][0]["description"] == "Supplier invoices"

    learned = proposal.to_matcher(id="learned-sender", rule=target, default_match_at=0.90)
    assert learned.origin is MatcherOrigin.LEARNED
    assert learned.learned_for == target.classification_fingerprint(0.90)
    changed = RoutingRule(
        target.id,
        target.enabled,
        target.type,
        destination=target.destination,
        definition="Changed rule meaning",
        learning=target.learning,
    )
    assert learned.is_stale(changed)


@pytest.mark.parametrize(
    ("semantic_confidence", "candidate_confidence", "safe", "exclusive", "candidate_id"),
    [
        (0.94, 0.99, 0.99, 0.99, "from_address_exact"),
        (0.99, 0.89, 0.99, 0.99, "from_address_exact"),
        (0.99, 0.99, 0.94, 0.99, "from_address_exact"),
        (0.99, 0.99, 0.99, 0.94, "from_address_exact"),
        (0.99, 0.99, 0.99, 0.99, "from_domain_exact"),
    ],
)
def test_matcher_learning_thresholds_and_broad_candidates_require_review(
    semantic_confidence: float,
    candidate_confidence: float,
    safe: float,
    exclusive: float,
    candidate_id: str,
) -> None:
    target = RoutingRule(
        "delivery-failure",
        True,
        RuleType.SEMANTIC,
        destination="INBOX.Trash",
        definition="Delivery failure notices",
        learning=LearningMode.AUTO,
    )
    candidates = build_rule_candidates(_message())
    jev = FakeMatcherJev(candidate_id, confidence=candidate_confidence, safe=safe, exclusive=exclusive)

    proposal = learn_matcher_proposal(
        jev,
        message=_message(),
        target_rule=target,
        competing_rules=(),
        candidates=candidates,
        semantic_confidence=semantic_confidence,
        policy=LearningPolicy(),
    )

    assert proposal.status == "review"


def test_review_rule_proposal_requires_human_acceptance() -> None:
    target = RoutingRule(
        "delivery-failure",
        True,
        RuleType.SEMANTIC,
        action=RuleAction.MOVE,
        destination="INBOX.Trash",
        definition="Delivery failure notices",
        learning=LearningMode.REVIEW,
    )
    candidates = build_rule_candidates(_message())
    jev = FakeMatcherJev("from_address_exact")

    proposal = learn_matcher_proposal(
        jev,
        message=_message(),
        target_rule=target,
        competing_rules=(),
        candidates=candidates,
        semantic_confidence=0.99,
        policy=LearningPolicy(),
    )
    assert proposal.status == "review"


def test_matcher_learning_none_candidate_and_empty_candidates_do_not_mutate() -> None:
    target = RoutingRule(
        "delivery-failure",
        True,
        RuleType.SEMANTIC,
        destination="INBOX.Trash",
        definition="Delivery failure notices",
        learning=LearningMode.AUTO,
    )
    jev = FakeMatcherJev(NONE_CANDIDATE_ID)
    proposal = learn_matcher_proposal(
        jev,
        message=_message(),
        target_rule=target,
        competing_rules=(),
        candidates=build_rule_candidates(_message()),
        semantic_confidence=0.99,
        policy=LearningPolicy(),
    )
    assert proposal.status == "none"
    assert proposal.candidate is None

    no_candidates_jev = FakeMatcherJev(NONE_CANDIDATE_ID)
    empty = learn_matcher_proposal(
        no_candidates_jev,
        message=_message(),
        target_rule=target,
        competing_rules=(),
        candidates=(),
        semantic_confidence=0.99,
        policy=LearningPolicy(),
    )
    assert empty.status == "none"
    assert no_candidates_jev.calls == []


def test_recipe_rule_learning_context_uses_recipe_metadata() -> None:
    from imapledger.rule_recipes.catalog import get_runtime_recipe

    target = RoutingRule(
        "spam",
        True,
        RuleType.RECIPE,
        action=RuleAction.MOVE,
        destination="INBOX.Junk",
        recipe="spam",
        options={"legitimate_veto_at": 0.80},
        source_folders=("INBOX",),
    )
    candidates = build_rule_candidates(_message(from_address="support@example.org"))
    jev = FakeJev("from_address_exact")

    proposal = learn_existing_rule_proposal(
        message=_message(from_address="support@example.org"),
        target_rule=target,
        competing_rules=(),
        candidates=candidates,
        match_threshold=0.90,
        policy=LearningPolicy(),
        jev_factory=lambda: jev,
    )

    _, state = jev.calls[0]
    context = state["target_rule"]
    assert proposal.status == "auto"
    assert context["kind"] == "recipe"
    assert context["recipe"] == "spam"
    assert context["title"] == "Spam / scam"
    assert context["revision"] == "spam-v2"
    assert context["classifier"]["revision"] == context["revision"]
    effective_options = dict(get_runtime_recipe("spam").validate_options(target.options))
    assert context["options"] == effective_options
    assert context["source_folders"] == ["INBOX"]
    assert context["classifier"]["type"] == "recipe"
    assert context["classifier"]["options"] == context["options"]


@pytest.mark.parametrize(("exclusive", "expected_status"), [(0.92, "auto"), (0.89, "review")])
def test_manual_and_background_learning_share_configured_thresholds(
    exclusive: float,
    expected_status: str,
) -> None:
    target = RoutingRule(
        "delivery-failure",
        True,
        RuleType.SEMANTIC,
        action=RuleAction.MOVE,
        destination="INBOX.Trash",
        definition="Delivery failure notices",
        learning=LearningMode.AUTO,
    )
    competitor = RoutingRule(
        "finance",
        True,
        RuleType.SEMANTIC,
        action=RuleAction.KEEP,
        definition="Finance messages",
        source_folders=("INBOX.Finance",),
    )
    candidates = build_rule_candidates(_message())
    policy = LearningPolicy(
        min_semantic_confidence=0.90,
        min_candidate_confidence=0.90,
        min_safe_probability=0.90,
        min_exclusive_probability=0.90,
    )
    manual_jev = FakeJev(
        "from_address_exact",
        confidence=0.92,
        safe=0.92,
        semantic_fit=0.92,
        exclusive=exclusive,
    )
    manual = learn_existing_rule_proposal(
        message=_message(),
        target_rule=target,
        competing_rules=(competitor,),
        candidates=candidates,
        match_threshold=0.90,
        policy=policy,
        jev_factory=lambda: manual_jev,
    )
    background = learn_matcher_proposal(
        FakeMatcherJev("from_address_exact", confidence=0.92, safe=0.92, exclusive=exclusive),
        message=_message(),
        target_rule=target,
        competing_rules=(competitor,),
        candidates=candidates,
        semantic_confidence=0.92,
        policy=policy,
    )

    assert manual.status == background.status == expected_status
    assert manual.exclusive_probability == exclusive
    assert manual_jev.calls[0][1]["competing_rules"][0]["id"] == "finance"
