from __future__ import annotations

from pyjev.decisions import BundleDecision, ChoiceDecision
from pyjev.results import BundleResult, ChoiceResult, NoulResult

from postlatch.message import MailMessage
from postlatch.routing_models import ClassificationMethod, LearningPolicy, RoutingRule, RuleSet, RuleType
from postlatch.rule_discovery import (
    NONE_CANDIDATE_ID,
    DiscoveryAccumulator,
    DiscoveryObservation,
    discover_matcher_proposal,
    prioritize_discovery_groups,
)


class FakeDiscoveryJev:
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
        return BundleResult(answers, model="discovery-model", usage={}, raw={}, request_id="discovery-request")


def _rules() -> RuleSet:
    return RuleSet(
        (
            RoutingRule(
                id="newsletter",
                enabled=True,
                type=RuleType.SEMANTIC,
                destination="Newsletters",
                definition="newsletter",
            ),
            RoutingRule(
                id="receipts",
                enabled=True,
                type=RuleType.SEMANTIC,
                destination="Receipts",
                definition="receipts",
            ),
        )
    )


def _observation(
    uid: int,
    from_address: str,
    *,
    target_rule_id: str | None = "newsletter",
    classification_method: ClassificationMethod = ClassificationMethod.JEV,
    subject: str = "Monthly Newsletter",
    confidence: float | None = 0.99,
) -> DiscoveryObservation:
    message = MailMessage(
        uid=uid,
        subject=subject,
        sender=from_address,
        recipients=(),
        date="",
        body="SECRET DISCOVERY BODY MUST NOT LEAVE THE ACCUMULATOR",
        from_address=from_address,
    )
    return DiscoveryObservation(
        folder="INBOX",
        uidvalidity=7,
        uid=uid,
        target_rule_id=target_rule_id,
        classification_method=classification_method,
        semantic_confidence=confidence,
        message=message,
    )


def test_discovery_requires_repeated_jev_support() -> None:
    accumulator = DiscoveryAccumulator(_rules(), folder="INBOX")
    accumulator.observe(_observation(1, "newsletter@example.org"))

    assert accumulator.candidate_groups(min_support=2) == ()

    accumulator.observe(_observation(2, "newsletter@example.org"))
    groups = accumulator.candidate_groups(min_support=2)
    assert len(groups) == 1
    assert len(groups[0].candidates) > 1

    sender_evidence = next(
        evidence
        for group in groups
        for evidence in group.candidates
        if evidence.candidate.match.from_address == "newsletter@example.org"
    )
    assert sender_evidence.support_count == 2
    assert sender_evidence.sample_match_count == 2
    assert sender_evidence.contradiction_count == 0
    assert tuple(ref.uid for ref in sender_evidence.supporting_refs) == (1, 2)


def test_local_conflicts_drop_broad_domain_but_keep_exact_sender() -> None:
    accumulator = DiscoveryAccumulator(_rules(), folder="INBOX")
    accumulator.observe(_observation(1, "newsletter@amazon.de"))
    accumulator.observe(_observation(2, "newsletter@amazon.de"))
    accumulator.observe(
        _observation(
            3,
            "orders@amazon.de",
            target_rule_id="receipts",
            subject="Invoice",
        )
    )

    groups = accumulator.candidate_groups(min_support=2)
    evidence = tuple(item for group in groups for item in group.candidates)

    assert any(item.candidate.match.from_address == "newsletter@amazon.de" for item in evidence)
    assert not any(item.candidate.match.from_domain == "amazon.de" for item in evidence)


def test_no_match_sample_contradiction_blocks_candidate() -> None:
    accumulator = DiscoveryAccumulator(_rules(), folder="INBOX")
    accumulator.observe(_observation(1, "newsletter@example.org"))
    accumulator.observe(_observation(2, "newsletter@example.org"))
    accumulator.observe(
        _observation(
            3,
            "newsletter@example.org",
            target_rule_id=None,
            classification_method=ClassificationMethod.NONE,
            subject="Monthly Newsletter",
            confidence=None,
        )
    )

    assert accumulator.candidate_groups(min_support=2) == ()


def test_jev_discovery_returns_only_a_review_candidate_and_bounded_metadata() -> None:
    accumulator = DiscoveryAccumulator(_rules(), folder="INBOX")
    accumulator.observe(_observation(1, "newsletter@example.org"))
    accumulator.observe(_observation(2, "newsletter@example.org"))
    group = accumulator.candidate_groups(min_support=2)[0]
    selected = next(item for item in group.candidates if item.candidate.match.from_address == "newsletter@example.org")
    jev = FakeDiscoveryJev(selected.candidate.fingerprint)

    proposal = discover_matcher_proposal(
        jev,
        target_rule=_rules().rules[0],
        competing_rules=_rules().rules,
        candidates=group.candidates,
        policy=LearningPolicy(),
    )

    assert proposal.status == "review"
    assert proposal.candidate == selected.candidate
    assert proposal.support_count == 2
    assert proposal.model == "discovery-model"
    assert len(jev.calls) == 1
    decision, state = jev.calls[0]
    assert isinstance(decision, BundleDecision)
    choice = decision.questions["candidate"]
    assert isinstance(choice, ChoiceDecision)
    assert set(choice.options) == {item.candidate.fingerprint for item in group.candidates} | {NONE_CANDIDATE_ID}
    assert len(state["representative_messages"]) <= 5
    assert "SECRET DISCOVERY BODY" not in repr(state)
    assert "security_note" in state


def test_jev_discovery_none_and_threshold_rejection_do_not_propose_matchers() -> None:
    accumulator = DiscoveryAccumulator(_rules(), folder="INBOX")
    accumulator.observe(_observation(1, "newsletter@example.org"))
    accumulator.observe(_observation(2, "newsletter@example.org"))
    group = accumulator.candidate_groups(min_support=2)[0]
    target = _rules().rules[0]

    none = discover_matcher_proposal(
        FakeDiscoveryJev(NONE_CANDIDATE_ID),
        target_rule=target,
        competing_rules=(),
        candidates=group.candidates,
        policy=LearningPolicy(),
    )
    assert none.status == "none"
    assert none.candidate is None

    selected = group.candidates[0].candidate.fingerprint
    rejected = discover_matcher_proposal(
        FakeDiscoveryJev(selected, safe=0.5),
        target_rule=target,
        competing_rules=(),
        candidates=group.candidates,
        policy=LearningPolicy(),
    )
    assert rejected.status == "conflict"
    assert rejected.candidate == group.candidates[0].candidate


def test_discovery_group_budget_ranks_support_and_reports_deferrals() -> None:
    accumulator = DiscoveryAccumulator(_rules(), folder="INBOX")
    for uid in range(1, 4):
        accumulator.observe(_observation(uid, "newsletter@example.org"))
    for uid in range(4, 6):
        accumulator.observe(
            _observation(
                uid,
                "receipts@store.net",
                target_rule_id="receipts",
                subject="Invoice",
            )
        )
    groups = accumulator.candidate_groups(min_support=2)

    selected, deferred = prioritize_discovery_groups(groups, max_checks_per_run=1)

    assert len(selected) == 1
    assert selected[0].target_rule_id == "newsletter"
    assert len(deferred) == len(groups) - 1
    assert len(selected) + len(deferred) == len(groups)
