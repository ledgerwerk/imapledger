from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from pathlib import Path

import pytest

from postlatch.application.rules import MatcherDiscoveryReviewOperation
from postlatch.learning_store import LearningStore
from postlatch.routing_actions import RuleAction
from postlatch.routing_config import RoutingConfigError, write_routing_rules
from postlatch.routing_models import LearningMode, MatcherOrigin, RoutingRule, RuleMatcher, RuleSet, RuleType
from postlatch.routing_rule_service import RoutingRuleService
from postlatch.rules import RuleMatch


def _target(*, action: RuleAction = RuleAction.KEEP, definition: str = "newsletters") -> RoutingRule:
    return RoutingRule(
        id="newsletter",
        enabled=True,
        type=RuleType.SEMANTIC,
        action=action,
        description=definition,
        definition=definition,
        learning=LearningMode.AUTO,
    )


def _candidate() -> RuleMatch:
    return RuleMatch(from_address="newsletter@example.org")


def _candidate_fingerprint(candidate: RuleMatch) -> str:
    encoded = json.dumps(candidate.as_dict(), sort_keys=True, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _record_suggestion(store: LearningStore, target: RoutingRule) -> str:
    candidate = _candidate()
    record = store.record_discovery_suggestion(
        account_key="account-a",
        rule_id=target.id,
        target_action=target.action.value,
        classification_fingerprint=target.classification_fingerprint(),
        candidate_fingerprint=_candidate_fingerprint(candidate),
        candidate=candidate.as_dict(),
        support_count=2,
        sample_match_count=2,
        candidate_confidence=0.98,
        safe_probability=0.99,
        exclusive_probability=0.99,
        evidence=(
            {
                "source_folder": "INBOX",
                "uidvalidity": 7,
                "uid": 11,
                "jev_rule_id": target.id,
                "semantic_confidence": 0.99,
                "from_address": "newsletter@example.org",
                "subject": "Monthly Newsletter",
            },
        ),
    )
    return record.proposal_id


def _operation(path: Path, store: LearningStore) -> MatcherDiscoveryReviewOperation:
    return MatcherDiscoveryReviewOperation(
        RoutingRuleService(path),
        account_key="account-a",
        learning_store=store,
    )


def test_accepting_discovery_suggestion_writes_current_learned_matcher(tmp_path: Path) -> None:
    rules_path = tmp_path / "rules.toml"
    write_routing_rules(RuleSet((_target(),)), rules_path)
    original_rules = rules_path.read_bytes()
    store = LearningStore(tmp_path / "learning.sqlite3")
    proposal_id = _record_suggestion(store, _target())
    operation = _operation(rules_path, store)

    result = operation.accept(proposal_id)

    assert rules_path.read_bytes() != original_rules
    matcher = result.rules.rules[0].matchers[0]
    assert matcher.match == _candidate()
    assert matcher.origin is MatcherOrigin.LEARNED
    assert matcher.learned_for == result.rules.rules[0].classification_fingerprint(result.rules.default_match_at)
    assert operation.get(proposal_id).status == "accepted"
    cached = store.get(
        account_key="account-a",
        rule_id="newsletter",
        classification_fingerprint=_target().classification_fingerprint(),
        candidate_fingerprint=_candidate_fingerprint(_candidate()),
    )
    assert cached is not None and cached.decision == "accepted"


def test_rejecting_discovery_suggestion_suppresses_and_can_be_cleared(tmp_path: Path) -> None:
    rules_path = tmp_path / "rules.toml"
    write_routing_rules(RuleSet((_target(),)), rules_path)
    original_rules = rules_path.read_bytes()
    store = LearningStore(tmp_path / "learning.sqlite3")
    proposal_id = _record_suggestion(store, _target())
    operation = _operation(rules_path, store)

    rejected = operation.reject(proposal_id)

    assert rejected.status == "suppressed"
    assert rules_path.read_bytes() == original_rules
    cached = store.get(
        account_key="account-a",
        rule_id="newsletter",
        classification_fingerprint=_target().classification_fingerprint(),
        candidate_fingerprint=_candidate_fingerprint(_candidate()),
    )
    assert cached is not None and cached.decision == "suppressed"
    assert operation.clear_suppression(proposal_id)
    assert operation.get(proposal_id).status == "review"
    assert (
        store.get(
            account_key="account-a",
            rule_id="newsletter",
            classification_fingerprint=_target().classification_fingerprint(),
            candidate_fingerprint=_candidate_fingerprint(_candidate()),
        )
        is None
    )


def test_changed_target_definition_or_action_stales_without_writing_rules(tmp_path: Path) -> None:
    for suffix, changed, expected_error in (
        ("definition", _target(definition="updated newsletters"), "definition changed"),
        ("action", replace(_target(), action=RuleAction.MOVE, destination="Newsletters"), "action changed"),
    ):
        rules_path = tmp_path / f"{suffix}.toml"
        write_routing_rules(RuleSet((_target(),)), rules_path)
        store = LearningStore(tmp_path / f"{suffix}.sqlite3")
        proposal_id = _record_suggestion(store, _target())
        write_routing_rules(RuleSet((changed,)), rules_path)
        before_acceptance = rules_path.read_bytes()
        operation = _operation(rules_path, store)

        with pytest.raises(RoutingConfigError, match=expected_error):
            operation.accept(proposal_id)

        assert rules_path.read_bytes() == before_acceptance
        assert operation.get(proposal_id).status == "stale"
        assert operation.service.load().rules[0].matchers == ()


def test_priority_conflict_and_duplicate_matcher_stale_without_writing(tmp_path: Path) -> None:
    candidate = _candidate()
    for suffix, rules in (
        (
            "priority",
            RuleSet(
                (
                    RoutingRule(
                        id="priority",
                        enabled=True,
                        type=RuleType.HEADER,
                        action=RuleAction.KEEP,
                        match_any=(candidate,),
                    ),
                    _target(),
                )
            ),
        ),
        (
            "duplicate",
            RuleSet((_target(),)),
        ),
    ):
        rules_path = tmp_path / f"{suffix}.toml"
        initial = rules
        if suffix == "duplicate":
            initial = RuleSet(
                (
                    replace(
                        _target(),
                        matchers=(RuleMatcher("manual-news", True, MatcherOrigin.MANUAL, candidate),),
                    ),
                )
            )
        write_routing_rules(initial, rules_path)
        store = LearningStore(tmp_path / f"{suffix}.sqlite3")
        proposal_id = _record_suggestion(store, _target())
        before_acceptance = rules_path.read_bytes()
        operation = _operation(rules_path, store)

        with pytest.raises(RoutingConfigError, match="conflicts|already configured"):
            operation.accept(proposal_id)

        assert rules_path.read_bytes() == before_acceptance
        assert operation.get(proposal_id).status == "stale"
