from __future__ import annotations

from dataclasses import replace
from pathlib import Path

from imapledger.application.rules import LearningHistoryOperation, MatcherManagementOperation
from imapledger.learning_store import LearningStore
from imapledger.routing_actions import RuleAction
from imapledger.routing_config import write_routing_rules
from imapledger.routing_models import MatcherOrigin, RoutingRule, RuleMatcher, RuleSet, RuleType
from imapledger.routing_rule_service import RoutingRuleService
from imapledger.rules import RuleMatch


def test_matcher_management_lists_mutates_revalidates_and_suppresses(tmp_path: Path) -> None:
    rules_path = tmp_path / "rules.toml"
    learning_path = tmp_path / "learning.sqlite3"
    rule = RoutingRule(
        id="newsletter",
        enabled=True,
        type=RuleType.SEMANTIC,
        action=RuleAction.KEEP,
        description="Newsletter messages",
    )
    learned = RuleMatcher(
        "learned-sender",
        True,
        MatcherOrigin.LEARNED,
        RuleMatch(from_address="news@example.org"),
        learned_for=rule.classification_fingerprint(),
    )
    write_routing_rules(RuleSet((replace(rule, matchers=(learned,)),)), rules_path)
    service = RoutingRuleService(rules_path)
    operation = MatcherManagementOperation(service, account_key="acct", learning_path=learning_path)

    assert operation.list("newsletter")[0].state == "enabled"
    changed = operation.set_enabled("newsletter", learned.id, False)
    assert changed.rules.rules[0].matchers[0].enabled is False
    changed = operation.set_enabled("newsletter", learned.id, True)
    assert changed.rules.rules[0].matchers[0].enabled is True

    changed_rule = replace(
        changed.rules.rules[0],
        description="Updated newsletter definition",
        definition="Updated newsletter definition",
    )
    write_routing_rules(replace(changed.rules, rules=(changed_rule,)), rules_path)
    assert operation.list("newsletter")[0].state == "stale"
    revalidated = operation.revalidate("newsletter", learned.id)
    assert operation.list("newsletter")[0].state == "enabled"
    assert revalidated.rules.rules[0].matchers[0].learned_for == changed_rule.classification_fingerprint()

    removed = operation.remove("newsletter", learned.id, suppress=True)
    assert removed.rules.rules[0].matchers == ()
    store = LearningStore(learning_path)
    rows = store.history(account_key="acct", rule_id="newsletter")
    assert len(rows) == 1
    assert rows[0].decision == "suppressed"
    assert rows[0].candidate == {"from_address": "news@example.org"}

    history = LearningHistoryOperation("acct", learning_store=store)
    cleared = history.clear_suppression(
        rule_id="newsletter",
        classification_fingerprint=changed_rule.classification_fingerprint(),
        candidate_fingerprint=rows[0].candidate_fingerprint,
    )
    assert cleared is True
    assert history.history("newsletter") == ()


def test_manual_matcher_condition_edits_remain_manual(tmp_path: Path) -> None:
    path = tmp_path / "rules.toml"
    rule = RoutingRule(
        id="updates",
        enabled=True,
        type=RuleType.SEMANTIC,
        action=RuleAction.KEEP,
        description="Product updates",
    )
    write_routing_rules(RuleSet((rule,)), path)
    operation = MatcherManagementOperation(RoutingRuleService(path))
    operation.add("updates", "sender", RuleMatch(from_address="updates@example.org"))

    changed = operation.update(
        "updates",
        "sender",
        "sender",
        RuleMatch(from_address="changed@example.org"),
        enabled=True,
    )
    matcher = changed.rules.rules[0].matchers[0]
    assert matcher.origin is MatcherOrigin.MANUAL
    assert matcher.learned_for is None
    assert matcher.match.from_address == "changed@example.org"
