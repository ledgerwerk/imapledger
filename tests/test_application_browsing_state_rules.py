from __future__ import annotations

from pathlib import Path

import pytest
from pyjev.decisions import BundleDecision, ChoiceDecision
from pyjev.results import BundleResult, ChoiceResult, NoulResult

from imapledger.application.rules import RuleLearningOperation, RuleMigrationOperation
from imapledger.message import MailMessage
from imapledger.routing_actions import RuleAction
from imapledger.routing_config import RoutingConfigError, write_routing_rules
from imapledger.routing_models import LearningMode, LearningPolicy, MatcherOrigin, RoutingRule, RuleType
from imapledger.routing_models import RuleSet as RoutingRuleSet
from imapledger.routing_rule_service import RoutingRuleService
from imapledger.rule_candidates import build_rule_candidates
from imapledger.rule_learning import ExistingRuleProposal
from imapledger.rules import RuleMatch


def test_rule_migration_apply_uses_preview_and_rejects_stale_file(tmp_path: Path) -> None:
    path = tmp_path / "rules.toml"
    source = (
        '[rules]\nschema = 1\n\n[[rules.rule]]\nid = "github"\n'
        'enabled = true\nsource_folders = ["Spam"]\naction = "move"\n'
        'destination = "Archive"\nmatch = { from_domain = "github.com" }\n'
    )
    path.write_text(source, encoding="utf-8")
    operation = RuleMigrationOperation(path)
    preview = operation.preview()
    assert path.read_text(encoding="utf-8") == source

    path.write_text(source + "\n# changed\n", encoding="utf-8")
    with pytest.raises(RoutingConfigError, match="changed after migration preview"):
        operation.apply(preview)

    fresh_preview = operation.preview()
    applied = operation.apply(fresh_preview)
    assert applied.applied is True
    assert applied.rules.rules[0].id == "github"
    assert "schema = 5" in path.read_text(encoding="utf-8")


def test_rule_learning_saves_only_against_unchanged_rules(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    message = MailMessage(
        uid=12,
        subject="delivery failure",
        sender="Mailer Daemon <mailer-daemon@example.net>",
        recipients=(),
        date="",
        body="not used",
        from_display_name="Mailer Daemon",
        from_address="mailer-daemon@example.net",
        reply_to="",
        sender_header="",
        return_path="",
        list_id="",
        precedence="",
        auto_submitted="",
    )
    candidate = next(item for item in build_rule_candidates(message) if item.id == "from_address_exact")
    proposal = ExistingRuleProposal(candidate, 0.96, 0.96, 0.98, "auto", "model", "request")
    monkeypatch.setattr("imapledger.application.rules.learn_existing_rule_proposal", lambda **kwargs: proposal)

    target_rule = RoutingRule(
        id="delivery-failure",
        enabled=True,
        type=RuleType.SEMANTIC,
        destination="Archive",
        description="Delivery failure notices",
    )
    path = tmp_path / "rules.toml"
    write_routing_rules(RoutingRuleSet((target_rule,)), path)
    service = RoutingRuleService(path)
    operation = RuleLearningOperation()
    preview = operation.propose(
        message,
        folder="Spam",
        target_rule_id=target_rule.id,
        existing_rules=service.load(),
    )
    assert preview.proposed_matcher == candidate.match
    assert preview.status == "auto"

    second_rule = RoutingRule(
        id="other",
        enabled=True,
        type=RuleType.HEADER,
        destination="Archive",
        match=RuleMatch(subject="urgent"),
        source_folders=("Spam",),
    )
    service.add(second_rule)
    with pytest.raises(RoutingConfigError, match="rules changed after proposal"):
        operation.save(preview, service)
    assert service.load().rules == (target_rule, second_rule)


def test_rule_learning_appends_matcher_to_existing_semantic_rule(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    message = MailMessage(
        uid=12,
        subject="delivery failure",
        sender="Mailer Daemon <mailer-daemon@example.net>",
        recipients=(),
        date="",
        body="",
        from_address="mailer-daemon@example.net",
    )
    candidate = next(item for item in build_rule_candidates(message) if item.id == "from_address_exact")
    proposal = ExistingRuleProposal(candidate, 0.96, 0.96, 0.98, "auto")
    monkeypatch.setattr("imapledger.application.rules.learn_existing_rule_proposal", lambda **kwargs: proposal)
    target = RoutingRule(
        id="delivery-failure",
        enabled=True,
        type=RuleType.SEMANTIC,
        destination="Archive",
        description="Delivery failure notices",
        match_any=(RuleMatch(list_id="bounces.example.net"),),
    )
    path = tmp_path / "rules.toml"
    write_routing_rules(RoutingRuleSet((target,)), path)
    service = RoutingRuleService(path)
    operation = RuleLearningOperation()
    preview = operation.propose(
        message,
        folder="Spam",
        target_rule_id=target.id,
        existing_rules=service.load(),
    )

    result = operation.save(preview, service)

    saved_rule = service.load().rules[0]
    assert result.changed_rule_id == target.id
    assert saved_rule.type is RuleType.SEMANTIC
    assert saved_rule.description == target.description
    assert saved_rule.match_any == (target.match_any[0], candidate.match)


def test_rule_learning_preview_reports_higher_priority_matcher_conflict(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    message = MailMessage(
        uid=12,
        subject="delivery failure",
        sender="Mailer Daemon <mailer-daemon@example.net>",
        recipients=(),
        date="",
        body="",
        from_address="mailer-daemon@example.net",
    )
    candidate = next(item for item in build_rule_candidates(message) if item.id == "from_address_exact")
    proposal = ExistingRuleProposal(candidate, 0.96, 0.96, 0.98, "auto")
    monkeypatch.setattr("imapledger.application.rules.learn_existing_rule_proposal", lambda **kwargs: proposal)
    earlier = RoutingRule(
        id="mailer-daemon",
        enabled=True,
        type=RuleType.HEADER,
        destination="Archive",
        match=candidate.match,
        source_folders=("Spam",),
    )
    target = RoutingRule(
        id="delivery-failure",
        enabled=True,
        type=RuleType.SEMANTIC,
        destination="Archive",
        description="Delivery failure notices",
    )
    rules = RoutingRuleSet((earlier, target))
    path = tmp_path / "rules.toml"
    write_routing_rules(rules, path)
    service = RoutingRuleService(path)
    operation = RuleLearningOperation()
    preview = operation.propose(
        message,
        folder="Spam",
        target_rule_id=target.id,
        existing_rules=service.load(),
    )

    assert preview.status == "conflict"
    assert preview.conflict_rule_id == earlier.id
    with pytest.raises(RoutingConfigError, match="higher-priority rule mailer-daemon"):
        operation.save(preview, service)
    assert service.load() == rules


def test_spam_id_is_an_ordinary_removable_rule(tmp_path: Path) -> None:

    spam = RoutingRule(
        id="spam",
        enabled=True,
        type=RuleType.SEMANTIC,
        action=RuleAction.KEEP,
        description="Messages about canned meat",
    )
    path = tmp_path / "rules.toml"
    write_routing_rules(RoutingRuleSet((spam,)), path)
    service = RoutingRuleService(path)

    result = service.remove("spam")

    assert result.rules.rules == ()
    assert service.load().rules == ()


def test_rule_learning_review_requires_explicit_acceptance(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    message = MailMessage(
        uid=13,
        subject="delivery failure",
        sender="Mailer Daemon <mailer-daemon@example.net>",
        recipients=(),
        date="",
        body="",
        from_address="mailer-daemon@example.net",
    )
    candidate = next(item for item in build_rule_candidates(message) if item.id == "from_address_exact")
    proposal = ExistingRuleProposal(candidate, 0.88, 0.92, 0.80, "review", "model", "request")
    monkeypatch.setattr("imapledger.application.rules.learn_existing_rule_proposal", lambda **kwargs: proposal)
    target = RoutingRule(
        "delivery-failure",
        True,
        RuleType.SEMANTIC,
        action=RuleAction.MOVE,
        destination="Archive",
        description="Delivery failure notices",
    )
    path = tmp_path / "rules.toml"
    write_routing_rules(RoutingRuleSet((target,)), path)
    service = RoutingRuleService(path)
    operation = RuleLearningOperation()
    preview = operation.propose(
        message,
        folder="INBOX.Junk",
        target_rule_id=target.id,
        existing_rules=service.load(),
    )

    assert preview.status == "review"
    with pytest.raises(RoutingConfigError, match="explicit human acceptance"):
        operation.save(preview, service)
    result = operation.save(preview, service, accept_review=True)
    assert result.changed_rule_id == target.id
    assert service.load().rules[0].match_any == (candidate.match,)


def test_spam_recipe_can_be_taught_by_example_outside_its_source_scope(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    message = MailMessage(
        uid=43930,
        subject="Firmware release",
        sender="Ledger <support@example.org>",
        recipients=(),
        date="",
        body="",
        from_address="support@example.org",
    )
    candidate = next(item for item in build_rule_candidates(message) if item.id == "from_address_exact")
    proposal = ExistingRuleProposal(candidate, 0.96, 0.96, 0.98, "auto")
    monkeypatch.setattr("imapledger.application.rules.learn_existing_rule_proposal", lambda **kwargs: proposal)
    spam = RoutingRule(
        "spam",
        True,
        RuleType.RECIPE,
        action=RuleAction.MOVE,
        destination="INBOX.Junk",
        recipe="spam",
        source_folders=("INBOX",),
        learning=LearningMode.OFF,
    )
    path = tmp_path / "rules.toml"
    write_routing_rules(RoutingRuleSet((spam,)), path)
    service = RoutingRuleService(path)
    operation = RuleLearningOperation()

    preview = operation.propose(
        message,
        folder="INBOX.Junk",
        target_rule_id="spam",
        existing_rules=service.load(),
    )
    assert preview.status == "auto"
    assert preview.target_rule_context["kind"] == "recipe"
    assert preview.target_rule_context["recipe"] == "spam"
    assert preview.target_rule_context["title"] == "Spam / scam"

    result = operation.save(preview, service)
    saved = service.load().rules[0]
    assert result.changed_rule_id == "spam"
    assert saved.source_folders == ("INBOX",)
    assert saved.matchers[0].origin is MatcherOrigin.LEARNED
    assert saved.matchers[0].match == candidate.match


def test_manual_learning_checks_competitors_in_target_future_scope(tmp_path: Path) -> None:
    message = MailMessage(
        uid=43931,
        subject="Firmware release",
        sender="Ledger <support@example.org>",
        recipients=(),
        date="",
        body="",
        from_address="support@example.org",
    )
    spam = RoutingRule(
        "spam",
        True,
        RuleType.RECIPE,
        action=RuleAction.MOVE,
        destination="INBOX.Junk",
        recipe="spam",
        learning=LearningMode.OFF,
    )
    finance = RoutingRule(
        "finance",
        True,
        RuleType.SEMANTIC,
        action=RuleAction.KEEP,
        definition="Finance messages",
        source_folders=("INBOX.Finance",),
    )
    rules = RoutingRuleSet(
        (spam, finance),
        learning_policy=LearningPolicy(min_exclusive_probability=0.95),
    )

    class FakeJev:
        def __init__(self) -> None:
            self.state: dict[str, object] | None = None

        def __enter__(self) -> FakeJev:
            return self

        def __exit__(self, *_: object) -> None:
            return None

        def evaluate(self, decision: BundleDecision, *, state: dict[str, object]) -> BundleResult:
            self.state = state
            choice = decision.questions["candidate"]
            assert isinstance(choice, ChoiceDecision)
            probabilities = {option: 0.0 for option in choice.options}
            probabilities["from_address_exact"] = 0.99
            answers = {
                "semantic_fit": NoulResult(value=0.99, model="fit", usage={}, raw={}),
                "candidate": ChoiceResult(
                    value="from_address_exact",
                    confidence=0.99,
                    probabilities=probabilities,
                    model="candidate",
                    usage={},
                    raw={},
                ),
                "safe_to_generalize": NoulResult(value=0.99, model="safety", usage={}, raw={}),
                "exclusive_to_target": NoulResult(value=0.50, model="exclusive", usage={}, raw={}),
            }
            return BundleResult(answers, model="bundle", usage={}, raw={}, request_id="request")

    jev = FakeJev()
    preview = RuleLearningOperation().propose(
        message,
        folder="INBOX.Junk",
        target_rule_id="spam",
        existing_rules=rules,
        jev_factory=lambda: jev,
    )

    assert preview.status == "review"
    assert preview.exclusive_probability == 0.50
    assert jev.state is not None
    assert [rule["id"] for rule in jev.state["competing_rules"]] == ["finance"]
