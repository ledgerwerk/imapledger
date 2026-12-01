from __future__ import annotations

import pytest
from pyjev.decisions import BundleDecision
from pyjev.results import BundleResult, NoulResult

from imapledger.message import MailMessage
from imapledger.routing_actions import RuleAction
from imapledger.routing_evaluator import SemanticRoutingEvaluator
from imapledger.routing_models import (
    ClassificationMethod,
    EvaluationState,
    MatcherOrigin,
    RoutingAction,
    RoutingRule,
    RuleEvidenceSettings,
    RuleMatcher,
    RuleSet,
    RuleType,
)
from imapledger.rule_recipes.spam import SIGNAL_NAMES
from imapledger.rules import RuleMatch


class FakeJev:
    def __init__(self, values: dict[str, object], *, failure: Exception | None = None, extra_key: bool = False):
        self.values = values
        self.failure = failure
        self.extra_key = extra_key
        self.calls: list[tuple[BundleDecision, dict[str, object]]] = []
        self.entered = 0
        self.exited = 0

    def __enter__(self):
        self.entered += 1
        return self

    def __exit__(self, exc_type, exc, traceback):
        self.exited += 1

    def evaluate(self, decision: BundleDecision, *, state: dict[str, object]) -> BundleResult:
        self.calls.append((decision, state))
        if self.failure is not None:
            raise self.failure
        answers = {
            key: NoulResult(value=self.values.get(key, 0.05), model="child-model", usage={}, raw={})
            for key in decision.questions
        }
        if self.extra_key:
            answers["unexpected"] = NoulResult(value=0.99, model="child-model", usage={}, raw={})
        return BundleResult(
            answers=answers,
            model="bundle-model",
            usage={},
            raw={},
            request_id="request-test",
        )


def _install_jev(monkeypatch: pytest.MonkeyPatch, fake: FakeJev) -> None:
    import imapledger.routing_evaluator as evaluator_module

    monkeypatch.setattr(evaluator_module, "new_decision_engine", lambda: fake)


def test_new_decision_engine_selects_typesafe_provider(monkeypatch: pytest.MonkeyPatch) -> None:
    import imapledger.jev_runtime as runtime

    calls = []

    class FakeEngine:
        def __init__(self, **kwargs):
            calls.append(kwargs)

    monkeypatch.setattr(runtime, "DecisionEngine", FakeEngine)

    runtime.new_decision_engine()
    runtime.new_decision_engine(images=True)

    assert calls == [
        {"provider": "typesafe", "images": False},
        {"provider": "typesafe", "images": True},
    ]


def _message(uid: int = 77, *, x_spam_flag: str = "") -> MailMessage:
    return MailMessage(
        uid,
        "subject",
        "sender@example.org",
        (),
        "",
        "mail body",
        from_address="sender@example.org",
        x_spam_flag=x_spam_flag,
    )


def _semantic(rule_id: str, destination: str, threshold: float = 0.9) -> RoutingRule:
    return RoutingRule(
        id=rule_id,
        enabled=True,
        type=RuleType.SEMANTIC,
        destination=destination,
        description=f"Messages belonging to {rule_id}.",
        match_at=threshold,
    )


def _spam_rule(rule_id: str = "spam", destination: str = "INBOX.Trash", **options) -> RoutingRule:
    return RoutingRule(
        id=rule_id,
        enabled=True,
        type=RuleType.RECIPE,
        recipe="spam",
        action=RuleAction.MOVE,
        destination=destination,
        options=options,
    )


def _semantic_key(rule_id: str) -> str:
    return f"semantic__{rule_id}"


def _recipe_key(rule_id: str, name: str) -> str:
    return f"recipe__{rule_id}__{name}"


def test_recipe_and_semantic_questions_share_one_bundle_and_keep_order(monkeypatch: pytest.MonkeyPatch) -> None:
    values: dict[str, object] = {name: 0.1 for name in SIGNAL_NAMES}
    values[_recipe_key("spam", "unsolicited_bulk")] = 0.99
    values[_recipe_key("spam", "action_safe")] = 0.95
    values[_semantic_key("advertising")] = 0.99
    fake = FakeJev(values)
    _install_jev(monkeypatch, fake)
    rules = RuleSet((_spam_rule(), _semantic("advertising", "INBOX.Advertising")))

    with SemanticRoutingEvaluator() as evaluator:
        plan = evaluator.plan("INBOX.Archive", _message(), rules)

    assert plan.winner_rule_id == "spam"
    assert plan.rule_results[0].state is EvaluationState.MATCH
    assert plan.destination == "INBOX.Trash"
    assert plan.model == "bundle-model"
    assert plan.request_id == "request-test"
    assert len(fake.calls) == 1
    decision, state = fake.calls[0]
    assert set(decision.questions) == {
        *(_recipe_key("spam", name) for name in SIGNAL_NAMES),
        _semantic_key("advertising"),
    }
    assert all(question.name == key for key, question in decision.questions.items())
    assert "source_folder" in state["mailbox_context"]
    assert plan.rule_results[1].confidence == 0.99


def test_recipe_question_namespace_uses_rule_id_not_recipe_id(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rule_id = "junk-detector"
    phishing_key = _recipe_key(rule_id, "phishing_or_scam")
    fake = FakeJev({phishing_key: 0.95})
    _install_jev(monkeypatch, fake)

    with SemanticRoutingEvaluator() as evaluator:
        plan = evaluator.plan("INBOX.Junk", _message(), RuleSet((_spam_rule(rule_id=rule_id),)))

    decision, _state = fake.calls[0]
    for signal_name in SIGNAL_NAMES:
        key = _recipe_key(rule_id, signal_name)
        assert key in decision.questions
        assert decision.questions[key].name == key
    assert plan.winner_rule_id == rule_id
    assert plan.rule_results[0].state is EvaluationState.MATCH


def test_first_semantic_match_wins_even_when_later_rule_also_matches(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeJev({_semantic_key("advertising"): 0.93, _semantic_key("newsletter"): 0.97})
    _install_jev(monkeypatch, fake)
    rules = RuleSet(
        (
            _semantic("advertising", "INBOX.Advertising", 0.9),
            _semantic("newsletter", "INBOX.Newsletter", 0.88),
        )
    )

    with SemanticRoutingEvaluator() as evaluator:
        plan = evaluator.plan("INBOX.Archive", _message(), rules)

    assert [item.state for item in plan.rule_results] == [EvaluationState.MATCH, EvaluationState.MATCH]
    assert plan.winner_rule_id == "advertising"
    assert plan.destination == "INBOX.Advertising"


def test_uncertain_spam_is_no_match_and_later_rules_continue(monkeypatch: pytest.MonkeyPatch) -> None:
    values: dict[str, object] = {_recipe_key("spam", name): 0.1 for name in SIGNAL_NAMES}
    values[_recipe_key("spam", "action_safe")] = 0.1
    values[_semantic_key("newsletter")] = 0.97
    fake = FakeJev(values)
    _install_jev(monkeypatch, fake)
    rules = RuleSet(
        (_spam_rule(), _semantic("newsletter", "INBOX.Newsletter")),
        evidence=RuleEvidenceSettings(trusted_provider_headers=("X-Spam-Flag",)),
    )

    with SemanticRoutingEvaluator() as evaluator:
        plan = evaluator.plan("INBOX.Archive", _message(x_spam_flag="YES"), rules)

    assert plan.rule_results[0].state is EvaluationState.NO_MATCH
    assert plan.rule_results[0].detail == "provider-marker-needs-corroboration"
    assert plan.winner_rule_id == "newsletter"
    assert plan.destination == "INBOX.Newsletter"


def test_no_match_stays_in_place_and_selected_rule_does_not_use_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeJev({})
    _install_jev(monkeypatch, fake)
    rules = RuleSet((_semantic("invoice", "INBOX.Invoice"), _semantic("newsletter", "INBOX.Newsletter")))

    with SemanticRoutingEvaluator() as evaluator:
        full_plan = evaluator.plan("INBOX.Archive", _message(), rules)
        selected_plan = evaluator.plan("INBOX.Archive", _message(), rules, rule_scope="invoice")

    assert full_plan.winner_rule_id is None
    assert full_plan.destination is None
    assert full_plan.classification_method is ClassificationMethod.JEV
    assert full_plan.action is RoutingAction.KEEP_IN_PLACE
    assert selected_plan.mode == "single-rule"
    assert selected_plan.rule_results[0].rule_id == "invoice"
    assert selected_plan.rule_results[0].state is EvaluationState.NO_MATCH
    assert selected_plan.destination is None
    assert set(fake.calls[1][0].questions) == {_semantic_key("invoice")}


def test_deterministic_header_rule_needs_no_model_request(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeJev({})
    _install_jev(monkeypatch, fake)
    rule = RoutingRule(
        "github",
        True,
        RuleType.HEADER,
        "INBOX.Development",
        match=RuleMatch(from_domain="example.org"),
    )

    with SemanticRoutingEvaluator() as evaluator:
        plan = evaluator.plan("INBOX.Archive", _message(), RuleSet((rule,)))

    assert fake.calls == []
    assert plan.winner_rule_id == "github"
    assert plan.destination == "INBOX.Development"


def test_matcher_fast_path_does_not_construct_jev(monkeypatch: pytest.MonkeyPatch) -> None:
    import imapledger.routing_evaluator as evaluator_module

    constructions = 0

    def forbidden_jev():
        nonlocal constructions
        constructions += 1
        raise AssertionError("JEV must not be constructed for a Matcher hit")

    monkeypatch.setattr(evaluator_module, "new_decision_engine", forbidden_jev)
    matcher = RuleMatcher(
        "news-sender",
        True,
        MatcherOrigin.MANUAL,
        RuleMatch(from_address="sender@example.org"),
    )
    rule = RoutingRule(
        "newsletter",
        True,
        RuleType.SEMANTIC,
        destination="INBOX.Newsletters",
        definition="Recurring newsletter mail",
        matchers=(matcher,),
    )

    with SemanticRoutingEvaluator() as evaluator:
        plan = evaluator.plan("INBOX.Archive", _message(), RuleSet((rule,)))

    assert constructions == 0
    assert plan.classification_method is ClassificationMethod.MATCHER
    assert plan.winner_matcher_id == "news-sender"
    assert plan.model is None
    assert plan.request_id is None


def test_semantic_engine_is_created_lazily_reused_and_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeJev({_semantic_key("invoice"): 0.99})
    _install_jev(monkeypatch, fake)

    with SemanticRoutingEvaluator() as evaluator:
        assert fake.entered == 0
        first = evaluator.plan("INBOX.Archive", _message(), RuleSet((_semantic("invoice", "INBOX.Invoice"),)))
        second = evaluator.plan("INBOX.Archive", _message(uid=78), RuleSet((_semantic("invoice", "INBOX.Invoice"),)))
        assert fake.entered == 1

    assert fake.exited == 1
    assert len(fake.calls) == 2
    assert first.winner_rule_id == second.winner_rule_id == "invoice"


def test_global_matcher_tier_beats_higher_priority_semantic_rule(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeJev({})
    _install_jev(monkeypatch, fake)
    matcher_rule = RoutingRule(
        "newsletter",
        True,
        RuleType.HEADER,
        destination="INBOX.Newsletters",
        action=RuleAction.MOVE,
        matchers=(
            RuleMatcher("news-sender", True, MatcherOrigin.MANUAL, RuleMatch(from_address="sender@example.org")),
        ),
    )

    with SemanticRoutingEvaluator() as evaluator:
        plan = evaluator.plan(
            "INBOX.Archive",
            _message(),
            RuleSet((_semantic("invoice", "INBOX.Invoices"), matcher_rule)),
        )

    assert fake.calls == []
    assert plan.winner_rule_id == "newsletter"
    assert [item.state for item in plan.rule_results] == [EvaluationState.SKIPPED, EvaluationState.MATCH]
    assert "skipped" in (plan.rule_results[0].detail or "")
    assert plan.rule_results[1].matcher_ids == ("news-sender",)


def test_conflicting_matchers_report_every_hit_and_first_rule_wins(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeJev({})
    _install_jev(monkeypatch, fake)
    invoice = RoutingRule(
        "invoice",
        True,
        RuleType.HEADER,
        destination="INBOX.Invoices",
        action=RuleAction.MOVE,
        matchers=(RuleMatcher("shared-domain", True, MatcherOrigin.MANUAL, RuleMatch(from_domain="example.org")),),
    )
    newsletter = RoutingRule(
        "newsletter",
        True,
        RuleType.HEADER,
        destination="INBOX.Newsletters",
        action=RuleAction.MOVE,
        matchers=(
            RuleMatcher("exact-sender", True, MatcherOrigin.MANUAL, RuleMatch(from_address="sender@example.org")),
        ),
    )

    with SemanticRoutingEvaluator() as evaluator:
        plan = evaluator.plan("INBOX.Archive", _message(), RuleSet((invoice, newsletter)))

    assert fake.calls == []
    assert plan.winner_rule_id == "invoice"
    assert plan.winner_matcher_id == "shared-domain"
    assert [result.matcher_ids for result in plan.rule_results] == [("shared-domain",), ("exact-sender",)]


def test_stale_learned_matcher_is_ignored_and_jev_fallback_runs(monkeypatch: pytest.MonkeyPatch) -> None:
    rule = _semantic("invoice", "INBOX.Invoices")
    stale = RuleMatcher(
        "learned-sender",
        True,
        MatcherOrigin.LEARNED,
        RuleMatch(from_address="sender@example.org"),
        learned_for="sha256:" + "0" * 64,
    )
    rule = RoutingRule(
        rule.id,
        rule.enabled,
        rule.type,
        destination=rule.destination,
        definition=rule.definition,
        match_at=rule.match_at,
        learning=rule.learning,
        matchers=(stale,),
    )
    fake = FakeJev({_semantic_key("invoice"): 0.99})
    _install_jev(monkeypatch, fake)

    with SemanticRoutingEvaluator() as evaluator:
        plan = evaluator.plan("INBOX.Archive", _message(), RuleSet((rule,)))

    assert len(fake.calls) == 1
    assert plan.winner_rule_id == "invoice"
    assert plan.classification_method is ClassificationMethod.JEV


def test_deterministic_recipe_match_skips_model_questions(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeJev({})
    _install_jev(monkeypatch, fake)
    rule = RoutingRule(
        "spam-fast-path",
        True,
        RuleType.RECIPE,
        destination="INBOX.Trash",
        action=RuleAction.MOVE,
        recipe="spam",
        match_any=(RuleMatch(from_address="sender@example.org"),),
    )

    with SemanticRoutingEvaluator() as evaluator:
        plan = evaluator.plan("INBOX.Archive", _message(), RuleSet((rule,)))

    assert fake.calls == []
    assert plan.winner_rule_id == "spam-fast-path"
    assert plan.rule_results[0].detail == "matched by deterministic Matcher"


def test_learned_spam_matcher_is_scoped_and_skips_jev(monkeypatch: pytest.MonkeyPatch) -> None:
    from dataclasses import replace

    fake = FakeJev({})
    _install_jev(monkeypatch, fake)
    base = RoutingRule(
        "spam",
        True,
        RuleType.RECIPE,
        destination="INBOX.Junk",
        action=RuleAction.MOVE,
        recipe="spam",
        source_folders=("INBOX",),
    )
    matcher = RuleMatcher(
        "learned-sender",
        True,
        MatcherOrigin.LEARNED,
        RuleMatch(from_address="sender@example.org"),
        learned_for=base.classification_fingerprint(),
    )
    rule = replace(base, matchers=(matcher,))

    with SemanticRoutingEvaluator() as evaluator:
        in_scope = evaluator.plan("INBOX", _message(), RuleSet((rule,)))
        out_of_scope = evaluator.plan("INBOX.Junk", _message(), RuleSet((rule,)))

    assert fake.calls == []
    assert in_scope.classification_method is ClassificationMethod.MATCHER
    assert in_scope.winner_rule_id == "spam"
    assert in_scope.winner_matcher_id == "learned-sender"
    assert out_of_scope.classification_method is ClassificationMethod.NONE
    assert out_of_scope.winner_rule_id is None


def test_recipe_revision_stales_learned_matcher_and_falls_back_to_jev(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from dataclasses import replace

    from imapledger.rule_recipes.spam import SPAM_RECIPE_SPEC, SpamRecipe

    base = _spam_rule()
    matcher = RuleMatcher(
        "learned-sender",
        True,
        MatcherOrigin.LEARNED,
        RuleMatch(from_address="sender@example.org"),
        learned_for=base.classification_fingerprint(),
    )
    rule = replace(base, matchers=(matcher,))
    monkeypatch.setattr(SpamRecipe, "spec", replace(SPAM_RECIPE_SPEC, revision="spam-v3"))
    assert matcher.is_stale(rule)
    assert rule.enabled_matchers() == ()

    fake = FakeJev({_recipe_key("spam", "phishing_or_scam"): 0.99})
    _install_jev(monkeypatch, fake)
    with SemanticRoutingEvaluator() as evaluator:
        plan = evaluator.plan("INBOX.Archive", _message(), RuleSet((rule,)))

    assert len(fake.calls) == 1
    assert plan.winner_rule_id == "spam"
    assert plan.classification_method is ClassificationMethod.JEV


def test_recipe_model_exception_produces_error_and_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_jev(monkeypatch, FakeJev({}, failure=RuntimeError("offline")))

    with SemanticRoutingEvaluator() as evaluator:
        plan = evaluator.plan("INBOX.Archive", _message(), RuleSet((_spam_rule(),)))

    assert plan.rule_results[0].state is EvaluationState.ERROR
    assert plan.rule_results[0].detail == "offline"
    assert plan.winner_rule_id is None
    assert plan.destination is None


def test_unknown_result_key_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_jev(monkeypatch, FakeJev({}, extra_key=True))

    with SemanticRoutingEvaluator() as evaluator:
        plan = evaluator.plan("INBOX.Archive", _message(), RuleSet((_semantic("invoice", "INBOX.Invoice"),)))

    assert plan.rule_results[0].state is EvaluationState.ERROR
    assert "unknown or missing" in (plan.rule_results[0].detail or "")
    assert plan.destination is None


@pytest.mark.parametrize("probability", [-0.01, 1.01, float("nan"), float("inf"), True])
def test_invalid_model_probabilities_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
    probability: object,
) -> None:
    _install_jev(monkeypatch, FakeJev({_semantic_key("invoice"): probability}))

    with SemanticRoutingEvaluator() as evaluator:
        plan = evaluator.plan("INBOX.Archive", _message(), RuleSet((_semantic("invoice", "INBOX.Invoice"),)))

    assert plan.rule_results[0].state is EvaluationState.ERROR
    assert plan.destination is None


def test_evaluator_requires_open_context_and_valid_rule_scope(monkeypatch: pytest.MonkeyPatch) -> None:
    evaluator = SemanticRoutingEvaluator()
    rules = RuleSet((_semantic("invoice", "INBOX.Invoice"),))
    with pytest.raises(RuntimeError, match="not open"):
        evaluator.plan("INBOX.Archive", _message(), rules)

    _install_jev(monkeypatch, FakeJev({}))
    with evaluator:
        with pytest.raises(ValueError, match="enabled rule not found"):
            evaluator.plan("INBOX.Archive", _message(), rules, rule_scope="unknown")


def test_deterministic_matcher_on_semantic_rule_skips_model_evaluation(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeJev({})
    _install_jev(monkeypatch, fake)
    rule = RoutingRule(
        id="invoice",
        enabled=True,
        type=RuleType.SEMANTIC,
        destination="INBOX.Trash",
        description="Invoice notices",
        match_any=(RuleMatch(from_address="sender@example.org"),),
    )

    with SemanticRoutingEvaluator() as evaluator:
        plan = evaluator.plan("INBOX.Archive", _message(), RuleSet((rule,)))

    assert fake.calls == []
    assert plan.rule_results[0].state is EvaluationState.MATCH
    assert plan.rule_results[0].detail == "matched by deterministic Matcher"
    assert plan.winner_rule_id == "invoice"
