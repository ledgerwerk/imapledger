from __future__ import annotations

from pathlib import Path

import pytest

from postlatch.routing_actions import RuleAction
from postlatch.routing_config import (
    RULE_SCHEMA,
    RoutingConfigError,
    load_routing_rules,
    migrate_legacy_rules,
    render_routing_rules,
    rules_content_fingerprint,
    rules_fingerprint,
    write_routing_rules,
)
from postlatch.routing_models import (
    LearningMode,
    LearningPolicy,
    MatcherOrigin,
    RoutingModelError,
    RoutingRule,
    RuleEvidenceSettings,
    RuleMatcher,
    RuleSet,
    RuleType,
    rule_supports_learning,
)
from postlatch.rules import RuleMatch


def _semantic(
    rule_id: str,
    destination: str | None,
    *,
    action: RuleAction = RuleAction.MOVE,
    match_at: float = 0.9,
    match_any: tuple[RuleMatch, ...] = (),
) -> RoutingRule:
    return RoutingRule(
        id=rule_id,
        enabled=True,
        type=RuleType.SEMANTIC,
        action=action,
        destination=destination,
        description=f"Category {rule_id}\nfor retained mail.",
        match_at=match_at,
        match_any=match_any,
    )


def test_schema_four_rules_round_trip_with_evidence_recipes_actions_and_order(tmp_path: Path) -> None:
    rules = RuleSet(
        (
            RoutingRule(
                id="spam",
                enabled=True,
                type=RuleType.RECIPE,
                recipe="spam",
                action=RuleAction.MOVE,
                destination="INBOX.Trash",
                options={"phishing_match_at": 0.9, "action_safe_at": 0.85},
            ),
            _semantic(
                "newsletter",
                "INBOX.Newsletter",
                match_at=0.88,
                match_any=(RuleMatch(list_id="weekly.example.com"), RuleMatch(from_address="news@example.org")),
            ),
            RoutingRule(
                id="github",
                enabled=True,
                type=RuleType.HEADER,
                action=RuleAction.KEEP,
                match_any=(RuleMatch(from_domain="github.com"),),
            ),
        ),
        default_match_at=0.91,
        evidence=RuleEvidenceSettings(("mx.example.org",), ("X-Spam-Flag",)),
    )
    path = tmp_path / "rules.toml"

    write_routing_rules(rules, path)

    assert load_routing_rules(path) == rules
    assert [rule.id for rule in load_routing_rules(path).rules] == ["spam", "newsletter", "github"]
    serialized = path.read_text(encoding="utf-8")
    assert f"schema = {RULE_SCHEMA}" in serialized
    assert 'action = "move"' in serialized
    assert 'action = "keep"' in serialized
    assert "[rules.evidence]" in serialized
    assert "[[rules.rule.matcher]]" in serialized
    assert 'id = "migrated-001"' in serialized
    assert 'origin = "migrated"' in serialized
    assert 'list_id = "weekly.example.com"' in serialized


def test_multiline_semantic_description_round_trips_through_rules_toml(
    tmp_path: Path, advertising_description: str
) -> None:
    rule = RoutingRule(
        id="advertising",
        enabled=True,
        type=RuleType.SEMANTIC,
        action=RuleAction.KEEP,
        description=advertising_description,
        match_at=0.9,
    )
    rules = RuleSet((rule,))
    path = tmp_path / "rules.toml"

    write_routing_rules(rules, path)
    loaded = load_routing_rules(path)

    assert loaded.rules[0].description == advertising_description
    assert loaded == rules


def test_semantic_spam_id_is_not_special_and_empty_rules_are_safe(tmp_path: Path) -> None:
    path = tmp_path / "rules.toml"
    path.write_text(
        '[rules]\nschema = 5\n\n[[rules.rule]]\nid = "spam"\n'
        'definition = "Spam the canned meat"\ndestination = "INBOX.Food"\n',
        encoding="utf-8",
    )

    rules = load_routing_rules(path)

    assert rules.rules[0].id == "spam"
    assert rules.rules[0].type is RuleType.SEMANTIC
    assert rules.rules[0].action is RuleAction.MOVE
    assert load_routing_rules(tmp_path / "missing.toml") == RuleSet()


def test_move_destination_shorthand_is_inferred_and_rendered_explicitly() -> None:
    rules = load_routing_rules_from_text(
        '[rules]\nschema = 5\n\n[[rules.rule]]\nid = "newsletter"\n'
        'definition = "newsletter"\ndestination = "INBOX.Newsletter"\n'
    )

    assert rules.rules[0].action is RuleAction.MOVE
    assert 'action = "move"' in render_routing_rules(rules)


@pytest.mark.parametrize(
    ("rule_text", "error"),
    [
        ('id = "x"\naction = "keep"', "requires at least one Matcher"),
        (
            'id = "x"\naction = "move"\ndestination = "INBOX.X"\ndefinition = "x"\nmatch_at = 1.1',
            "between 0 and 1",
        ),
        ('id = "x"\ndefinition = "x"', "requires an action or destination"),
        (
            'id = "x"\naction = "keep"\ndestination = "X"\ndefinition = "x"',
            "must not have a destination",
        ),
        (
            'id = "x"\naction = "delete"\ndestination = "X"\ndefinition = "x"',
            "must not have a destination",
        ),
        ('id = "x"\naction = "move"\ndefinition = "x"', "requires a non-empty destination"),
        (
            'id = "x"\naction = "delete"\nlearning = "auto"\ndefinition = "x"',
            "DELETE rules must have Matcher learning off",
        ),
    ],
)
def test_schema_five_validation_rejects_invalid_rules(tmp_path: Path, rule_text: str, error: str) -> None:
    path = tmp_path / "rules.toml"
    path.write_text(f"[rules]\nschema = 5\n\n[[rules.rule]]\n{rule_text}\n", encoding="utf-8")

    with pytest.raises(RoutingConfigError, match=error):
        load_routing_rules(path)


def load_routing_rules_from_text(text: str) -> RuleSet:
    import tomllib

    from postlatch.routing_config import _parse_routing_rule

    payload = tomllib.loads(text)
    table = payload["rules"]
    return RuleSet(tuple(_parse_routing_rule(value, index) for index, value in enumerate(table.get("rule", []), 1)))


def test_recipe_learning_modes_are_supported_with_conservative_config_defaults() -> None:
    legacy = load_routing_rules_from_text(
        '[rules]\nschema = 5\n\n[[rules.rule]]\nid = "spam"\nrecipe = "spam"\naction = "keep"\n'
    ).rules[0]
    review = load_routing_rules_from_text(
        '[rules]\nschema = 5\n\n[[rules.rule]]\nid = "spam"\nrecipe = "spam"\naction = "keep"\nlearning = "review"\n'
    ).rules[0]
    auto = load_routing_rules_from_text(
        '[rules]\nschema = 5\n\n[[rules.rule]]\nid = "spam"\nrecipe = "spam"\naction = "keep"\nlearning = "auto"\n'
    ).rules[0]
    newly_created = RoutingRule("spam-new", True, RuleType.RECIPE, action=RuleAction.KEEP, recipe="spam")
    header = RoutingRule(
        "header",
        True,
        RuleType.HEADER,
        action=RuleAction.KEEP,
        match=RuleMatch(subject="header"),
    )

    assert legacy.learning is LearningMode.OFF
    assert review.learning is LearningMode.REVIEW
    assert auto.learning is LearningMode.AUTO
    assert newly_created.learning is LearningMode.REVIEW
    assert rule_supports_learning(review)
    assert not rule_supports_learning(header)
    with pytest.raises(RoutingModelError, match="JEV fallback"):
        RoutingRule(
            "header-review",
            True,
            RuleType.HEADER,
            action=RuleAction.KEEP,
            match=RuleMatch(subject="header"),
            learning=LearningMode.REVIEW,
        )
    with pytest.raises(RoutingConfigError, match="DELETE rules must have Matcher learning off"):
        load_routing_rules_from_text(
            '[rules]\nschema = 5\n\n[[rules.rule]]\nid = "spam"\nrecipe = "spam"\n'
            'action = "delete"\nlearning = "auto"\n'
        )


def test_delete_rules_default_learning_off_in_config() -> None:
    rules = load_routing_rules_from_text(
        '[rules]\nschema = 5\n\n[[rules.rule]]\nid = "semantic-delete"\n'
        'definition = "Spam"\naction = "delete"\n'
        '[[rules.rule]]\nid = "recipe-delete"\nrecipe = "spam"\naction = "delete"\n'
    )

    assert [rule.learning for rule in rules.rules] == [LearningMode.OFF, LearningMode.OFF]


@pytest.mark.parametrize(
    ("rule_type", "definition", "recipe"),
    [
        (RuleType.SEMANTIC, "Spam", None),
        (RuleType.RECIPE, None, "spam"),
    ],
)
def test_delete_rules_default_learning_off_in_model(
    rule_type: RuleType,
    definition: str | None,
    recipe: str | None,
) -> None:
    rule = RoutingRule(
        "delete-rule",
        True,
        rule_type,
        action=RuleAction.DELETE,
        definition=definition,
        recipe=recipe,
    )

    assert rule.learning is LearningMode.OFF
    assert not rule_supports_learning(rule)


@pytest.mark.parametrize("learning", [LearningMode.REVIEW, LearningMode.AUTO])
@pytest.mark.parametrize(
    ("rule_type", "definition", "recipe"),
    [
        (RuleType.SEMANTIC, "Spam", None),
        (RuleType.RECIPE, None, "spam"),
    ],
)
def test_delete_rules_reject_explicit_learning_modes(
    rule_type: RuleType,
    definition: str | None,
    recipe: str | None,
    learning: LearningMode,
) -> None:
    with pytest.raises(RoutingModelError, match="DELETE rules must have Matcher learning off"):
        RoutingRule(
            "delete-rule",
            True,
            rule_type,
            action=RuleAction.DELETE,
            definition=definition,
            recipe=recipe,
            learning=learning,
        )


@pytest.mark.parametrize("mode", ["review", "auto"])
@pytest.mark.parametrize("classifier", ["semantic", "recipe"])
def test_delete_config_rejects_explicit_learning_modes(mode: str, classifier: str) -> None:
    classifier_field = 'definition = "Spam"' if classifier == "semantic" else 'recipe = "spam"'
    text = (
        '[rules]\nschema = 5\n\n[[rules.rule]]\nid = "delete-rule"\n'
        f'{classifier_field}\naction = "delete"\nlearning = "{mode}"\n'
    )

    with pytest.raises(RoutingConfigError, match="DELETE rules must have Matcher learning off"):
        load_routing_rules_from_text(text)


@pytest.mark.parametrize("action", [RuleAction.KEEP, RuleAction.MOVE])
@pytest.mark.parametrize("learning", [LearningMode.REVIEW, LearningMode.AUTO])
def test_recipe_learning_modes_remain_valid_for_non_delete_actions(
    action: RuleAction,
    learning: LearningMode,
) -> None:
    rule = RoutingRule(
        "spam-rule",
        True,
        RuleType.RECIPE,
        action=action,
        destination="INBOX.Junk" if action is RuleAction.MOVE else None,
        recipe="spam",
        learning=learning,
    )

    assert rule.learning is learning


def test_recipe_config_rejects_unsupported_options(tmp_path: Path) -> None:
    path = tmp_path / "rules.toml"
    path.write_text(
        '[rules]\nschema = 5\n\n[[rules.rule]]\nid = "spam"\nrecipe = "spam"\n'
        'action = "keep"\noptions = { delete_safe_at = 0.88 }\n',
        encoding="utf-8",
    )

    with pytest.raises(RoutingConfigError, match="unknown Spam recipe option"):
        load_routing_rules(path)


def test_duplicate_rule_ids_are_rejected(tmp_path: Path) -> None:
    path = tmp_path / "rules.toml"
    path.write_text(
        '[rules]\nschema = 5\n\n[[rules.rule]]\nid = "same"\naction = "keep"\n'
        '[[rules.rule.matcher]]\nid = "one"\nenabled = true\norigin = "manual"\nfrom_domain = "one.example"\n'
        '\n[[rules.rule]]\nid = "same"\naction = "keep"\n'
        '[[rules.rule.matcher]]\nid = "two"\nenabled = true\norigin = "manual"\nfrom_domain = "two.example"\n',
        encoding="utf-8",
    )
    with pytest.raises(RoutingConfigError, match="duplicate rule id"):
        load_routing_rules(path)


def test_matcher_ids_conditions_and_learned_staleness_are_enforced() -> None:
    from dataclasses import replace

    rule = RoutingRule(
        "newsletter",
        True,
        RuleType.SEMANTIC,
        action=RuleAction.KEEP,
        definition="Recurring newsletter mail",
        learning=LearningMode.AUTO,
    )
    learned = RuleMatcher(
        "learned-12345678",
        True,
        MatcherOrigin.LEARNED,
        RuleMatch(from_address="news@example.org"),
        learned_for=rule.classification_fingerprint(),
    )
    rule = replace(rule, matchers=(learned,))

    assert not learned.is_stale(rule)
    changed = replace(rule, definition="Editorial newsletters only", description="Editorial newsletters only")
    assert learned.is_stale(changed)
    delete_rule = replace(rule, action=RuleAction.DELETE, destination=None, learning=LearningMode.OFF)
    assert learned.is_stale(delete_rule)
    manual = RuleMatcher("manual-news", True, MatcherOrigin.MANUAL, learned.match)
    assert not manual.is_stale(changed)


def test_duplicate_matcher_conditions_across_rules_are_rejected() -> None:
    condition = RuleMatch(from_address="same@example.org")
    first = RoutingRule(
        "first",
        True,
        RuleType.HEADER,
        action=RuleAction.KEEP,
        matchers=(RuleMatcher("first-match", True, MatcherOrigin.MANUAL, condition),),
    )
    second = RoutingRule(
        "second",
        True,
        RuleType.HEADER,
        action=RuleAction.KEEP,
        matchers=(RuleMatcher("second-match", True, MatcherOrigin.MANUAL, condition),),
    )

    with pytest.raises(RoutingModelError, match="duplicate matcher condition across rules"):
        RuleSet((first, second))


def test_fingerprint_tracks_rule_behavior_and_shared_evidence() -> None:
    first = RuleSet(
        (_semantic("newsletter", "INBOX.Newsletter"),),
        evidence=RuleEvidenceSettings(("mx.example.org",), ("X-Spam-Flag",)),
    )
    same = RuleSet(
        (_semantic("newsletter", "INBOX.Newsletter"),),
        evidence=RuleEvidenceSettings(("mx.example.org",), ("X-Spam-Flag",)),
    )
    assert rules_fingerprint(first) == rules_fingerprint(same)
    assert rules_fingerprint(first) != rules_fingerprint(
        RuleSet((_semantic("newsletter", "INBOX.Archive"),), evidence=first.evidence)
    )
    assert rules_fingerprint(first) != rules_fingerprint(
        RuleSet(first.rules, evidence=RuleEvidenceSettings(("other.example",), ("X-Spam-Flag",)))
    )
    assert rules_fingerprint(first) != rules_fingerprint(
        RuleSet(
            (
                RoutingRule(
                    "junk",
                    True,
                    RuleType.RECIPE,
                    action=RuleAction.KEEP,
                    recipe="spam",
                    options={"legitimate_veto_at": 0.8},
                ),
            )
        )
    )


def test_recipe_fingerprint_tracks_recipe_revision(monkeypatch: pytest.MonkeyPatch) -> None:
    from dataclasses import replace

    from postlatch.rule_recipes.spam import SPAM_RECIPE_SPEC, SpamRecipe

    rule = RoutingRule(
        "spam-detector",
        True,
        RuleType.RECIPE,
        action=RuleAction.KEEP,
        recipe="spam",
    )
    rules = RuleSet((rule,))
    original = rules_fingerprint(rules)
    monkeypatch.setattr(SpamRecipe, "spec", replace(SPAM_RECIPE_SPEC, revision="spam-v3"))

    assert rules_fingerprint(rules) != original


def test_content_fingerprint_tracks_disabled_rules_and_reordering() -> None:
    disabled = RoutingRule("later", False, RuleType.RECIPE, action=RuleAction.KEEP, recipe="spam")
    first = RuleSet((_semantic("newsletter", "INBOX.Newsletter"), disabled))
    reordered = RuleSet((disabled, _semantic("newsletter", "INBOX.Newsletter")))

    assert rules_content_fingerprint(first) != rules_content_fingerprint(reordered)


def test_move_destinations_and_config_store_protection_ignore_keep_delete() -> None:
    keep = RoutingRule(
        "keep",
        True,
        RuleType.HEADER,
        action=RuleAction.KEEP,
        match_any=(RuleMatch(from_domain="a.example"),),
    )
    delete = RoutingRule(
        "delete",
        True,
        RuleType.HEADER,
        action=RuleAction.DELETE,
        match_any=(RuleMatch(from_domain="b.example"),),
    )
    move = RoutingRule(
        "move",
        True,
        RuleType.HEADER,
        action=RuleAction.MOVE,
        destination="INBOX.News",
        match_any=(RuleMatch(from_domain="c.example"),),
    )
    rules = RuleSet((keep, delete, move))

    assert rules.move_destinations() == ("INBOX.News",)
    rules.validate_destinations("INBOX.News", config_store_folder="INBOX.Config")
    with pytest.raises(RoutingModelError, match="config-store"):
        RuleSet(
            (
                RoutingRule(
                    "move",
                    True,
                    RuleType.HEADER,
                    destination="INBOX.Config",
                    match_any=(RuleMatch(from_domain="c.example"),),
                ),
            )
        ).validate_destinations("INBOX.News", config_store_folder="INBOX.Config")


def test_schema_four_migration_preserves_matchers_as_migrated(tmp_path: Path) -> None:
    path = tmp_path / "rules.toml"
    path.write_text(
        "[rules]\nschema = 4\ndefault_match_at = 0.88\n\n[[rules.rule]]\n"
        'id = "newsletter"\ntype = "semantic"\naction = "move"\ndestination = "INBOX.News"\n'
        'description = "Recurring newsletters"\n'
        'match_any = [{ from_address = "news@example.org" }, '
        '{ list_id = "weekly.example.org" }]\n',
        encoding="utf-8",
    )

    preview = migrate_legacy_rules(path)
    rule = preview.rules.rules[0]

    assert preview.source_schema == 4
    assert [matcher.id for matcher in rule.matchers] == ["migrated-001", "migrated-002"]
    assert all(matcher.origin.value == "migrated" for matcher in rule.matchers)
    assert rule.definition == "Recurring newsletters"
    assert rule.learning.value == "review"

    applied = migrate_legacy_rules(path, apply=True)
    assert load_routing_rules(path) == applied.rules
    assert "schema = 5" in path.read_text(encoding="utf-8")


def test_schema_three_migration_converts_spam_to_an_ordinary_recipe(tmp_path: Path) -> None:
    path = tmp_path / "rules.toml"
    original = (
        '[rules]\nschema = 3\ndefault_match_at = 0.88\n\n[[rules.rule]]\nid = "spam"\n'
        'enabled = true\ntype = "spam"\ndestination = "INBOX.Trash"\n\n[[rules.rule]]\n'
        'id = "newsletter"\nenabled = true\ntype = "semantic"\ndestination = "INBOX.News"\n'
        'description = "newsletter"\nmatch_at = 0.9\nsource_folders = ["INBOX.Junk"]\n'
        'match_any = [{ list_id = "weekly.example" }]\n'
    )
    path.write_text(original, encoding="utf-8")

    preview = migrate_legacy_rules(path)

    assert preview.applied is False
    assert preview.source_schema == 3
    assert preview.rules.rules[0].id == "spam"
    assert preview.rules.rules[0].type is RuleType.RECIPE
    assert preview.rules.rules[0].recipe == "spam"
    assert preview.rules.rules[0].action is RuleAction.MOVE
    assert preview.rules.rules[0].destination == "INBOX.Trash"
    assert not hasattr(preview.rules.rules[0], "built_in")
    assert path.read_text(encoding="utf-8") == original

    applied = migrate_legacy_rules(path, apply=True)
    assert applied.applied is True
    assert load_routing_rules(path) == applied.rules
    assert "schema = 5" in path.read_text(encoding="utf-8")


def test_schema_one_migration_converts_rules_and_schema_two_match_to_match_any(tmp_path: Path) -> None:
    path = tmp_path / "rules.toml"
    path.write_text(
        '[rules]\nschema = 1\n\n[[rules.rule]]\nid = "github"\nenabled = true\n'
        'source_folders = ["INBOX.Junk"]\naction = "move"\ndestination = "INBOX.Dev"\n'
        'match = { from_domain = "github.com" }\n',
        encoding="utf-8",
    )
    preview = migrate_legacy_rules(path)
    assert preview.source_schema == 1
    assert preview.rules.rules[0].type is RuleType.HEADER
    assert preview.rules.rules[0].action is RuleAction.MOVE
    assert preview.rules.rules[0].source_folders == ("INBOX.Junk",)

    path.write_text(
        '[rules]\nschema = 2\nfallback_destination = "INBOX.Processed"\n\n'
        '[[rules.rule]]\nid = "github"\ntype = "header"\ndestination = "INBOX.Dev"\n'
        'match = { from_address = "ci@example.org" }\n',
        encoding="utf-8",
    )
    converted = migrate_legacy_rules(path)
    assert converted.source_schema == 2
    assert converted.rules.rules[0].match_any == (RuleMatch(from_address="ci@example.org"),)
    assert any("fallback destination" in warning for warning in converted.warnings)


def test_discovery_learning_policy_defaults_validation_and_round_trip(tmp_path: Path) -> None:
    defaults = LearningPolicy()
    assert defaults.discovery_min_support == 2
    assert defaults.max_discovery_checks_per_run == 20

    policy = LearningPolicy(discovery_min_support=4, max_discovery_checks_per_run=7)
    rules = RuleSet(learning_policy=policy)
    path = tmp_path / "rules.toml"
    write_routing_rules(rules, path)
    loaded = load_routing_rules(path)
    assert loaded.learning_policy == policy

    path.write_text(
        f"[rules]\nschema = {RULE_SCHEMA}\n\n[rules.learning]\ndiscovery_min_support = 0\n",
        encoding="utf-8",
    )
    with pytest.raises(RoutingConfigError, match="discovery_min_support"):
        load_routing_rules(path)

    with pytest.raises(RoutingModelError, match="max_discovery_checks_per_run"):
        LearningPolicy(max_discovery_checks_per_run=-1)
