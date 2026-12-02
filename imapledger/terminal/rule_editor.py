from __future__ import annotations

import json
import tomllib
from collections.abc import Mapping

from ..routing_actions import RuleAction
from ..routing_models import LearningMode, MatcherOrigin, RoutingRule, RuleMatcher, RuleType
from ..rule_recipes import get_runtime_recipe
from ..rules import MATCH_FIELDS, RuleMatch, validate_rule_id


def rule_editor_text(
    rule: RoutingRule | None = None,
    *,
    rule_type: RuleType | str | None = None,
    default_match_at: float = 0.90,
) -> str:
    selected_type = RuleType(rule_type or (rule.type if rule is not None else RuleType.SEMANTIC))
    lines = [
        f"type = {json.dumps(selected_type.value)}",
        f"id = {json.dumps(rule.id if rule is not None else 'new-rule')}",
        f"enabled = {str(rule.enabled if rule is not None else True).lower()}",
        f"action = {json.dumps(rule.action.value if rule is not None else RuleAction.KEEP.value)}",
        f"source_folders = {_array(rule.source_folders if rule is not None else ())}",
        f"learning = {json.dumps(rule.learning.value if rule is not None else LearningMode.REVIEW.value)}",
    ]
    if selected_type is RuleType.SEMANTIC:
        definition = rule.definition if rule is not None else ""
        lines.extend(
            (
                f"definition = {_multiline(definition or '')}",
                f"match_at = {rule.match_at if rule and rule.match_at is not None else default_match_at:g}",
            )
        )
    elif selected_type is RuleType.RECIPE:
        lines.append(f"recipe = {json.dumps(rule.recipe if rule is not None else '')}")
        lines.append(f"options = {_inline_table(rule.options if rule is not None else {})}")
    if rule is not None and rule.action is RuleAction.MOVE:
        lines.append(f"destination = {json.dumps(rule.destination)}")
    elif rule is None:
        lines.append('destination = ""')
    matchers = rule.matchers if rule is not None else ()
    for matcher in matchers:
        lines.extend(_matcher_lines(matcher))
    if selected_type is RuleType.HEADER and not matchers:
        lines.extend(("", "[[matcher]]", 'id = "manual-001"', "enabled = true", 'origin = "manual"'))
    return "\n".join(lines) + "\n"


def parse_rule_editor(text: str) -> RoutingRule:
    try:
        value = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise ValueError(f"Invalid rule editor TOML: {exc}") from exc
    allowed = {
        "type",
        "id",
        "enabled",
        "action",
        "destination",
        "source_folders",
        "definition",
        "match_at",
        "learning",
        "recipe",
        "options",
        "matcher",
    }
    unknown = set(value) - allowed
    if unknown:
        raise ValueError(f"Unknown rule editor field: {sorted(unknown)[0]}")
    try:
        rule_type = RuleType(value.get("type", RuleType.SEMANTIC.value))
        rule_id = validate_rule_id(value.get("id", ""))
        enabled = value.get("enabled", True)
        action = RuleAction(value.get("action", RuleAction.KEEP.value))
        source_folders = value.get("source_folders", [])
        definition = value.get("definition") or None
        match_at = value.get("match_at")
        learning = LearningMode(value.get("learning", LearningMode.REVIEW.value))
        recipe = value.get("recipe")
        options = value.get("options", {})
        raw_matchers = value.get("matcher", [])
        if not isinstance(enabled, bool):
            raise ValueError("enabled must be true or false")
        if not isinstance(source_folders, list) or any(not isinstance(folder, str) for folder in source_folders):
            raise ValueError("source_folders must be an array of folder names")
        if definition is not None and not isinstance(definition, str):
            raise ValueError("definition must be a string")
        if match_at is not None and (isinstance(match_at, bool) or not isinstance(match_at, (int, float))):
            raise ValueError("match_at must be a probability")
        if not isinstance(options, Mapping):
            raise ValueError("options must be an inline table")
        if not isinstance(raw_matchers, list):
            raise ValueError("matcher entries must use [[matcher]] tables")
        if rule_type is RuleType.SEMANTIC and definition is None:
            raise ValueError("A semantic rule requires a non-empty multiline definition")
        if rule_type is RuleType.HEADER and (definition is not None or recipe is not None):
            raise ValueError("A header rule must not contain definition or recipe fields")
        if rule_type is RuleType.RECIPE:
            if definition is not None or not isinstance(recipe, str) or not recipe:
                raise ValueError("A recipe rule requires a recipe ID and no definition")
            options = dict(get_runtime_recipe(recipe).validate_options(options))
        matchers = tuple(_parse_matcher(item) for item in raw_matchers)
        return RoutingRule(
            id=rule_id,
            enabled=enabled,
            type=rule_type,
            action=action,
            destination=value.get("destination") or None,
            source_folders=tuple(source_folders),
            definition=definition,
            match_at=match_at,
            learning=learning,
            recipe=recipe,
            options=dict(options),
            matchers=matchers,
        )
    except (TypeError, ValueError) as exc:
        raise ValueError(str(exc)) from exc


def matcher_editor_text(matcher: RuleMatcher | None = None) -> str:
    lines = [
        f"id = {json.dumps(matcher.id if matcher is not None else 'manual-001')}",
        f"enabled = {str(matcher.enabled if matcher is not None else True).lower()}",
    ]
    if matcher is not None:
        lines.extend(f"{key} = {json.dumps(value)}" for key, value in matcher.match.as_dict().items())
    else:
        lines.extend(f'{key} = ""' for key in MATCH_FIELDS)
    return "\n".join(lines) + "\n"


def parse_matcher_editor(text: str) -> RuleMatcher:
    try:
        value = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise ValueError(f"Invalid Matcher editor TOML: {exc}") from exc
    allowed = {"id", "enabled", *MATCH_FIELDS}
    unknown = set(value) - allowed
    if unknown:
        raise ValueError(f"Unknown Matcher editor field: {sorted(unknown)[0]}")
    matcher_id = validate_rule_id(value.get("id", ""))
    enabled = value.get("enabled", True)
    if not isinstance(enabled, bool):
        raise ValueError("enabled must be true or false")
    conditions = {key: value[key] for key in MATCH_FIELDS if value.get(key)}
    if any(not isinstance(item, str) for item in conditions.values()):
        raise ValueError("Matcher fields must be strings")
    return RuleMatcher(matcher_id, enabled, MatcherOrigin.MANUAL, RuleMatch(**conditions))


def _parse_matcher(value: object) -> RuleMatcher:
    if not isinstance(value, dict):
        raise ValueError("matcher entry must be a table")
    allowed = {"id", "enabled", "origin", "learned_for", *MATCH_FIELDS}
    unknown = set(value) - allowed
    if unknown:
        raise ValueError(f"Unknown Matcher field: {sorted(unknown)[0]}")
    matcher_id = validate_rule_id(value.get("id", ""))
    enabled = value.get("enabled", True)
    if not isinstance(enabled, bool):
        raise ValueError("Matcher enabled must be true or false")
    origin = MatcherOrigin(value.get("origin", MatcherOrigin.MANUAL.value))
    conditions = {key: value[key] for key in MATCH_FIELDS if value.get(key)}
    if any(not isinstance(item, str) for item in conditions.values()):
        raise ValueError("Matcher conditions must be strings")
    return RuleMatcher(matcher_id, enabled, origin, RuleMatch(**conditions), value.get("learned_for"))


def _matcher_lines(matcher: RuleMatcher) -> tuple[str, ...]:
    lines = [
        "",
        "[[matcher]]",
        f"id = {json.dumps(matcher.id)}",
        f"enabled = {str(matcher.enabled).lower()}",
        f"origin = {json.dumps(matcher.origin.value)}",
    ]
    if matcher.learned_for is not None:
        lines.append(f"learned_for = {json.dumps(matcher.learned_for)}")
    lines.extend(f"{key} = {json.dumps(value)}" for key, value in matcher.match.as_dict().items())
    return tuple(lines)


def _array(values: tuple[str, ...]) -> str:
    return json.dumps(list(values), ensure_ascii=False)


def _inline_table(values: Mapping[str, object]) -> str:
    if not values:
        return "{}"
    pairs = ", ".join(f"{json.dumps(key)} = {json.dumps(value)}" for key, value in values.items())
    return f"{{ {pairs} }}"


def _multiline(value: str) -> str:
    if '"""' in value or "\x00" in value:
        return json.dumps(value, ensure_ascii=False)
    return f'"""{value}"""'
