from __future__ import annotations

import hashlib
import json
import math
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from ledgercore import AtomicWriteError, atomic_write_text

from .config import default_config_path
from .routing_actions import RuleAction
from .routing_models import (
    RULE_ID_PATTERN,
    LearningMode,
    LearningPolicy,
    MatcherOrigin,
    RoutingModelError,
    RoutingRule,
    RuleEvidenceSettings,
    RuleMatcher,
    RuleSet,
    RuleType,
    rule_classifier_identity,
)
from .rules import RuleError, RuleMatch, load_rules

RULE_SCHEMA = 5


class RoutingConfigError(ValueError):
    """Invalid or unavailable routing configuration."""


@dataclass(frozen=True, slots=True)
class RuleMigrationResult:
    rules: RuleSet
    source_schema: int
    applied: bool
    warnings: tuple[str, ...] = ()


def routing_rules_path_for_config(config_path: Path | None = None) -> Path:
    return (config_path or default_config_path()).with_name("rules.toml")


def load_routing_rules(path: Path | None = None) -> RuleSet:
    rules_path = path or routing_rules_path_for_config()
    try:
        text = rules_path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return RuleSet()
    except OSError as exc:
        raise RoutingConfigError(f"could not read rules file {rules_path}: {exc}") from exc
    try:
        payload = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise RoutingConfigError(f"invalid rules TOML in {rules_path}: {exc}") from exc
    if not isinstance(payload, dict) or set(payload) != {"rules"}:
        raise RoutingConfigError("rules file must contain only a [rules] table")
    table = payload["rules"]
    if not isinstance(table, dict):
        raise RoutingConfigError("[rules] must be a table")
    unknown = set(table) - {"schema", "default_match_at", "rule", "evidence", "learning"}
    if unknown:
        raise RoutingConfigError(f"unknown key in [rules]: {sorted(unknown)[0]}")
    schema = table.get("schema")
    if isinstance(schema, bool) or not isinstance(schema, int) or schema != RULE_SCHEMA:
        raise RoutingConfigError(
            f"rules schema must be {RULE_SCHEMA}; use `postlatch rule migrate --preview` for explicit migration"
        )
    default_match_at = _probability(table.get("default_match_at", 0.90), "rules.default_match_at")
    evidence = _parse_evidence(table.get("evidence", {}))
    learning_policy = _parse_learning_policy(table.get("learning", {}))
    raw_rules = table.get("rule", [])
    if not isinstance(raw_rules, list):
        raise RoutingConfigError("rules.rule must be an array of tables")
    try:
        rules = tuple(
            _parse_routing_rule(value, index, learning_policy.default_mode)
            for index, value in enumerate(raw_rules, start=1)
        )
        return RuleSet(rules, default_match_at=default_match_at, evidence=evidence, learning_policy=learning_policy)
    except RoutingModelError as exc:
        raise RoutingConfigError(str(exc)) from exc


def _parse_evidence(value: object) -> RuleEvidenceSettings:
    if not isinstance(value, dict):
        raise RoutingConfigError("[rules.evidence] must be a table")
    unknown = set(value) - {"trusted_authserv_ids", "trusted_provider_headers"}
    if unknown:
        raise RoutingConfigError(f"unknown key in [rules.evidence]: {sorted(unknown)[0]}")
    authserv_ids = value.get("trusted_authserv_ids", [])
    provider_headers = value.get("trusted_provider_headers", [])
    if not isinstance(authserv_ids, list) or any(not isinstance(item, str) for item in authserv_ids):
        raise RoutingConfigError("rules.evidence.trusted_authserv_ids must be an array of strings")
    if not isinstance(provider_headers, list) or any(not isinstance(item, str) for item in provider_headers):
        raise RoutingConfigError("rules.evidence.trusted_provider_headers must be an array of strings")
    try:
        return RuleEvidenceSettings(tuple(authserv_ids), tuple(provider_headers))
    except RoutingModelError as exc:
        raise RoutingConfigError(str(exc)) from exc


def _parse_learning_policy(value: object) -> LearningPolicy:
    if not isinstance(value, dict):
        raise RoutingConfigError("[rules.learning] must be a table")
    allowed = {
        "default_mode",
        "min_semantic_confidence",
        "min_candidate_confidence",
        "min_safe_probability",
        "min_exclusive_probability",
        "max_learning_calls_per_run",
        "discovery_min_support",
        "max_discovery_checks_per_run",
    }
    unknown = set(value) - allowed
    if unknown:
        raise RoutingConfigError(f"unknown key in [rules.learning]: {sorted(unknown)[0]}")
    try:
        return LearningPolicy(
            default_mode=value.get("default_mode", LearningMode.REVIEW),
            min_semantic_confidence=value.get("min_semantic_confidence", 0.95),
            min_candidate_confidence=value.get("min_candidate_confidence", 0.90),
            min_safe_probability=value.get("min_safe_probability", 0.95),
            min_exclusive_probability=value.get("min_exclusive_probability", 0.95),
            max_learning_calls_per_run=value.get("max_learning_calls_per_run", 20),
            discovery_min_support=value.get("discovery_min_support", 2),
            max_discovery_checks_per_run=value.get("max_discovery_checks_per_run", 20),
        )
    except (RoutingModelError, TypeError, ValueError) as exc:
        raise RoutingConfigError(f"invalid [rules.learning]: {exc}") from exc


def _parse_routing_rule(
    value: object,
    index: int,
    default_learning_mode: LearningMode = LearningMode.REVIEW,
) -> RoutingRule:
    label = f"rules.rule[{index}]"
    if not isinstance(value, dict):
        raise RoutingConfigError(f"{label} must be a table")
    allowed = {
        "id",
        "enabled",
        "action",
        "destination",
        "definition",
        "match_at",
        "learning",
        "source_folders",
        "recipe",
        "options",
        "matcher",
    }
    unknown = set(value) - allowed
    if unknown:
        raise RoutingConfigError(f"unknown key in {label}: {sorted(unknown)[0]}")
    rule_id = value.get("id")
    enabled = value.get("enabled", True)
    if not isinstance(rule_id, str) or RULE_ID_PATTERN.fullmatch(rule_id) is None:
        raise RoutingConfigError(f"{label}.id is invalid")
    if not isinstance(enabled, bool):
        raise RoutingConfigError(f"{label}.enabled must be a boolean")
    destination = value.get("destination")
    if destination is not None and not isinstance(destination, str):
        raise RoutingConfigError(f"{label}.destination must be a string")
    if "action" in value:
        try:
            action = RuleAction(value["action"])
        except (TypeError, ValueError) as exc:
            raise RoutingConfigError(f"{label}.action must be move, delete, or keep") from exc
    elif destination is not None:
        action = RuleAction.MOVE
    else:
        raise RoutingConfigError(f"{label} requires an action or destination")
    definition = value.get("definition")
    if definition is not None and not isinstance(definition, str):
        raise RoutingConfigError(f"{label}.definition must be a string")
    match_at = value.get("match_at")
    if match_at is not None:
        match_at = _probability(match_at, f"{label}.match_at")
    raw_matchers = value.get("matcher", [])
    if not isinstance(raw_matchers, list):
        raise RoutingConfigError(f"{label}.matcher must be an array of tables")
    matchers = tuple(
        _parse_rule_matcher(raw, f"{label}.matcher[{matcher_index}]")
        for matcher_index, raw in enumerate(raw_matchers, 1)
    )
    source_folders = value.get("source_folders", [])
    if not isinstance(source_folders, list) or any(not isinstance(folder, str) for folder in source_folders):
        raise RoutingConfigError(f"{label}.source_folders must be an array of strings")
    recipe = value.get("recipe")
    if recipe is not None and not isinstance(recipe, str):
        raise RoutingConfigError(f"{label}.recipe must be a string")
    rule_type = (
        RuleType.RECIPE if recipe is not None else RuleType.SEMANTIC if definition is not None else RuleType.HEADER
    )
    options = value.get("options", {})
    if not isinstance(options, dict):
        raise RoutingConfigError(f"{label}.options must be a table")
    if rule_type is RuleType.RECIPE:
        from .rule_recipes import get_runtime_recipe

        try:
            get_runtime_recipe(recipe or "").validate_options(options)
        except (TypeError, ValueError) as exc:
            raise RoutingConfigError(f"invalid options for recipe {recipe!r}: {exc}") from exc
    learning_default = (
        LearningMode.OFF
        if action is RuleAction.DELETE
        else default_learning_mode
        if rule_type is RuleType.SEMANTIC
        else LearningMode.OFF
    )
    learning = value.get("learning", learning_default)
    try:
        return RoutingRule(
            id=rule_id,
            enabled=enabled,
            type=rule_type,
            action=action,
            destination=destination,
            definition=definition,
            match_at=match_at,
            learning=learning,
            matchers=matchers,
            source_folders=tuple(source_folders),
            recipe=recipe,
            options=options,
        )
    except RoutingModelError as exc:
        raise RoutingConfigError(f"invalid {label}: {exc}") from exc


def _parse_matcher(value: object, label: str) -> RuleMatch:
    if not isinstance(value, dict):
        raise RoutingConfigError(f"{label} must be a table")
    unknown_fields = set(value) - set(RuleMatch.__dataclass_fields__)
    if unknown_fields:
        raise RoutingConfigError(f"unknown match key in {label}: {sorted(unknown_fields)[0]}")
    if any(not isinstance(item, str) for item in value.values()):
        raise RoutingConfigError(f"{label} values must be strings")
    try:
        return RuleMatch(**value)
    except (RuleError, TypeError) as exc:
        raise RoutingConfigError(f"invalid matcher in {label}: {exc}") from exc


def _parse_rule_matcher(value: object, label: str) -> RuleMatcher:
    if not isinstance(value, dict):
        raise RoutingConfigError(f"{label} must be a table")
    matcher_fields = set(RuleMatch.__dataclass_fields__)
    allowed = matcher_fields | {"id", "enabled", "origin", "learned_for"}
    unknown = set(value) - allowed
    if unknown:
        raise RoutingConfigError(f"unknown key in {label}: {sorted(unknown)[0]}")
    matcher_id = value.get("id")
    enabled = value.get("enabled")
    origin = value.get("origin")
    if not isinstance(matcher_id, str):
        raise RoutingConfigError(f"{label}.id must be a string")
    if not isinstance(enabled, bool):
        raise RoutingConfigError(f"{label}.enabled must be a boolean")
    if not isinstance(origin, str):
        raise RoutingConfigError(f"{label}.origin must be a string")
    learned_for = value.get("learned_for")
    if learned_for is not None and not isinstance(learned_for, str):
        raise RoutingConfigError(f"{label}.learned_for must be a string")
    match = _parse_matcher({key: item for key, item in value.items() if key in matcher_fields}, label)
    try:
        return RuleMatcher(matcher_id, enabled, MatcherOrigin(origin), match, learned_for)
    except (RoutingModelError, ValueError) as exc:
        raise RoutingConfigError(f"invalid {label}: {exc}") from exc


def _probability(value: object, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (float, int)):
        raise RoutingConfigError(f"{label} must be a probability")
    if not math.isfinite(value) or not 0 <= value <= 1:
        raise RoutingConfigError(f"{label} must be between 0 and 1")
    return float(value)


def render_routing_rules(rules: RuleSet) -> str:
    policy = rules.learning_policy
    lines = [
        "[rules]",
        f"schema = {RULE_SCHEMA}",
        f"default_match_at = {rules.default_match_at:g}",
        "",
        "[rules.learning]",
        f"default_mode = {_toml_string(policy.default_mode.value)}",
        f"min_semantic_confidence = {policy.min_semantic_confidence:g}",
        f"min_candidate_confidence = {policy.min_candidate_confidence:g}",
        f"min_safe_probability = {policy.min_safe_probability:g}",
        f"min_exclusive_probability = {policy.min_exclusive_probability:g}",
        f"max_learning_calls_per_run = {policy.max_learning_calls_per_run}",
        f"discovery_min_support = {policy.discovery_min_support}",
        f"max_discovery_checks_per_run = {policy.max_discovery_checks_per_run}",
    ]
    if rules.evidence.trusted_authserv_ids or rules.evidence.trusted_provider_headers:
        lines.extend(
            (
                "",
                "[rules.evidence]",
                f"trusted_authserv_ids = {_toml_array(rules.evidence.trusted_authserv_ids)}",
                f"trusted_provider_headers = {_toml_array(rules.evidence.trusted_provider_headers)}",
            )
        )
    for rule in rules.rules:
        lines.extend(
            (
                "",
                "[[rules.rule]]",
                f"id = {_toml_string(rule.id)}",
                f"enabled = {str(rule.enabled).lower()}",
                f"action = {_toml_string(rule.action.value)}",
            )
        )
        if rule.destination is not None:
            lines.append(f"destination = {_toml_string(rule.destination)}")
        if rule.definition is not None:
            lines.append(f"definition = {_toml_string(rule.definition)}")
        if rule.match_at is not None:
            lines.append(f"match_at = {rule.match_at:g}")
        if rule.learning is not None:
            lines.append(f"learning = {_toml_string(rule.learning.value)}")
        if rule.recipe is not None:
            lines.append(f"recipe = {_toml_string(rule.recipe)}")
        if rule.options:
            lines.append(f"options = {_toml_value(rule.options)}")
        if rule.source_folders:
            lines.append(f"source_folders = {_toml_array(rule.source_folders)}")
        for matcher in rule.matchers:
            lines.extend(
                (
                    "",
                    "[[rules.rule.matcher]]",
                    f"id = {_toml_string(matcher.id)}",
                    f"enabled = {str(matcher.enabled).lower()}",
                    f"origin = {_toml_string(matcher.origin.value)}",
                )
            )
            if matcher.learned_for is not None:
                lines.append(f"learned_for = {_toml_string(matcher.learned_for)}")
            lines.extend(f"{key} = {_toml_string(value)}" for key, value in matcher.match.as_dict().items())
    return "\n".join(lines) + "\n"


def write_routing_rules(rules: RuleSet, path: Path | None = None) -> Path:
    rules_path = path or routing_rules_path_for_config()
    try:
        rules_path.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_text(rules_path, render_routing_rules(rules))
    except (AtomicWriteError, OSError) as exc:
        raise RoutingConfigError(f"could not write rules file {rules_path}: {exc}") from exc
    try:
        rules_path.chmod(0o600)
    except OSError:
        pass
    return rules_path


def rules_fingerprint(rules: RuleSet) -> str:
    payload = {
        "schema": RULE_SCHEMA,
        "default_match_at": rules.default_match_at,
        "learning_policy": _learning_policy_data(rules.learning_policy),
        "evidence": {
            "trusted_authserv_ids": list(rules.evidence.trusted_authserv_ids),
            "trusted_provider_headers": list(rules.evidence.trusted_provider_headers),
        },
        "rules": [
            {
                "enabled": rule.enabled,
                **_rule_fingerprint_data(rule, default_match_at=rules.default_match_at, effective=True),
            }
            for rule in rules.rules
        ],
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def rules_content_fingerprint(rules: RuleSet) -> str:
    payload = {
        "schema": RULE_SCHEMA,
        "default_match_at": rules.default_match_at,
        "learning_policy": _learning_policy_data(rules.learning_policy),
        "evidence": {
            "trusted_authserv_ids": list(rules.evidence.trusted_authserv_ids),
            "trusted_provider_headers": list(rules.evidence.trusted_provider_headers),
        },
        "rules": [{"enabled": rule.enabled, **_rule_fingerprint_data(rule)} for rule in rules.rules],
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _learning_policy_data(policy: LearningPolicy) -> dict[str, object]:
    return {
        "default_mode": policy.default_mode.value,
        "min_semantic_confidence": policy.min_semantic_confidence,
        "min_candidate_confidence": policy.min_candidate_confidence,
        "min_safe_probability": policy.min_safe_probability,
        "min_exclusive_probability": policy.min_exclusive_probability,
        "max_learning_calls_per_run": policy.max_learning_calls_per_run,
        "discovery_min_support": policy.discovery_min_support,
        "max_discovery_checks_per_run": policy.max_discovery_checks_per_run,
    }


def _rule_fingerprint_data(
    rule: RoutingRule,
    *,
    default_match_at: float = 0.90,
    effective: bool = False,
) -> dict[str, object]:
    matchers = rule.enabled_matchers(default_match_at) if effective else rule.matchers
    return {
        "id": rule.id,
        "classifier": rule_classifier_identity(rule, default_match_at=default_match_at),
        "action": rule.action.value,
        "destination": rule.destination,
        "learning": rule.learning.value,
        "source_folders": list(rule.source_folders),
        "matchers": [
            {
                "id": matcher.id,
                "enabled": matcher.enabled,
                "origin": matcher.origin.value,
                "learned_for": matcher.learned_for,
                "match": matcher.match.as_dict(),
            }
            for matcher in matchers
        ],
    }


def migrate_legacy_rules(
    path: Path,
    *,
    apply: bool = False,
    spam_destination: str | None = None,
    allow_delete: bool = False,
) -> RuleMigrationResult:
    try:
        payload = tomllib.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise RoutingConfigError(f"rules file not found: {path}") from exc
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise RoutingConfigError(f"could not read rules file {path}: {exc}") from exc
    table = payload.get("rules") if isinstance(payload, dict) else None
    schema = table.get("schema") if isinstance(table, dict) else None
    if isinstance(schema, bool) or schema not in {1, 2, 3, 4}:
        raise RoutingConfigError("rule migration requires a schema-1, schema-2, schema-3, or schema-4 rules file")

    migration_warnings: list[str] = []
    learning_policy = LearningPolicy()
    if schema == 1:
        try:
            legacy = load_rules(path)
        except RuleError as exc:
            raise RoutingConfigError(f"invalid schema-1 rules: {exc}") from exc
        converted: list[RoutingRule] = []
        for old_rule in legacy.rules:
            if old_rule.action.action is not RuleAction.MOVE or old_rule.action.destination is None:
                raise RoutingConfigError(
                    f"rule {old_rule.id} uses {old_rule.action.action.value}; only MOVE rules can be migrated safely"
                )
            converted.append(
                RoutingRule(
                    id=old_rule.id,
                    enabled=old_rule.enabled,
                    type=RuleType.HEADER,
                    action=RuleAction.MOVE,
                    destination=old_rule.action.destination,
                    match_any=(old_rule.match,),
                    source_folders=old_rule.source_folders,
                )
            )
        default_match_at = 0.90
        evidence = RuleEvidenceSettings()
    else:
        if not isinstance(table, dict):
            raise RoutingConfigError("legacy [rules] must be a table")
        raw_rules = table.get("rule", [])
        if not isinstance(raw_rules, list):
            raise RoutingConfigError("rules.rule must be an array of tables")
        converted = [
            _parse_legacy_routing_rule(value, index, schema=schema) for index, value in enumerate(raw_rules, start=1)
        ]
        default_match_at = _probability(table.get("default_match_at", 0.90), "rules.default_match_at")
        evidence = _parse_evidence(table.get("evidence", {})) if schema == 4 else RuleEvidenceSettings()
        if schema == 2:
            fallback = table.get("fallback_destination")
            if fallback is not None:
                if not isinstance(fallback, str):
                    raise RoutingConfigError("rules.fallback_destination must be a string")
                migration_warnings.append(
                    f"Old fallback destination {fallback} is not used by the new rule model. "
                    "Unmatched messages will stay in their current folder."
                )

    if spam_destination is not None:
        if not isinstance(spam_destination, str) or not spam_destination.strip():
            raise RoutingConfigError("Spam rule destination must be a non-empty folder name")
        if not any(rule.id == "spam" for rule in converted):
            converted.insert(
                0,
                RoutingRule(
                    id="spam",
                    enabled=True,
                    type=RuleType.RECIPE,
                    recipe="spam",
                    action=RuleAction.MOVE,
                    destination=spam_destination,
                ),
            )
            migration_warnings.append(
                f"Migrated the legacy Spam MOVE destination into an ordinary Spam recipe rule: {spam_destination}."
            )
    if apply and any(rule.action is RuleAction.DELETE for rule in converted) and not allow_delete:
        raise RoutingConfigError(
            "migration creates a destructive DELETE rule; re-run with explicit delete authorization"
        )
    try:
        migrated = RuleSet(
            tuple(converted),
            default_match_at=default_match_at,
            evidence=evidence,
            learning_policy=learning_policy,
        )
    except (RoutingModelError, TypeError, ValueError) as exc:
        raise RoutingConfigError(f"invalid rules during migration: {exc}") from exc
    if apply:
        write_routing_rules(migrated, path)
    return RuleMigrationResult(migrated, schema, apply, tuple(migration_warnings))


def _parse_legacy_routing_rule(value: object, index: int, *, schema: int) -> RoutingRule:
    label = f"rules.rule[{index}]"
    if not isinstance(value, dict):
        raise RoutingConfigError(f"{label} must be a table")
    allowed = {
        "id",
        "enabled",
        "type",
        "action",
        "destination",
        "description",
        "match_at",
        "match",
        "match_any",
        "source_folders",
        "recipe",
        "options",
    }
    unknown = set(value) - allowed
    if unknown:
        raise RoutingConfigError(f"unknown key in {label}: {sorted(unknown)[0]}")
    raw_type = value.get("type")
    rule_id = value.get("id")
    enabled = value.get("enabled", True)
    destination = value.get("destination")
    if not isinstance(rule_id, str) or RULE_ID_PATTERN.fullmatch(rule_id) is None:
        raise RoutingConfigError(f"{label}.id is invalid")
    if not isinstance(enabled, bool):
        raise RoutingConfigError(f"{label}.enabled must be a boolean")
    if not isinstance(raw_type, str):
        raise RoutingConfigError(f"{label}.type must be a string")
    if destination is not None and not isinstance(destination, str):
        raise RoutingConfigError(f"{label}.destination must be a string")
    if schema == 4:
        if "action" in value:
            try:
                action = RuleAction(value["action"])
            except (TypeError, ValueError) as exc:
                raise RoutingConfigError(f"{label}.action must be move, delete, or keep") from exc
        elif destination is not None:
            action = RuleAction.MOVE
        else:
            raise RoutingConfigError(f"{label} requires an action or destination")
    else:
        if not isinstance(destination, str):
            raise RoutingConfigError(f"{label}.destination must be a string")
        action = RuleAction.MOVE
    description = value.get("description")
    if description is not None and not isinstance(description, str):
        raise RoutingConfigError(f"{label}.description must be a string")
    match_at = value.get("match_at")
    if match_at is not None:
        match_at = _probability(match_at, f"{label}.match_at")
    if schema == 2:
        if "match_any" in value:
            raise RoutingConfigError(f"{label}.match_any is only valid in schema 3")
        raw_matchers = [value["match"]] if "match" in value else []
    else:
        if schema == 3 and "match" in value:
            raise RoutingConfigError(f"{label}.match is only valid in schema 2")
        raw_matchers = value.get("match_any", [])
    if not isinstance(raw_matchers, list):
        raise RoutingConfigError(f"{label}.match_any must be an array of tables")
    matchers = tuple(
        _parse_matcher(raw_matcher, f"{label}.match_any[{matcher_index}]")
        for matcher_index, raw_matcher in enumerate(raw_matchers, 1)
    )
    source_folders = value.get("source_folders", [])
    if not isinstance(source_folders, list) or any(not isinstance(folder, str) for folder in source_folders):
        raise RoutingConfigError(f"{label}.source_folders must be an array of strings")
    options = value.get("options", {})
    if not isinstance(options, dict):
        raise RoutingConfigError(f"{label}.options must be a table")
    try:
        if raw_type == "spam":
            recipe = "spam"
            rule_type = RuleType.RECIPE
            if matchers:
                raise RoutingConfigError(f"{label} legacy spam rules cannot contain deterministic matchers")
        else:
            rule_type = RuleType(raw_type)
            recipe = value.get("recipe")
        if recipe is not None and not isinstance(recipe, str):
            raise RoutingConfigError(f"{label}.recipe must be a string")
        if rule_type is RuleType.RECIPE:
            from .rule_recipes import get_runtime_recipe

            if not recipe:
                raise RoutingConfigError(f"{label}.recipe requires a valid recipe ID")
            get_runtime_recipe(recipe).validate_options(options)
        return RoutingRule(
            id=rule_id,
            enabled=enabled,
            type=rule_type,
            action=action,
            destination=destination,
            description=description,
            match_at=match_at,
            match_any=matchers,
            source_folders=tuple(source_folders),
            recipe=recipe if rule_type is RuleType.RECIPE else None,
            options=options if rule_type is RuleType.RECIPE else {},
            learning=(
                LearningMode.OFF
                if rule_type is RuleType.HEADER
                else LearningMode.REVIEW
                if description
                else LearningMode.OFF
            ),
        )
    except (RoutingModelError, ValueError) as exc:
        raise RoutingConfigError(f"invalid {label}: {exc}") from exc


def _toml_string(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def _toml_array(values: tuple[str, ...]) -> str:
    return "[" + ", ".join(_toml_string(value) for value in values) + "]"


def _toml_value(value: object) -> str:
    if isinstance(value, bool):
        return str(value).lower()
    if isinstance(value, str):
        return _toml_string(value)
    if isinstance(value, int | float):
        return repr(value)
    if isinstance(value, list | tuple):
        return "[" + ", ".join(_toml_value(item) for item in value) + "]"
    if isinstance(value, Mapping):
        fields = ", ".join(f"{key} = {_toml_value(item)}" for key, item in value.items())
        return "{ " + fields + " }"
    raise RoutingConfigError(f"unsupported recipe option value: {value!r}")
