from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import Literal

from .routing_actions import RuleAction
from .rules import RuleMatch

RULE_ID_PATTERN = re.compile(r"[a-z0-9][a-z0-9-]{0,63}\Z")


class RoutingModelError(ValueError):
    """Invalid routing-domain data."""


class RuleType(str, Enum):
    SEMANTIC = "semantic"
    HEADER = "header"
    RECIPE = "recipe"


class MatcherOrigin(str, Enum):
    MANUAL = "manual"
    LEARNED = "learned"
    MIGRATED = "migrated"


class LearningMode(str, Enum):
    OFF = "off"
    REVIEW = "review"
    AUTO = "auto"


class ClassificationMethod(str, Enum):
    MATCHER = "matcher"
    JEV = "jev"
    NONE = "none"


class EvaluationState(str, Enum):
    MATCH = "match"
    NO_MATCH = "no_match"
    ERROR = "error"
    SKIPPED = "skipped"


class RoutingAction(str, Enum):
    MOVE = "move"
    DELETE = "delete"
    KEEP_IN_PLACE = "keep_in_place"
    ALREADY_THERE = "already_there"
    DELETED = "deleted"
    ERROR = "error"


@dataclass(frozen=True, slots=True)
class RuleMatcher:
    id: str
    enabled: bool
    origin: MatcherOrigin
    match: RuleMatch
    learned_for: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.id, str) or RULE_ID_PATTERN.fullmatch(self.id) is None:
            raise RoutingModelError("matcher id must match [a-z0-9][a-z0-9-]{0,63}")
        if not isinstance(self.enabled, bool):
            raise RoutingModelError("matcher enabled must be a boolean")
        try:
            origin = MatcherOrigin(self.origin)
        except (TypeError, ValueError) as exc:
            raise RoutingModelError("matcher origin must be manual, learned, or migrated") from exc
        object.__setattr__(self, "origin", origin)
        if not isinstance(self.match, RuleMatch):
            raise RoutingModelError("matcher condition must be a RuleMatch")
        if origin is MatcherOrigin.LEARNED:
            if not isinstance(self.learned_for, str) or re.fullmatch(r"sha256:[0-9a-f]{64}", self.learned_for) is None:
                raise RoutingModelError("learned matcher requires a sha256 learned_for fingerprint")
        elif self.learned_for is not None:
            raise RoutingModelError("only learned matchers may have learned_for")

    def is_stale(self, rule: RoutingRule, default_match_at: float = 0.90) -> bool:
        return self.origin is MatcherOrigin.LEARNED and (
            rule.action is RuleAction.DELETE or self.learned_for != rule.classification_fingerprint(default_match_at)
        )

    @property
    def condition(self) -> RuleMatch:
        return self.match


@dataclass(frozen=True, slots=True)
class LearningPolicy:
    default_mode: LearningMode = LearningMode.REVIEW
    min_semantic_confidence: float = 0.95
    min_candidate_confidence: float = 0.90
    min_safe_probability: float = 0.95
    min_exclusive_probability: float = 0.95
    max_learning_calls_per_run: int = 20
    discovery_min_support: int = 2
    max_discovery_checks_per_run: int = 20

    def __post_init__(self) -> None:
        try:
            object.__setattr__(self, "default_mode", LearningMode(self.default_mode))
        except (TypeError, ValueError) as exc:
            raise RoutingModelError("default learning mode must be off, review, or auto") from exc
        for name in (
            "min_semantic_confidence",
            "min_candidate_confidence",
            "min_safe_probability",
            "min_exclusive_probability",
        ):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise RoutingModelError(f"{name} must be a probability")
            if not math.isfinite(value) or not 0 <= value <= 1:
                raise RoutingModelError(f"{name} must be between 0 and 1")
            object.__setattr__(self, name, float(value))
        if (
            isinstance(self.max_learning_calls_per_run, bool)
            or not isinstance(self.max_learning_calls_per_run, int)
            or self.max_learning_calls_per_run < 0
        ):
            raise RoutingModelError("max_learning_calls_per_run must be a non-negative integer")
        if (
            isinstance(self.discovery_min_support, bool)
            or not isinstance(self.discovery_min_support, int)
            or self.discovery_min_support < 1
        ):
            raise RoutingModelError("discovery_min_support must be a positive integer")
        if (
            isinstance(self.max_discovery_checks_per_run, bool)
            or not isinstance(self.max_discovery_checks_per_run, int)
            or self.max_discovery_checks_per_run < 0
        ):
            raise RoutingModelError("max_discovery_checks_per_run must be a non-negative integer")


@dataclass(frozen=True, slots=True)
class RoutingRule:
    id: str
    enabled: bool
    type: RuleType
    destination: str | None = None
    description: str | None = None
    match_at: float | None = None
    match: RuleMatch | None = None
    source_folders: tuple[str, ...] = ()
    match_any: tuple[RuleMatch, ...] = ()
    action: RuleAction = RuleAction.MOVE
    recipe: str | None = None
    options: Mapping[str, object] = field(default_factory=dict)
    definition: str | None = None
    learning: LearningMode | None = None
    matchers: tuple[RuleMatcher, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.id, str) or RULE_ID_PATTERN.fullmatch(self.id) is None:
            raise RoutingModelError("rule id must match [a-z0-9][a-z0-9-]{0,63}")
        if not isinstance(self.enabled, bool):
            raise RoutingModelError("rule enabled must be a boolean")
        try:
            rule_type = RuleType(self.type)
        except (TypeError, ValueError) as exc:
            raise RoutingModelError("rule type must be semantic, header, or recipe") from exc
        object.__setattr__(self, "type", rule_type)
        try:
            action = RuleAction(self.action)
        except (TypeError, ValueError) as exc:
            raise RoutingModelError("rule action must be move, delete, or keep") from exc
        object.__setattr__(self, "action", action)
        if action is RuleAction.MOVE:
            if not isinstance(self.destination, str) or not self.destination.strip():
                raise RoutingModelError("move action requires a non-empty destination")
            if self.destination != self.destination.strip():
                raise RoutingModelError("rule destination must not have leading or trailing whitespace")
        elif self.destination is not None:
            raise RoutingModelError(f"{action.value} action must not have a destination")
        definition = self.definition
        if self.description is not None:
            if definition is not None and definition != self.description:
                raise RoutingModelError("rule definition conflicts with description")
            definition = self.description
        if definition is not None and (not isinstance(definition, str) or not definition.strip()):
            raise RoutingModelError("rule definition must be a non-empty string")
        if rule_type is RuleType.HEADER and definition is not None:
            raise RoutingModelError("matcher-only rule must not have a definition")
        if rule_type is RuleType.RECIPE and self.recipe is None:
            raise RoutingModelError("recipe rule requires a valid recipe ID")
        object.__setattr__(self, "definition", definition)
        object.__setattr__(self, "description", definition)
        if self.match_at is not None:
            if isinstance(self.match_at, bool) or not isinstance(self.match_at, (float, int)):
                raise RoutingModelError("rule match_at must be a probability")
            if not math.isfinite(self.match_at) or not 0 <= self.match_at <= 1:
                raise RoutingModelError("rule match_at must be between 0 and 1")
            object.__setattr__(self, "match_at", float(self.match_at))
        if self.match_at is not None and definition is None:
            raise RoutingModelError("match_at is only valid when a rule has a definition")
        if not isinstance(self.matchers, (tuple, list)):
            raise RoutingModelError("matchers must be a sequence")
        matchers = tuple(self.matchers)
        if any(not isinstance(matcher, RuleMatcher) for matcher in matchers):
            raise RoutingModelError("matchers entries must be RuleMatcher values")
        if not isinstance(self.match_any, (tuple, list)):
            raise RoutingModelError("match_any must be a sequence")
        legacy_matches = tuple(self.match_any)
        if any(not isinstance(matcher, RuleMatch) for matcher in legacy_matches):
            raise RoutingModelError("match_any entries must be RuleMatch values")
        if self.match is not None and not isinstance(self.match, RuleMatch):
            raise RoutingModelError("match must be a RuleMatch")
        if self.match is not None:
            if legacy_matches and self.match != legacy_matches[0]:
                raise RoutingModelError("match conflicts with the first match_any entry")
            if not legacy_matches:
                legacy_matches = (self.match,)
        if legacy_matches:
            if matchers:
                if tuple(item.match for item in matchers) != legacy_matches:
                    raise RoutingModelError("matchers conflict with legacy match_any entries")
            else:
                matchers = tuple(
                    RuleMatcher(f"migrated-{index:03d}", True, MatcherOrigin.MIGRATED, matcher)
                    for index, matcher in enumerate(legacy_matches, start=1)
                )
        matcher_ids = [matcher.id for matcher in matchers]
        if len(matcher_ids) != len(set(matcher_ids)):
            raise RoutingModelError("matcher IDs must be unique within a rule")
        conditions = [matcher.match for matcher in matchers]
        if len(conditions) != len(set(conditions)):
            raise RoutingModelError("matchers must not contain duplicate conditions")
        if self.match is not None and matchers and self.match != matchers[0].match:
            raise RoutingModelError("match conflicts with the first Matcher")
        object.__setattr__(self, "matchers", matchers)
        object.__setattr__(self, "match_any", tuple(matcher.match for matcher in matchers))
        object.__setattr__(self, "match", matchers[0].match if len(matchers) == 1 else None)
        if definition is None and rule_type is not RuleType.RECIPE and not matchers:
            raise RoutingModelError("rule without a definition requires at least one Matcher")
        supports_classifier = definition is not None or rule_type is RuleType.RECIPE
        supports_learning = supports_classifier and action is not RuleAction.DELETE
        learning = self.learning
        if learning is None:
            learning = LearningMode.REVIEW if supports_learning else LearningMode.OFF
        try:
            learning = LearningMode(learning)
        except (TypeError, ValueError) as exc:
            raise RoutingModelError("rule learning must be off, review, or auto") from exc
        if not supports_learning and learning is not LearningMode.OFF:
            if action is RuleAction.DELETE:
                raise RoutingModelError("DELETE rules must have Matcher learning off")
            raise RoutingModelError("rules without a JEV fallback must have learning off")
        object.__setattr__(self, "learning", learning)
        if rule_type is RuleType.RECIPE:
            if not isinstance(self.recipe, str) or RULE_ID_PATTERN.fullmatch(self.recipe) is None:
                raise RoutingModelError("recipe rule requires a valid recipe ID")
            if not isinstance(self.options, Mapping):
                raise RoutingModelError("recipe options must be a table")
            object.__setattr__(self, "options", dict(self.options))
        elif self.recipe is not None:
            raise RoutingModelError("recipe is only valid for recipe rules")
        elif self.options:
            raise RoutingModelError("options are only valid for recipe rules")
        if not isinstance(self.source_folders, (tuple, list)):
            raise RoutingModelError("source_folders must be a sequence")
        folders = tuple(self.source_folders)
        if any(not isinstance(folder, str) or not folder.strip() or folder != folder.strip() for folder in folders):
            raise RoutingModelError(
                "source_folders entries must be non-empty folder names without surrounding whitespace"
            )
        if len(set(folders)) != len(folders):
            raise RoutingModelError("source_folders must not contain duplicates")
        object.__setattr__(self, "source_folders", folders)

    @property
    def has_jev_fallback(self) -> bool:
        return self.definition is not None or self.type is RuleType.RECIPE

    def applies_to_source(self, folder: str) -> bool:
        return not self.source_folders or folder in self.source_folders

    def enabled_matchers(self, default_match_at: float = 0.90) -> tuple[RuleMatcher, ...]:
        return tuple(
            matcher for matcher in self.matchers if matcher.enabled and not matcher.is_stale(self, default_match_at)
        )

    def classification_fingerprint(self, default_match_at: float = 0.90) -> str:
        payload = rule_classifier_identity(self, default_match_at=default_match_at)
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
        return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def rule_classifier_identity(
    rule: RoutingRule,
    *,
    default_match_at: float = 0.90,
) -> dict[str, object]:
    if rule.type is RuleType.SEMANTIC:
        return {
            "type": "semantic",
            "definition": rule.definition,
            "match_at": rule.match_at if rule.match_at is not None else default_match_at,
        }
    if rule.type is RuleType.RECIPE:
        from .rule_recipes.catalog import get_runtime_recipe

        runtime = get_runtime_recipe(rule.recipe or "")
        return {
            "type": "recipe",
            "recipe": rule.recipe,
            "revision": runtime.spec.revision,
            "options": dict(runtime.validate_options(rule.options)),
        }
    return {"type": "header"}


def rule_supports_learning(rule: RoutingRule) -> bool:
    return rule.has_jev_fallback and rule.action is not RuleAction.DELETE


def rule_scopes_overlap(a: RoutingRule, b: RoutingRule) -> bool:
    if not a.source_folders or not b.source_folders:
        return True
    return bool(set(a.source_folders) & set(b.source_folders))


def competing_learning_rules(target: RoutingRule, rules: RuleSet) -> tuple[RoutingRule, ...]:
    return tuple(
        rule
        for rule in rules.rules
        if rule.id != target.id and rule.enabled and rule.has_jev_fallback and rule_scopes_overlap(target, rule)
    )


@dataclass(frozen=True, slots=True)
class RuleEvidenceSettings:
    trusted_authserv_ids: tuple[str, ...] = ()
    trusted_provider_headers: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        for field_name in ("trusted_authserv_ids", "trusted_provider_headers"):
            values = getattr(self, field_name)
            if not isinstance(values, (tuple, list)):
                raise RoutingModelError(f"{field_name} must be a sequence")
            values = tuple(values)
            if any(not isinstance(value, str) or not value.strip() or value != value.strip() for value in values):
                raise RoutingModelError(
                    f"{field_name} entries must be non-empty strings without surrounding whitespace"
                )
            if len(set(values)) != len(values):
                raise RoutingModelError(f"{field_name} must not contain duplicates")
            object.__setattr__(self, field_name, values)


@dataclass(frozen=True, slots=True)
class RuleSet:
    rules: tuple[RoutingRule, ...] = ()
    fallback_destination: str | None = None
    default_match_at: float = 0.90
    evidence: RuleEvidenceSettings = field(default_factory=RuleEvidenceSettings)
    learning_policy: LearningPolicy = field(default_factory=LearningPolicy)

    def __post_init__(self) -> None:
        if not isinstance(self.rules, (tuple, list)):
            raise RoutingModelError("rules must be a sequence")
        rules = tuple(self.rules)
        if any(not isinstance(rule, RoutingRule) for rule in rules):
            raise RoutingModelError("rules entries must be RoutingRule values")
        rule_ids = [rule.id for rule in rules]
        if len(rule_ids) != len(set(rule_ids)):
            raise RoutingModelError("duplicate rule id")
        matcher_conditions: dict[RuleMatch, str] = {}
        for rule in rules:
            for matcher in rule.matchers:
                previous = matcher_conditions.setdefault(matcher.match, rule.id)
                if previous != rule.id:
                    raise RoutingModelError(f"duplicate matcher condition across rules {previous} and {rule.id}")
        object.__setattr__(self, "rules", rules)
        if self.fallback_destination is not None:
            if not isinstance(self.fallback_destination, str) or not self.fallback_destination.strip():
                raise RoutingModelError("fallback_destination must be a non-empty folder name")
            if self.fallback_destination != self.fallback_destination.strip():
                raise RoutingModelError("fallback_destination must not have surrounding whitespace")
        if isinstance(self.default_match_at, bool) or not isinstance(self.default_match_at, (float, int)):
            raise RoutingModelError("default_match_at must be a probability")
        if not math.isfinite(self.default_match_at) or not 0 <= self.default_match_at <= 1:
            raise RoutingModelError("default_match_at must be between 0 and 1")
        object.__setattr__(self, "default_match_at", float(self.default_match_at))
        if not isinstance(self.evidence, RuleEvidenceSettings):
            raise RoutingModelError("evidence must be rule evidence settings")

        if not isinstance(self.learning_policy, LearningPolicy):
            raise RoutingModelError("learning_policy must be a LearningPolicy")

    def enabled_rules(self, folder: str | None = None) -> tuple[RoutingRule, ...]:
        return tuple(rule for rule in self.rules if rule.enabled and (folder is None or rule.applies_to_source(folder)))

    def move_destinations(self) -> tuple[str, ...]:
        destinations = [rule.destination for rule in self.enabled_rules() if rule.action is RuleAction.MOVE]
        return tuple(dict.fromkeys(destination for destination in destinations if destination is not None))

    def validate_destinations(self, source_folder: str, *, config_store_folder: str | None = None) -> None:
        if config_store_folder is None:
            return
        if source_folder == config_store_folder:
            raise RoutingModelError("config-store folder cannot be used as a source")
        for rule in self.enabled_rules(source_folder):
            if rule.action is RuleAction.MOVE and rule.destination == config_store_folder:
                raise RoutingModelError("config-store folder cannot be a routing destination")


@dataclass(frozen=True, slots=True)
class RuleEvaluation:
    rule_id: str
    state: EvaluationState
    confidence: float | None = None
    detail: str | None = None
    matcher_ids: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.rule_id, str) or RULE_ID_PATTERN.fullmatch(self.rule_id) is None:
            raise RoutingModelError("evaluation rule_id is invalid")
        try:
            state = EvaluationState(self.state)
        except (TypeError, ValueError) as exc:
            raise RoutingModelError("evaluation state must be match, no_match, error, or skipped") from exc
        object.__setattr__(self, "state", state)
        if self.confidence is not None:
            if isinstance(self.confidence, bool) or not isinstance(self.confidence, (float, int)):
                raise RoutingModelError("evaluation confidence must be a probability")
            if not math.isfinite(self.confidence) or not 0 <= self.confidence <= 1:
                raise RoutingModelError("evaluation confidence must be between 0 and 1")
            object.__setattr__(self, "confidence", float(self.confidence))
        if self.detail is not None and not isinstance(self.detail, str):
            raise RoutingModelError("evaluation detail must be a string")
        if not isinstance(self.matcher_ids, (tuple, list)) or any(
            not isinstance(matcher_id, str) or RULE_ID_PATTERN.fullmatch(matcher_id) is None
            for matcher_id in self.matcher_ids
        ):
            raise RoutingModelError("evaluation matcher_ids must be valid Matcher IDs")
        object.__setattr__(self, "matcher_ids", tuple(self.matcher_ids))


@dataclass(frozen=True, slots=True)
class RoutingPlan:
    folder: str
    uid: int
    rule_results: tuple[RuleEvaluation, ...]
    winner_rule_id: str | None
    destination: str | None
    mode: Literal["full", "single-rule"]
    rules_fingerprint: str
    configured_action: RuleAction | None = None
    rule_scope: str | None = None
    model: str | None = None
    request_id: str | None = None
    classification_method: ClassificationMethod = ClassificationMethod.NONE
    winner_matcher_id: str | None = None

    def __post_init__(self) -> None:
        try:
            method = ClassificationMethod(self.classification_method)
        except (TypeError, ValueError) as exc:
            raise RoutingModelError("classification_method must be matcher, jev, or none") from exc
        object.__setattr__(self, "classification_method", method)
        if method is ClassificationMethod.MATCHER:
            if self.winner_rule_id is None or self.winner_matcher_id is None:
                raise RoutingModelError("Matcher classification requires a winning Rule and Matcher")
            if self.model is not None or self.request_id is not None:
                raise RoutingModelError("Matcher classification must not have JEV metadata")
        elif self.winner_matcher_id is not None:
            raise RoutingModelError("winner_matcher_id is only valid for Matcher classification")
        if method is ClassificationMethod.NONE and self.winner_rule_id is not None:
            raise RoutingModelError("unclassified plan must not have a winning Rule")

    @property
    def action(self) -> RoutingAction:
        if any(result.state is EvaluationState.ERROR for result in self.rule_results):
            return RoutingAction.ERROR
        if self.configured_action is None or self.configured_action is RuleAction.KEEP:
            return RoutingAction.KEEP_IN_PLACE
        if self.configured_action is RuleAction.DELETE:
            return RoutingAction.DELETE
        if self.destination == self.folder:
            return RoutingAction.ALREADY_THERE
        return RoutingAction.MOVE


@dataclass(frozen=True, slots=True)
class RoutingReceipt:
    plan: RoutingPlan
    applied: bool
    confirmed: bool
    detail: str | None = None
