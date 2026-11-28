from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, replace
from pathlib import Path

from .routing_actions import RuleAction
from .routing_config import (
    RoutingConfigError,
    load_routing_rules,
    rules_content_fingerprint,
    write_routing_rules,
)
from .routing_models import MatcherOrigin, RoutingRule, RuleMatcher, RuleSet
from .rules import RuleMatch


@dataclass(frozen=True, slots=True)
class RoutingRuleMutationResult:
    rules: RuleSet
    changed_rule_id: str | None
    detail: str


class RoutingRuleService:
    def __init__(self, path: Path) -> None:
        self.path = path

    def load(self) -> RuleSet:
        return load_routing_rules(self.path)

    def add(self, rule: RoutingRule) -> RoutingRuleMutationResult:
        rules = self.load()
        if any(current.id == rule.id for current in rules.rules):
            raise RoutingConfigError(f"duplicate rule ID: {rule.id}")
        return self._save_rules(rules, (*rules.rules, rule), rule.id)

    def update(self, rule_id: str, replacement: RoutingRule) -> RoutingRuleMutationResult:
        rules = self.load()
        index = self._index(rules, rule_id)
        current = rules.rules[index]
        if replacement.id != rule_id and any(rule.id == replacement.id for rule in rules.rules):
            raise RoutingConfigError(f"duplicate rule ID: {replacement.id}")
        previous = {matcher.id: matcher for matcher in current.matchers}
        supplied = {matcher.id: matcher for matcher in replacement.matchers}
        removed = set(previous) - set(supplied)
        if removed:
            raise RoutingConfigError("remove Matchers through the Matcher management operation")
        reconciled = []
        previous_by_condition = {matcher.match: matcher for matcher in current.matchers}
        for matcher in replacement.matchers:
            old = previous.get(matcher.id) or previous_by_condition.get(matcher.match)
            if old is None:
                reconciled.append(matcher)
            elif matcher.match == old.match:
                reconciled.append(replace(matcher, origin=old.origin, learned_for=old.learned_for))
            else:
                reconciled.append(replace(matcher, origin=MatcherOrigin.MANUAL, learned_for=None))
        replacement = replace(replacement, matchers=tuple(reconciled), match_any=(), match=None)
        updated = list(rules.rules)
        updated[index] = replacement
        return self._save_rules(rules, tuple(updated), replacement.id)

    def add_matcher(
        self,
        rule_id: str,
        matcher: RuleMatcher,
        *,
        expected_rules_fingerprint: str | None = None,
        source_folder: str | None = None,
    ) -> RoutingRuleMutationResult:
        rules = self.load()
        self._check_fingerprint(rules, expected_rules_fingerprint)
        index = self._index(rules, rule_id)
        current = rules.rules[index]
        if any(existing.id == matcher.id for existing in current.matchers):
            raise RoutingConfigError(f"duplicate Matcher ID in rule {rule_id}: {matcher.id}")
        if any(existing.match == matcher.match for existing in current.matchers):
            raise RoutingConfigError(f"matcher condition is already attached to rule {rule_id}")
        for other in rules.rules:
            if other.id == rule_id:
                continue
            if any(existing.match == matcher.match for existing in other.matchers):
                raise RoutingConfigError(f"matcher condition is already attached to rule {other.id}")
        if matcher.origin is MatcherOrigin.LEARNED:
            if current.action is RuleAction.DELETE:
                raise RoutingConfigError("DELETE Rules cannot receive automatically learned Matchers")
            if not current.has_jev_fallback:
                raise RoutingConfigError("learned Matchers require a Rule with semantic fallback")
            if matcher.learned_for != current.classification_fingerprint(rules.default_match_at):
                raise RoutingConfigError("learned Matcher fingerprint does not match the current Rule definition")
        if source_folder is not None:
            for earlier in rules.rules[:index]:
                if not earlier.enabled or not earlier.applies_to_source(source_folder):
                    continue
                if any(
                    existing.match == matcher.match for existing in earlier.enabled_matchers(rules.default_match_at)
                ):
                    raise RoutingConfigError(f"matcher conflicts with higher-priority rule {earlier.id}")
        updated_rule = replace(
            current,
            matchers=(*current.matchers, matcher),
            match_any=(),
            match=None,
        )
        updated = list(rules.rules)
        updated[index] = updated_rule
        return self._save_rules(rules, tuple(updated), rule_id, "Added Matcher to")

    def update_matcher(
        self,
        rule_id: str,
        matcher_id: str,
        replacement: RuleMatcher,
    ) -> RoutingRuleMutationResult:
        rules = self.load()
        index = self._index(rules, rule_id)
        rule = rules.rules[index]
        matcher_index = self._matcher_index(rule, matcher_id)
        previous = rule.matchers[matcher_index]
        if replacement.id != matcher_id and any(
            existing.id == replacement.id for existing in rule.matchers if existing.id != matcher_id
        ):
            raise RoutingConfigError(f"duplicate Matcher ID in rule {rule_id}: {replacement.id}")
        if replacement.match != previous.match:
            replacement = replace(replacement, origin=MatcherOrigin.MANUAL, learned_for=None)
        else:
            replacement = replace(
                replacement,
                origin=previous.origin,
                learned_for=previous.learned_for,
            )
        for other in rules.rules:
            if other.id == rule_id:
                continue
            if any(existing.match == replacement.match for existing in other.matchers):
                raise RoutingConfigError(f"matcher condition is already attached to rule {other.id}")
        matchers = list(rule.matchers)
        matchers[matcher_index] = replacement
        updated_rule = replace(rule, matchers=tuple(matchers), match_any=(), match=None)
        updated = list(rules.rules)
        updated[index] = updated_rule
        return self._save_rules(rules, tuple(updated), rule_id, "Updated Matcher in")

    def set_matcher_enabled(self, rule_id: str, matcher_id: str, enabled: bool) -> RoutingRuleMutationResult:
        rules = self.load()
        index = self._index(rules, rule_id)
        rule = rules.rules[index]
        matcher_index = self._matcher_index(rule, matcher_id)
        matchers = list(rule.matchers)
        matchers[matcher_index] = replace(matchers[matcher_index], enabled=enabled)
        updated_rule = replace(rule, matchers=tuple(matchers), match_any=(), match=None)
        updated = list(rules.rules)
        updated[index] = updated_rule
        action = "Enabled" if enabled else "Disabled"
        return self._save_rules(rules, tuple(updated), rule_id, f"{action} Matcher in")

    def remove_matcher(self, rule_id: str, matcher_id: str) -> RoutingRuleMutationResult:
        rules = self.load()
        index = self._index(rules, rule_id)
        rule = rules.rules[index]
        self._matcher_index(rule, matcher_id)
        updated_rule = replace(
            rule,
            matchers=tuple(matcher for matcher in rule.matchers if matcher.id != matcher_id),
            match_any=(),
            match=None,
        )
        updated = list(rules.rules)
        updated[index] = updated_rule
        return self._save_rules(rules, tuple(updated), rule_id, "Removed Matcher from")

    def convert_matcher_to_manual(self, rule_id: str, matcher_id: str) -> RoutingRuleMutationResult:
        rules = self.load()
        index = self._index(rules, rule_id)
        rule = rules.rules[index]
        matcher_index = self._matcher_index(rule, matcher_id)
        matchers = list(rule.matchers)
        matchers[matcher_index] = replace(matchers[matcher_index], origin=MatcherOrigin.MANUAL, learned_for=None)
        updated_rule = replace(rule, matchers=tuple(matchers), match_any=(), match=None)
        updated = list(rules.rules)
        updated[index] = updated_rule
        return self._save_rules(rules, tuple(updated), rule_id, "Converted Matcher to manual in")

    def revalidate_matcher(
        self,
        rule_id: str,
        matcher_id: str,
        *,
        expected_classification_fingerprint: str,
    ) -> RoutingRuleMutationResult:
        rules = self.load()
        index = self._index(rules, rule_id)
        rule = rules.rules[index]
        if rule.action is RuleAction.DELETE:
            raise RoutingConfigError("DELETE Rules cannot revalidate learned Matchers")
        current_fingerprint = rule.classification_fingerprint(rules.default_match_at)
        if expected_classification_fingerprint != current_fingerprint:
            raise RoutingConfigError("Rule definition changed during Matcher revalidation")
        matcher_index = self._matcher_index(rule, matcher_id)
        matcher = rule.matchers[matcher_index]
        matchers = list(rule.matchers)
        matchers[matcher_index] = replace(
            matcher,
            origin=MatcherOrigin.LEARNED,
            learned_for=current_fingerprint,
        )
        updated_rule = replace(rule, matchers=tuple(matchers), match_any=(), match=None)
        updated = list(rules.rules)
        updated[index] = updated_rule
        return self._save_rules(rules, tuple(updated), rule_id, "Revalidated Matcher in")

    def add_learned_matcher(
        self,
        rule_id: str,
        matcher: RuleMatch,
        *,
        source_folder: str,
        expected_rules_fingerprint: str,
    ) -> RoutingRuleMutationResult:
        rules = self.load()
        self._check_fingerprint(rules, expected_rules_fingerprint)
        index = self._index(rules, rule_id)
        current = rules.rules[index]
        digest = hashlib.sha256(
            json.dumps(matcher.as_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()[:8]
        return self.add_matcher(
            rule_id,
            RuleMatcher(
                id=f"learned-{digest}",
                enabled=True,
                origin=MatcherOrigin.LEARNED,
                match=matcher,
                learned_for=current.classification_fingerprint(rules.default_match_at),
            ),
            source_folder=source_folder,
            expected_rules_fingerprint=expected_rules_fingerprint,
        )

    def merge_learned_matchers(
        self,
        proposals: tuple[tuple[str, RuleMatcher], ...],
        *,
        source_folder: str,
        expected_rules_fingerprint: str,
    ) -> RoutingRuleMutationResult:
        rules = self.load()
        self._check_fingerprint(rules, expected_rules_fingerprint)
        if not proposals:
            return RoutingRuleMutationResult(rules, None, "No learned Matchers to merge.")
        updated = list(rules.rules)
        for rule_id, matcher in proposals:
            index = next((i for i, rule in enumerate(updated) if rule.id == rule_id), None)
            if index is None:
                raise RoutingConfigError(f"rule not found: {rule_id}")
            rule = updated[index]
            if (
                matcher.origin is not MatcherOrigin.LEARNED
                or not rule.has_jev_fallback
                or rule.action is RuleAction.DELETE
            ):
                raise RoutingConfigError(
                    "automatically learned Matchers may only be merged into non-DELETE semantic Rules"
                )
            if matcher.learned_for != rule.classification_fingerprint(rules.default_match_at):
                raise RoutingConfigError("learned Matcher fingerprint does not match the current Rule definition")
            if any(existing.id == matcher.id for existing in rule.matchers):
                raise RoutingConfigError(f"duplicate Matcher ID in rule {rule_id}: {matcher.id}")
            for earlier in updated[:index]:
                if (
                    earlier.enabled
                    and earlier.applies_to_source(source_folder)
                    and any(
                        existing.match == matcher.match for existing in earlier.enabled_matchers(rules.default_match_at)
                    )
                ):
                    raise RoutingConfigError(f"matcher conflicts with higher-priority rule {earlier.id}")
            if any(existing.match == matcher.match for existing in rule.matchers):
                raise RoutingConfigError(f"matcher condition is already attached to rule {rule_id}")
            for other in updated:
                if other.id != rule_id and any(existing.match == matcher.match for existing in other.matchers):
                    raise RoutingConfigError(f"matcher condition is already attached to rule {other.id}")
            updated[index] = replace(rule, matchers=(*rule.matchers, matcher), match_any=(), match=None)
        return self._save(
            replace(rules, rules=tuple(updated)),
            proposals[0][0],
            "Merged learned Matchers into",
        )

    def set_enabled(self, rule_id: str, enabled: bool) -> RoutingRuleMutationResult:
        rules = self.load()
        index = self._index(rules, rule_id)
        updated = list(rules.rules)
        updated[index] = replace(rules.rules[index], enabled=enabled)
        action = "Enabled" if enabled else "Disabled"
        return self._save_rules(rules, tuple(updated), rule_id, action)

    def move(self, rule_id: str, offset: int) -> RoutingRuleMutationResult:
        if isinstance(offset, bool) or offset not in {-1, 1}:
            raise RoutingConfigError("rule move offset must be -1 or 1")
        rules = self.load()
        index = self._index(rules, rule_id)
        target = index + offset
        if not 0 <= target < len(rules.rules):
            return RoutingRuleMutationResult(rules, None, f"Rule {rule_id} is already at that end of the order.")
        updated = list(rules.rules)
        updated[index], updated[target] = updated[target], updated[index]
        return self._save_rules(rules, tuple(updated), rule_id)

    def remove(self, rule_id: str) -> RoutingRuleMutationResult:
        rules = self.load()
        self._index(rules, rule_id)
        updated = tuple(rule for rule in rules.rules if rule.id != rule_id)
        return self._save_rules(rules, updated, rule_id, "Removed")

    def set_fallback_destination(self, destination: str | None) -> RoutingRuleMutationResult:
        rules = self.load()
        updated = replace(rules, fallback_destination=destination)
        return self._save(updated, None, "Updated fallback destination")

    @staticmethod
    def _check_fingerprint(rules: RuleSet, expected: str | None) -> None:
        if expected is not None and rules_content_fingerprint(rules) != expected:
            raise RoutingConfigError("rules changed after proposal; analyze the selected message again")

    @staticmethod
    def _index(rules: RuleSet, rule_id: str) -> int:
        for index, rule in enumerate(rules.rules):
            if rule.id == rule_id:
                return index
        raise RoutingConfigError(f"rule not found: {rule_id}")

    @staticmethod
    def _matcher_index(rule: RoutingRule, matcher_id: str) -> int:
        for index, matcher in enumerate(rule.matchers):
            if matcher.id == matcher_id:
                return index
        raise RoutingConfigError(f"Matcher not found in rule {rule.id}: {matcher_id}")

    def _save_rules(
        self,
        rules: RuleSet,
        updated: tuple[RoutingRule, ...],
        rule_id: str | None,
        action: str = "Updated",
    ) -> RoutingRuleMutationResult:
        return self._save(replace(rules, rules=updated), rule_id, action)

    def _save(self, rules: RuleSet, rule_id: str | None, action: str = "Updated") -> RoutingRuleMutationResult:
        write_routing_rules(rules, self.path)
        return RoutingRuleMutationResult(rules, rule_id, f"{action} routing rules.")
