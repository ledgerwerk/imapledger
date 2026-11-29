from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from typing import Any, Literal

from ..learning_store import LearningRecord, LearningStore, default_learning_path
from ..message import MailMessage
from ..routing_actions import RuleAction
from ..routing_config import (
    RoutingConfigError,
    RuleMigrationResult,
    migrate_legacy_rules,
    rules_content_fingerprint,
    write_routing_rules,
)
from ..routing_models import MatcherOrigin, RuleMatcher, competing_learning_rules, rule_supports_learning
from ..routing_models import RuleSet as RoutingRuleSet
from ..routing_rule_service import RoutingRuleMutationResult, RoutingRuleService
from ..rule_candidates import RuleCandidate, build_rule_candidates
from ..rule_learning import build_rule_learning_context, learn_existing_rule_proposal
from ..rules import MATCH_FIELDS, RuleError, RuleMatch, describe_match


@dataclass(frozen=True, slots=True)
class RuleMigrationPreview:
    source_digest: str
    result: RuleMigrationResult


class RuleMigrationOperation:
    """Preview schema-1 conversion and reject apply if its input changed."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def preview(self) -> RuleMigrationPreview:
        try:
            source = self.path.read_bytes()
            result = migrate_legacy_rules(self.path, apply=False)
            if self.path.read_bytes() != source:
                raise RoutingConfigError("rules file changed during migration preview; preview again")
        except OSError as exc:
            raise RoutingConfigError(f"could not read rules file {self.path}: {exc}") from exc
        return RuleMigrationPreview(sha256(source).hexdigest(), result)

    def apply(self, preview: RuleMigrationPreview, *, allow_delete: bool = False) -> RuleMigrationResult:
        if any(rule.action is RuleAction.DELETE for rule in preview.result.rules.rules) and not allow_delete:
            raise RoutingConfigError("migration creates a destructive DELETE rule; authorize deletion before applying")
        try:
            current = self.path.read_bytes()
        except OSError as exc:
            raise RoutingConfigError(f"could not read rules file {self.path}: {exc}") from exc
        if sha256(current).hexdigest() != preview.source_digest:
            raise RoutingConfigError("rules file changed after migration preview; preview again before applying")
        write_routing_rules(preview.result.rules, self.path)
        return RuleMigrationResult(preview.result.rules, preview.result.source_schema, True)


@dataclass(frozen=True, slots=True)
class RuleLearningPreview:
    target_rule_id: str
    base_rules_fingerprint: str
    source_folder: str
    uid: int
    semantic_fit: float | None
    selected_candidate: RuleCandidate | None
    candidate_confidence: float | None
    safe_probability: float | None
    proposed_matcher: RuleMatch | None
    status: Literal["auto", "review", "no-safe-candidate", "message-does-not-fit-rule", "conflict"]
    conflict_rule_id: str | None = None
    target_rule_context: dict[str, object] | None = None
    model: str | None = None
    request_id: str | None = None
    exclusive_probability: float | None = None


class RuleLearningOperation:
    """Propose and save a safe deterministic Matcher for an existing Rule."""

    def propose(
        self,
        message: MailMessage,
        *,
        folder: str,
        target_rule_id: str,
        existing_rules: RoutingRuleSet,
        jev_factory: Callable[[], Any] | None = None,
    ) -> RuleLearningPreview:
        target_index = next(
            (index for index, rule in enumerate(existing_rules.rules) if rule.id == target_rule_id),
            None,
        )
        if target_index is None:
            raise RoutingConfigError(f"rule not found: {target_rule_id}")
        target = existing_rules.rules[target_index]
        if not rule_supports_learning(target):
            raise RoutingConfigError("learning requires a Rule with a JEV fallback and a non-DELETE action")
        candidates = tuple(
            candidate for candidate in build_rule_candidates(message) if candidate.match not in target.match_any
        )
        proposal = learn_existing_rule_proposal(
            message=message,
            target_rule=target,
            competing_rules=competing_learning_rules(target, existing_rules),
            candidates=candidates,
            match_threshold=target.match_at if target.match_at is not None else existing_rules.default_match_at,
            policy=existing_rules.learning_policy,
            jev_factory=jev_factory,
        )
        status = proposal.status
        conflict_rule_id = None
        if proposal.candidate is not None and status in {"auto", "review"}:
            for earlier in existing_rules.rules[:target_index]:
                if (
                    earlier.enabled
                    and earlier.applies_to_source(folder)
                    and proposal.candidate.match in earlier.match_any
                ):
                    status = "conflict"
                    conflict_rule_id = earlier.id
                    break
        return RuleLearningPreview(
            target_rule_id=target_rule_id,
            base_rules_fingerprint=rules_content_fingerprint(existing_rules),
            source_folder=folder,
            uid=message.uid,
            semantic_fit=proposal.semantic_fit,
            selected_candidate=proposal.candidate,
            candidate_confidence=proposal.candidate_confidence,
            safe_probability=proposal.safe_probability,
            exclusive_probability=proposal.exclusive_probability,
            proposed_matcher=proposal.candidate.match if proposal.candidate is not None else None,
            status=status,
            conflict_rule_id=conflict_rule_id,
            target_rule_context=build_rule_learning_context(target).to_dict(),
            model=proposal.model,
            request_id=proposal.request_id,
        )

    def save(
        self,
        preview: RuleLearningPreview,
        service: RoutingRuleService,
        *,
        accept_review: bool = False,
    ) -> RoutingRuleMutationResult:
        if preview.conflict_rule_id is not None:
            raise RoutingConfigError(f"matcher is already attached to higher-priority rule {preview.conflict_rule_id}")
        if preview.proposed_matcher is None:
            raise RoutingConfigError("learning proposal has no Matcher candidate to save")
        if preview.status == "review" and not accept_review:
            raise RoutingConfigError("review proposal requires explicit human acceptance")
        if preview.status != "auto" and not (preview.status == "review" and accept_review):
            raise RoutingConfigError("only auto or explicitly accepted review proposals can be saved")
        return service.add_learned_matcher(
            preview.target_rule_id,
            preview.proposed_matcher,
            source_folder=preview.source_folder,
            expected_rules_fingerprint=preview.base_rules_fingerprint,
        )


@dataclass(frozen=True, slots=True)
class MatcherStatus:
    rule_id: str
    matcher: RuleMatcher
    state: Literal["enabled", "disabled", "stale"]
    description: str


class MatcherManagementOperation:
    """Shared Rule-owned Matcher lifecycle operations for CLI and TUI."""

    def __init__(
        self,
        service: RoutingRuleService,
        *,
        account_key: str = "default",
        learning_store: LearningStore | None = None,
        learning_path: Path | None = None,
    ) -> None:
        self.service = service
        self.account_key = account_key
        self.learning_store = learning_store
        self.learning_path = learning_path

    def list(self, rule_id: str) -> tuple[MatcherStatus, ...]:
        rules = self.service.load()
        rule = next((item for item in rules.rules if item.id == rule_id), None)
        if rule is None:
            raise RoutingConfigError(f"rule not found: {rule_id}")
        rows = []
        for matcher in rule.matchers:
            stale = matcher.is_stale(rule, rules.default_match_at)
            state = "stale" if stale else "enabled" if matcher.enabled else "disabled"
            rows.append(MatcherStatus(rule_id, matcher, state, describe_match(matcher.match)))
        return tuple(rows)

    def add(self, rule_id: str, matcher_id: str, match: RuleMatch) -> RoutingRuleMutationResult:
        matcher = RuleMatcher(matcher_id, True, MatcherOrigin.MANUAL, match)
        return self.service.add_matcher(rule_id, matcher)

    def update(
        self,
        rule_id: str,
        matcher_id: str,
        replacement_id: str,
        match: RuleMatch,
        *,
        enabled: bool,
    ) -> RoutingRuleMutationResult:
        matcher = RuleMatcher(replacement_id, enabled, MatcherOrigin.MANUAL, match)
        return self.service.update_matcher(rule_id, matcher_id, matcher)

    def set_enabled(self, rule_id: str, matcher_id: str, enabled: bool) -> RoutingRuleMutationResult:
        return self.service.set_matcher_enabled(rule_id, matcher_id, enabled)

    def remove(self, rule_id: str, matcher_id: str, *, suppress: bool = False) -> RoutingRuleMutationResult:
        rules = self.service.load()
        rule = next((item for item in rules.rules if item.id == rule_id), None)
        if rule is None:
            raise RoutingConfigError(f"rule not found: {rule_id}")
        matcher = next((item for item in rule.matchers if item.id == matcher_id), None)
        if matcher is None:
            raise RoutingConfigError(f"matcher not found: {rule_id}/{matcher_id}")
        classification_fingerprint = rule.classification_fingerprint(rules.default_match_at)
        candidate_fingerprint = _matcher_candidate_fingerprint(matcher.match.as_dict())
        if suppress and matcher.origin is not MatcherOrigin.LEARNED:
            raise RoutingConfigError("suppression is only available when deleting a learned Matcher")
        store = self.learning_store
        if suppress:
            store = store or LearningStore(self.learning_path or default_learning_path())
            store.suppress(
                account_key=self.account_key,
                rule_id=rule_id,
                classification_fingerprint=classification_fingerprint,
                candidate_fingerprint=candidate_fingerprint,
                candidate=matcher.match.as_dict(),
            )
        try:
            return self.service.remove_matcher(rule_id, matcher_id)
        except Exception:
            if suppress and store is not None:
                store.forget(
                    account_key=self.account_key,
                    rule_id=rule_id,
                    classification_fingerprint=classification_fingerprint,
                    candidate_fingerprint=candidate_fingerprint,
                )
            raise

    def revalidate(self, rule_id: str, matcher_id: str) -> RoutingRuleMutationResult:
        rules = self.service.load()
        rule = next((item for item in rules.rules if item.id == rule_id), None)
        if rule is None:
            raise RoutingConfigError(f"rule not found: {rule_id}")
        matcher = next((item for item in rule.matchers if item.id == matcher_id), None)
        if matcher is None:
            raise RoutingConfigError(f"matcher not found: {rule_id}/{matcher_id}")
        if matcher.origin is not MatcherOrigin.LEARNED:
            raise RoutingConfigError("only learned Matchers can be revalidated")
        return self.service.revalidate_matcher(
            rule_id,
            matcher_id,
            expected_classification_fingerprint=rule.classification_fingerprint(rules.default_match_at),
        )

    def convert_to_manual(self, rule_id: str, matcher_id: str) -> RoutingRuleMutationResult:
        return self.service.convert_matcher_to_manual(rule_id, matcher_id)


class LearningHistoryOperation:
    """Read learning history and remove explicit candidate suppression."""

    def __init__(
        self,
        account_key: str,
        *,
        learning_store: LearningStore | None = None,
        learning_path: Path | None = None,
    ) -> None:
        self.account_key = account_key
        self.store = learning_store or LearningStore(learning_path or default_learning_path())

    def history(self, rule_id: str | None = None, *, limit: int = 100) -> tuple[LearningRecord, ...]:
        return self.store.history(account_key=self.account_key, rule_id=rule_id, limit=limit)

    def clear_suppression(
        self,
        *,
        rule_id: str,
        classification_fingerprint: str,
        candidate_fingerprint: str,
    ) -> bool:
        return self.store.clear_suppression(
            account_key=self.account_key,
            rule_id=rule_id,
            classification_fingerprint=classification_fingerprint,
            candidate_fingerprint=candidate_fingerprint,
        )


def matcher_values(values: dict[str, str]) -> RuleMatch:
    unknown = set(values) - set(MATCH_FIELDS)
    if unknown:
        raise RoutingConfigError(f"unknown Matcher field(s): {', '.join(sorted(unknown))}")
    try:
        return RuleMatch(**values)
    except RuleError as exc:
        raise RoutingConfigError(str(exc)) from exc


def _matcher_candidate_fingerprint(candidate: dict[str, str]) -> str:
    canonical = json.dumps(candidate, sort_keys=True, separators=(",", ":"))
    return "sha256:" + sha256(canonical.encode("utf-8")).hexdigest()
