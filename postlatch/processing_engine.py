from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from .config import Settings
from .evidence import MailboxContext
from .jev_runtime import new_decision_engine
from .learning_store import LearningDecision, LearningStore
from .mailbox import MailboxItem, MailboxRunMetadata, PartialDeleteError, PartialMoveError, ProcessingMailbox
from .message import MailMessage
from .progress_store import (
    CheckStatus,
    MessageCheck,
    ProgressResumeError,
    ProgressRun,
    ProgressStore,
    RunMode,
    SortDirection,
    account_identity_key,
    check_scope_key,
)
from .routing_actions import RuleAction
from .routing_config import RoutingConfigError, rules_content_fingerprint
from .routing_evaluator import SemanticRoutingEvaluator
from .routing_models import (
    ClassificationMethod,
    EvaluationState,
    LearningMode,
    RoutingModelError,
    RoutingPlan,
    RoutingRule,
    RuleMatcher,
    RuleSet,
    competing_learning_rules,
    rule_supports_learning,
)
from .routing_rule_service import RoutingRuleService
from .rule_candidates import MatcherCandidate, build_rule_candidates
from .rule_discovery import (
    DiscoveryAccumulator,
    DiscoveryCandidateGroup,
    DiscoveryObservation,
    discover_matcher_proposal,
    prioritize_discovery_groups,
)
from .rule_learning import MatcherProposal, learn_matcher_proposal

PROCESSING_BATCH_SIZE = 50

MessageSelection = Literal["continue", "pending", "outdated", "errors", "all"]
RuleRunPurpose = Literal["route", "discover"]


class ProcessingError(RuntimeError):
    """A routing run cannot safely proceed."""


@dataclass(frozen=True, slots=True)
class ProcessedMessage:
    uid: int
    outcome: str
    plan: RoutingPlan | None = None
    destination: str | None = None
    error_code: str | None = None
    applied: bool = False
    confirmed: bool = False

    detail: str | None = None


@dataclass(frozen=True, slots=True)
class LearningEvent:
    uid: int
    rule_id: str
    status: str
    candidate_id: str | None = None
    detail: str | None = None


@dataclass(frozen=True, slots=True)
class ProcessingReport:
    run: ProgressRun
    messages: tuple[ProcessedMessage, ...]
    preview: bool
    retry_only: bool
    exhausted: bool
    stopped_on_ambiguous_move: bool = False
    stopped_by_user: bool = False
    matcher_classifications: int = 0
    jev_classifications: int = 0
    jev_avoided: int = 0
    learning_calls: int = 0
    new_matchers: int = 0
    review_suggestions: int = 0
    rejected_candidates: int = 0
    deferred_learning: int = 0
    learning_events: tuple[LearningEvent, ...] = ()

    discovered_count: int = 0
    skipped_history_count: int = 0
    processed_count: int = 0
    discovery_candidate_groups: int = 0
    discovery_repeated_groups: int = 0
    discovery_conflicts: int = 0
    discovery_checks: int = 0
    discovery_suggestions: int = 0
    discovery_deferred: int = 0
    discovery_proposal_ids: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class _PendingMatcher:
    uid: int
    rule_id: str
    matcher: RuleMatcher
    candidate: MatcherCandidate
    classification_fingerprint: str
    proposal: MatcherProposal


@dataclass(slots=True)
class _LearningRunState:
    rules: RuleSet
    folder: str
    account_key: str
    store: LearningStore
    rules_path: Path | None
    jev_factory: Callable[[], Any]
    enabled_rules: tuple[RoutingRule, ...]
    matcher_classifications: int = 0
    jev_classifications: int = 0
    jev_avoided: int = 0
    learning_calls: int = 0
    new_matchers: int = 0
    review_suggestions: int = 0
    rejected_candidates: int = 0
    deferred_learning: int = 0
    events: list[LearningEvent] = field(default_factory=list)
    pending: list[_PendingMatcher] = field(default_factory=list)

    def observe(self, message: MailMessage, plan: RoutingPlan) -> None:
        if plan.classification_method is ClassificationMethod.MATCHER:
            self.matcher_classifications += 1
            self.jev_avoided += 1
        elif plan.classification_method is ClassificationMethod.JEV:
            self.jev_classifications += 1
        if plan.classification_method is not ClassificationMethod.JEV or plan.winner_rule_id is None:
            return
        target = next((rule for rule in self.enabled_rules if rule.id == plan.winner_rule_id), None)
        if target is None or not rule_supports_learning(target) or target.learning is LearningMode.OFF:
            return
        result = next((item for item in plan.rule_results if item.rule_id == target.id), None)
        confidence = result.confidence if result is not None else None
        if confidence is None or confidence < self.rules.learning_policy.min_semantic_confidence:
            return

        all_candidates = build_rule_candidates(message)
        if not all_candidates:
            self.events.append(LearningEvent(message.uid, target.id, "no_candidate"))
            return
        classification_fingerprint = target.classification_fingerprint(self.rules.default_match_at)
        existing_conditions = {matcher.match for rule in self.rules.rules for matcher in rule.matchers}
        candidates: list[MatcherCandidate] = []
        blocked: list[str] = []
        for candidate in all_candidates:
            if candidate.match in existing_conditions:
                blocked.append("existing")
                continue
            cached = self.store.get(
                account_key=self.account_key,
                rule_id=target.id,
                classification_fingerprint=classification_fingerprint,
                candidate_fingerprint=candidate.fingerprint,
            )
            if cached is not None:
                self.store.touch(cached)
                blocked.append(cached.decision)
                continue
            candidates.append(candidate)
        if not candidates:
            status = (
                "suppressed"
                if "suppressed" in blocked
                else "cached_rejection"
                if "rejected" in blocked
                else "cached_review"
                if "review" in blocked
                else "already_configured"
            )
            self.events.append(LearningEvent(message.uid, target.id, status))
            return
        if self.learning_calls >= self.rules.learning_policy.max_learning_calls_per_run:
            self.deferred_learning += 1
            self.events.append(LearningEvent(message.uid, target.id, "budget_exhausted"))
            return

        self.learning_calls += 1
        try:
            with self.jev_factory() as jev:
                proposal = learn_matcher_proposal(
                    jev,
                    message=message,
                    target_rule=target,
                    competing_rules=competing_learning_rules(target, self.rules),
                    candidates=tuple(candidates),
                    semantic_confidence=confidence,
                    policy=self.rules.learning_policy,
                )
        except Exception as exc:
            self.events.append(LearningEvent(message.uid, target.id, "error", detail=exc.__class__.__name__))
            return

        if proposal.candidate is None:
            self.rejected_candidates += len(candidates)
            for candidate in candidates:
                self._record(target, classification_fingerprint, candidate, "rejected", proposal)
            self.events.append(LearningEvent(message.uid, target.id, "rejected", detail="no suitable candidate"))
            return

        candidate = proposal.candidate
        self._record(target, classification_fingerprint, candidate, "review", proposal)
        if proposal.status == "auto":
            matcher = proposal.to_matcher(
                id=_learned_matcher_id(candidate),
                rule=target,
                default_match_at=self.rules.default_match_at,
            )
            self.pending.append(
                _PendingMatcher(message.uid, target.id, matcher, candidate, classification_fingerprint, proposal)
            )
            self.events.append(LearningEvent(message.uid, target.id, "auto_pending", candidate.id))
        else:
            self.review_suggestions += 1
            self.events.append(LearningEvent(message.uid, target.id, "review", candidate.id))

    def finish(self, *, apply: bool, complete: bool) -> None:
        if not self.pending:
            return
        if not apply or not complete or self.rules_path is None:
            self.review_suggestions += len(self.pending)
            status = "pending_merge" if apply and complete else "review"
            for pending in self.pending:
                self.events.append(LearningEvent(pending.uid, pending.rule_id, status, pending.candidate.id))
            return
        proposals = tuple((item.rule_id, item.matcher) for item in self.pending)
        try:
            RoutingRuleService(self.rules_path).merge_learned_matchers(
                proposals,
                source_folder=self.folder,
                expected_rules_fingerprint=rules_content_fingerprint(self.rules),
            )
        except (RoutingConfigError, OSError) as exc:
            self.review_suggestions += len(self.pending)
            for pending in self.pending:
                self.events.append(
                    LearningEvent(
                        pending.uid,
                        pending.rule_id,
                        "merge_review",
                        pending.candidate.id,
                        exc.__class__.__name__,
                    )
                )
            return
        for pending in self.pending:
            rule = next(rule for rule in self.rules.rules if rule.id == pending.rule_id)
            self._record(
                rule,
                pending.classification_fingerprint,
                pending.candidate,
                "accepted",
                pending.proposal,
            )
            self.events.append(LearningEvent(pending.uid, pending.rule_id, "merged", pending.candidate.id))
        self.new_matchers += len(self.pending)

    def _record(
        self,
        rule: RoutingRule,
        classification_fingerprint: str,
        candidate: MatcherCandidate,
        decision: LearningDecision,
        proposal: MatcherProposal,
    ) -> None:
        self.store.record(
            account_key=self.account_key,
            rule_id=rule.id,
            classification_fingerprint=classification_fingerprint,
            candidate_fingerprint=candidate.fingerprint,
            decision=decision,
            candidate=candidate.match.as_dict(),
            semantic_confidence=proposal.semantic_confidence,
            candidate_confidence=proposal.candidate_confidence,
            safe_probability=proposal.safe_probability,
            exclusive_probability=proposal.exclusive_probability,
            model=proposal.model,
            request_id=proposal.request_id,
        )

    def report_fields(self) -> dict[str, object]:
        return {
            "matcher_classifications": self.matcher_classifications,
            "jev_classifications": self.jev_classifications,
            "jev_avoided": self.jev_avoided,
            "learning_calls": self.learning_calls,
            "new_matchers": self.new_matchers,
            "review_suggestions": self.review_suggestions,
            "rejected_candidates": self.rejected_candidates,
            "deferred_learning": self.deferred_learning,
            "learning_events": tuple(self.events),
        }


def _learned_matcher_id(candidate: MatcherCandidate) -> str:
    encoded = json.dumps(candidate.match.as_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8")
    return "learned-" + hashlib.sha256(encoded).hexdigest()[:8]


@dataclass(slots=True)
class _DiscoveryRunState:
    rules: RuleSet
    folder: str
    uidvalidity: int
    account_key: str
    store: LearningStore
    jev_factory: Callable[[], Any]
    rule_scope: str | None
    accumulator: DiscoveryAccumulator = field(init=False)
    candidate_group_count: int = 0
    repeated_group_count: int = 0
    conflict_count: int = 0
    checks: int = 0
    suggestions: int = 0
    deferred: int = 0
    proposal_ids: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.accumulator = DiscoveryAccumulator(self.rules, folder=self.folder, rule_scope=self.rule_scope)

    def observe(self, message: MailMessage, plan: RoutingPlan) -> None:
        confidence = None
        if plan.classification_method is ClassificationMethod.JEV and plan.winner_rule_id is not None:
            evaluation = next((item for item in plan.rule_results if item.rule_id == plan.winner_rule_id), None)
            confidence = evaluation.confidence if evaluation is not None else None
        self.accumulator.observe(
            DiscoveryObservation(
                folder=self.folder,
                uidvalidity=self.uidvalidity,
                uid=message.uid,
                target_rule_id=plan.winner_rule_id,
                classification_method=plan.classification_method,
                semantic_confidence=confidence,
                message=message,
            )
        )

    def finish(self) -> None:
        groups = self.accumulator.candidate_groups(min_support=self.rules.learning_policy.discovery_min_support)
        self.candidate_group_count = self.accumulator.candidate_group_count
        self.repeated_group_count = len(groups)
        self.conflict_count = self.accumulator.conflict_count
        eligible_groups = []
        for group in groups:
            candidates = tuple(
                evidence
                for evidence in group.candidates
                if self.store.get(
                    account_key=self.account_key,
                    rule_id=group.target_rule_id,
                    classification_fingerprint=evidence.classification_fingerprint,
                    candidate_fingerprint=evidence.candidate.fingerprint,
                )
                is None
            )
            if candidates:
                eligible_groups.append(
                    group
                    if len(candidates) == len(group.candidates)
                    else DiscoveryCandidateGroup(group.target_rule_id, group.supporting_refs, candidates)
                )

        selected, deferred = prioritize_discovery_groups(
            tuple(eligible_groups),
            max_checks_per_run=self.rules.learning_policy.max_discovery_checks_per_run,
        )
        self.deferred = len(deferred)
        for group in selected:
            self.checks += 1
            target = next(rule for rule in self.rules.rules if rule.id == group.target_rule_id)
            try:
                with self.jev_factory() as jev:
                    proposal = discover_matcher_proposal(
                        jev,
                        target_rule=target,
                        competing_rules=competing_learning_rules(target, self.rules),
                        candidates=group.candidates,
                        policy=self.rules.learning_policy,
                    )
            except Exception:
                self.conflict_count += 1
                continue
            if proposal.status != "review" or proposal.candidate is None:
                self.conflict_count += proposal.status == "conflict"
                continue
            evidence = next(
                item for item in group.candidates if item.candidate.fingerprint == proposal.candidate.fingerprint
            )
            record = self.store.record_discovery_suggestion(
                account_key=self.account_key,
                rule_id=target.id,
                target_action=target.action.value,
                classification_fingerprint=evidence.classification_fingerprint,
                candidate_fingerprint=evidence.candidate.fingerprint,
                candidate=evidence.candidate.match.as_dict(),
                support_count=evidence.support_count,
                sample_match_count=evidence.sample_match_count,
                candidate_confidence=proposal.candidate_confidence,
                safe_probability=proposal.safe_probability,
                exclusive_probability=proposal.exclusive_probability,
                model=proposal.model,
                request_id=proposal.request_id,
                evidence=tuple(
                    {
                        "source_folder": example.ref.folder,
                        "uidvalidity": example.ref.uidvalidity,
                        "uid": example.ref.uid,
                        "jev_rule_id": example.jev_rule_id,
                        "semantic_confidence": example.semantic_confidence,
                        "from_address": example.from_address,
                        "subject": example.subject,
                    }
                    for example in evidence.examples
                ),
            )
            if record.status == "review":
                self.suggestions += 1
                self.proposal_ids.append(record.proposal_id)

    def report_fields(self) -> dict[str, object]:
        return {
            "discovery_candidate_groups": self.candidate_group_count,
            "discovery_repeated_groups": self.repeated_group_count,
            "discovery_conflicts": self.conflict_count,
            "discovery_checks": self.checks,
            "discovery_suggestions": self.suggestions,
            "discovery_deferred": self.deferred,
            "discovery_proposal_ids": tuple(self.proposal_ids),
        }


class ProcessingEngine:
    def __init__(
        self,
        *,
        settings: Settings,
        rules: RuleSet,
        progress_store: ProgressStore,
        account_key: str | None = None,
        learning_store: LearningStore | None = None,
        learning_db: Path | None = None,
        rules_path: Path | None = None,
        learning_jev_factory: Callable[[], Any] | None = None,
    ) -> None:
        self.settings = settings
        self.rules = rules
        self.progress_store = progress_store
        self.account_key = account_key or account_identity_key(settings)
        self._learning_store = learning_store
        self._learning_db = learning_db
        self._rules_path = Path(rules_path) if rules_path is not None else None
        self._learning_jev_factory = learning_jev_factory if learning_jev_factory is not None else new_decision_engine

    def _new_learning_state(self, folder: str, rule_scope: str | None) -> _LearningRunState | None:
        enabled_rules = self.rules.enabled_rules(folder)
        eligible_rules = (
            enabled_rules if rule_scope is None else tuple(rule for rule in enabled_rules if rule.id == rule_scope)
        )
        if not any(rule_supports_learning(rule) and rule.learning is not LearningMode.OFF for rule in eligible_rules):
            return None
        store = self._learning_store or LearningStore(self._learning_db)
        return _LearningRunState(
            rules=self.rules,
            folder=folder,
            account_key=self.account_key,
            store=store,
            rules_path=self._rules_path,
            jev_factory=self._learning_jev_factory,
            enabled_rules=enabled_rules,
        )

    def _new_discovery_state(
        self,
        folder: str,
        rule_scope: str | None,
        uidvalidity: int,
    ) -> _DiscoveryRunState | None:
        eligible_rules = self.rules.enabled_rules(folder)
        if rule_scope is not None:
            eligible_rules = tuple(rule for rule in eligible_rules if rule.id == rule_scope)
        if not any(rule_supports_learning(rule) and rule.learning is not LearningMode.OFF for rule in eligible_rules):
            return None
        store = self._learning_store or LearningStore(self._learning_db)
        return _DiscoveryRunState(
            rules=self.rules,
            folder=folder,
            uidvalidity=uidvalidity,
            account_key=self.account_key,
            store=store,
            jev_factory=self._learning_jev_factory,
            rule_scope=rule_scope,
        )

    def run(
        self,
        mailbox: ProcessingMailbox,
        *,
        apply: bool,
        allow_delete: bool = False,
        limit: int | None = None,
        rule_scope: str | None = None,
        sort_direction: SortDirection = "newest",
        new_run: bool = False,
        retry_errors: bool = False,
        message_selection: MessageSelection = "continue",
        purpose: RuleRunPurpose = "route",
        on_result: Callable[[ProcessedMessage, ProgressRun], None] | None = None,
        should_stop: Callable[[], bool] | None = None,
    ) -> ProcessingReport:
        """Process UIDs in order. Result callbacks run on this thread and propagate exceptions."""
        if purpose not in {"route", "discover"}:
            raise ValueError(f"unsupported rule-run purpose: {purpose}")
        if purpose == "discover" and apply:
            raise ValueError("Matcher discovery is read-only")
        if message_selection not in ("continue", "pending", "outdated", "errors", "all"):
            raise ProcessingError(f"unsupported message selection: {message_selection}")
        if not isinstance(allow_delete, bool):
            raise ValueError("allow_delete must be a boolean")
        if limit is not None and (isinstance(limit, bool) or not isinstance(limit, int) or limit < 1):
            raise ValueError("message limit must be a positive integer")
        if sort_direction not in {"oldest", "newest"}:
            raise ValueError("sort direction must be oldest or newest")
        if new_run and retry_errors:
            raise ProcessingError("--new-run cannot be combined with --retry-errors")
        if retry_errors and not apply:
            raise ProcessingError("--retry-errors requires --apply")
        if allow_delete and not apply:
            raise ProcessingError("--allow-delete requires apply mode")

        folder = mailbox.folder
        mode: RunMode = "single-rule" if rule_scope is not None else "full"
        config_store_folder = self.settings.config_store.folder if self.settings.config_store is not None else None
        try:
            self.rules.validate_destinations(folder, config_store_folder=config_store_folder)
        except RoutingModelError as exc:
            raise ProcessingError(str(exc)) from exc
        if rule_scope is not None and not any(rule.id == rule_scope for rule in self.rules.enabled_rules(folder)):
            raise ProcessingError(f"enabled rule not found for source {folder}: {rule_scope}")

        destinations = self._destinations(folder, rule_scope)
        metadata = mailbox.metadata()
        if apply:
            if not mailbox.writable:
                raise ProcessingError("apply requires a writable processing mailbox")
            for destination in destinations:
                mailbox.validate_destination(destination)

        evaluator = SemanticRoutingEvaluator(
            context=MailboxContext(source_folder=folder),
            config_store_folder=config_store_folder,
        )
        with evaluator:
            fingerprint = evaluator.fingerprint(self.rules)
            if retry_errors:
                return self._retry(
                    mailbox,
                    evaluator,
                    fingerprint=fingerprint,
                    mode=mode,
                    allow_delete=allow_delete,
                    rule_scope=rule_scope,
                    sort_direction=sort_direction,
                    limit=limit,
                    metadata=metadata,
                    on_result=on_result,
                    should_stop=should_stop,
                )
            run = self.progress_store.begin_run(
                account_key=self.account_key,
                source_folder=folder,
                uidvalidity=metadata.uidvalidity,
                high_watermark_uid=metadata.high_watermark_uid,
                rules_fingerprint=fingerprint,
                mode=mode,
                rule_scope=rule_scope,
                sort_direction=sort_direction,
                new_run=new_run,
            )
            learning_state = self._new_learning_state(folder, rule_scope) if purpose == "route" else None
            discovery_state = (
                self._new_discovery_state(folder, rule_scope, run.uidvalidity) if purpose == "discover" else None
            )
            return self._scan(
                mailbox,
                evaluator,
                run=run,
                rule_scope=rule_scope,
                apply=apply,
                allow_delete=allow_delete,
                limit=limit,
                message_selection=message_selection,
                on_result=on_result,
                should_stop=should_stop,
                learning_state=learning_state,
                discovery_state=discovery_state,
            )

    def _scan(
        self,
        mailbox: ProcessingMailbox,
        evaluator: SemanticRoutingEvaluator,
        *,
        run: ProgressRun,
        rule_scope: str | None,
        message_selection: MessageSelection,
        apply: bool,
        allow_delete: bool,
        limit: int | None,
        on_result: Callable[[ProcessedMessage, ProgressRun], None] | None,
        should_stop: Callable[[], bool] | None,
        discovery_state: _DiscoveryRunState | None,
        learning_state: _LearningRunState | None,
    ) -> ProcessingReport:
        messages: list[ProcessedMessage] = []
        processed = 0
        discovered = 0
        skipped_history = 0
        scan_cursor: int | None = None
        exhausted = False
        stopped = False
        stopped_by_user = False
        scope_key = check_scope_key(rule_scope)
        while limit is None or processed < limit:
            uids = mailbox.find_next_uids(
                cursor_uid=scan_cursor,
                high_watermark_uid=run.high_watermark_uid,
                lower_bound_uid=0,
                limit=PROCESSING_BATCH_SIZE,
                direction=run.sort_direction,
            )
            if not uids:
                exhausted = True
                break
            scan_cursor = uids[-1]
            discovered += len(uids)

            if message_selection == "all":
                checks: dict[int, MessageCheck] = {}
            else:
                checks = self.progress_store.checks_for_uids(
                    account_key=self.account_key,
                    source_folder=mailbox.folder,
                    uidvalidity=run.uidvalidity,
                    scope_key=scope_key,
                    uids=uids,
                )
            eligible = [
                uid
                for uid in uids
                if _is_eligible(
                    check=checks.get(uid),
                    selection=message_selection,
                    current_fingerprint=run.rules_fingerprint,
                )
            ]
            eligible_count = len(eligible)
            skipped_history += len(uids) - eligible_count
            limit_deferred = False
            if limit is not None:
                remaining = limit - processed
                limit_deferred = eligible_count > remaining
                eligible = eligible[:remaining]

            items = (
                {
                    item.uid: item
                    for item in mailbox.fetch_items(tuple(eligible), high_watermark_uid=run.high_watermark_uid)
                }
                if eligible
                else {}
            )
            for uid in eligible:
                if should_stop is not None and should_stop():
                    stopped = True
                    stopped_by_user = True
                    break
                item = items.get(uid, MailboxItem(uid, skip_reason="message disappeared before body fetch"))
                result, run, stop = self._process_one(
                    mailbox,
                    evaluator,
                    item,
                    run=run,
                    rule_scope=rule_scope,
                    apply=apply,
                    allow_delete=allow_delete,
                    learning_state=learning_state,
                    discovery_state=discovery_state,
                )
                self.progress_store.upsert_check(
                    _message_check_from_result(
                        result,
                        run=run,
                        scope_key=scope_key,
                        checked_at=datetime.now(timezone.utc).isoformat(timespec="microseconds"),
                        apply=apply,
                    )
                )
                messages.append(result)
                processed += 1
                if on_result is not None:
                    on_result(result, run)
                if stop:
                    stopped = True
                    break
            if stopped:
                break
            if len(uids) < PROCESSING_BATCH_SIZE and not limit_deferred:
                exhausted = True
                break

        complete = exhausted and not stopped
        if apply and complete:
            run = self.progress_store.complete_run(run.id)
        if learning_state is not None:
            learning_state.finish(apply=apply, complete=complete)
        if discovery_state is not None:
            discovery_state.finish()
        discovery_fields = discovery_state.report_fields() if discovery_state is not None else {}
        learning_fields = (
            learning_state.report_fields()
            if learning_state is not None
            else {
                "matcher_classifications": sum(
                    message.plan is not None and message.plan.classification_method is ClassificationMethod.MATCHER
                    for message in messages
                ),
                "jev_classifications": sum(
                    message.plan is not None and message.plan.classification_method is ClassificationMethod.JEV
                    for message in messages
                ),
                "jev_avoided": sum(
                    message.plan is not None and message.plan.classification_method is ClassificationMethod.MATCHER
                    for message in messages
                ),
            }
        )
        return ProcessingReport(
            run=run,
            messages=tuple(messages),
            preview=not apply,
            retry_only=False,
            exhausted=exhausted,
            stopped_on_ambiguous_move=stopped and not stopped_by_user,
            stopped_by_user=stopped_by_user,
            discovered_count=discovered,
            skipped_history_count=skipped_history,
            processed_count=processed,
            **learning_fields,
            **discovery_fields,
        )

    def _process_one(
        self,
        mailbox: ProcessingMailbox,
        evaluator: SemanticRoutingEvaluator,
        item: MailboxItem,
        *,
        run: ProgressRun,
        rule_scope: str | None,
        apply: bool,
        allow_delete: bool,
        learning_state: _LearningRunState | None = None,
        discovery_state: _DiscoveryRunState | None = None,
    ) -> tuple[ProcessedMessage, ProgressRun, bool]:
        uid = item.uid
        if item.message is None:
            if item.skip_reason is not None and "disappeared" in item.skip_reason:
                outcome = "reconciled_missing"
                code = None
            else:
                outcome = "error"
                code = "MessageUnavailable"
            if apply:
                run = self.progress_store.record_result(run.id, uid=uid, outcome=outcome, error_code=code)
            return ProcessedMessage(uid, outcome, error_code=code), run, False

        try:
            plan = evaluator.plan(mailbox.folder, item.message, self.rules, rule_scope=rule_scope)
        except Exception as exc:
            code = _safe_error_code(exc)
            if apply:
                run = self.progress_store.record_result(run.id, uid=uid, outcome="error", error_code=code)
            return ProcessedMessage(uid, "error", error_code=code), run, False

        if not _plan_matches_run(
            plan,
            folder=mailbox.folder,
            uid=uid,
            run=run,
            rule_scope=rule_scope,
            message=item.message,
            rules=self.rules,
        ):
            if apply:
                run = self.progress_store.record_result(
                    run.id,
                    uid=uid,
                    outcome="error",
                    error_code="InvalidRoutingPlan",
                )
            return ProcessedMessage(uid, "error", plan=plan, error_code="InvalidRoutingPlan"), run, False

        if learning_state is not None:
            learning_state.observe(item.message, plan)

        if any(result.state is EvaluationState.ERROR for result in plan.rule_results):
            if apply:
                run = self.progress_store.record_result(
                    run.id,
                    uid=uid,
                    outcome="error",
                    winner_rule_id=None,
                    error_code="RuleEvaluationError",
                    model=plan.model,
                    request_id=plan.request_id,
                )
            return ProcessedMessage(uid, "error", plan=plan, error_code="RuleEvaluationError"), run, False

        if discovery_state is not None:
            discovery_state.observe(item.message, plan)
        action = plan.configured_action
        if plan.winner_rule_id is None or action is None:
            if apply:
                run = self.progress_store.record_result(
                    run.id,
                    uid=uid,
                    outcome="no_match",
                    model=plan.model,
                    request_id=plan.request_id,
                )
            return ProcessedMessage(uid, "no_match", plan=plan), run, False

        if action is RuleAction.KEEP:
            if apply:
                run = self.progress_store.record_result(
                    run.id,
                    uid=uid,
                    outcome="kept",
                    winner_rule_id=plan.winner_rule_id,
                    configured_action=action,
                    applied=True,
                    confirmed=True,
                    model=plan.model,
                    request_id=plan.request_id,
                )
            return (
                ProcessedMessage(
                    uid,
                    "kept",
                    plan=plan,
                    applied=apply,
                    confirmed=apply,
                    detail="Message kept in place; no mailbox mutation was required.",
                ),
                run,
                False,
            )

        if action is RuleAction.MOVE:
            destination = plan.destination
            if destination is None:
                return self._invalid_plan_result(run, uid, plan, apply)
            if destination == mailbox.folder:
                if apply:
                    run = self.progress_store.record_result(
                        run.id,
                        uid=uid,
                        outcome="already_there",
                        winner_rule_id=plan.winner_rule_id,
                        configured_action=action,
                        destination=destination,
                        applied=True,
                        confirmed=True,
                        model=plan.model,
                        request_id=plan.request_id,
                    )
                return (
                    ProcessedMessage(
                        uid,
                        "already_there",
                        plan=plan,
                        destination=destination,
                        applied=apply,
                        confirmed=apply,
                    ),
                    run,
                    False,
                )
            if not apply:
                return ProcessedMessage(uid, "would_move", plan=plan, destination=destination), run, False
            try:
                moved = mailbox.move_uid(uid, destination)
            except PartialMoveError:
                run = self.progress_store.record_result(
                    run.id,
                    uid=uid,
                    outcome="error",
                    winner_rule_id=plan.winner_rule_id,
                    configured_action=action,
                    destination=destination,
                    model=plan.model,
                    request_id=plan.request_id,
                    error_code="PartialMoveError",
                )
                return (
                    ProcessedMessage(uid, "error", plan=plan, destination=destination, error_code="PartialMoveError"),
                    run,
                    True,
                )
            except Exception as exc:
                code = _safe_error_code(exc)
                run = self.progress_store.record_result(
                    run.id,
                    uid=uid,
                    outcome="error",
                    winner_rule_id=plan.winner_rule_id,
                    configured_action=action,
                    destination=destination,
                    model=plan.model,
                    request_id=plan.request_id,
                    error_code=code,
                )
                return ProcessedMessage(uid, "error", plan=plan, destination=destination, error_code=code), run, False
            if uid not in moved.moved:
                run = self.progress_store.record_result(
                    run.id,
                    uid=uid,
                    outcome="error",
                    winner_rule_id=plan.winner_rule_id,
                    configured_action=action,
                    destination=destination,
                    model=plan.model,
                    request_id=plan.request_id,
                    error_code="MoveUnconfirmed",
                )
                return (
                    ProcessedMessage(uid, "error", plan=plan, destination=destination, error_code="MoveUnconfirmed"),
                    run,
                    True,
                )
            outcome = "moved"
        else:
            if not allow_delete:
                detail = "DELETE requires explicit --allow-delete authorization; no changes made."
                if apply:
                    run = self.progress_store.record_result(
                        run.id,
                        uid=uid,
                        outcome="blocked",
                        winner_rule_id=plan.winner_rule_id,
                        configured_action=action,
                        error_code="DeleteAuthorizationRequired",
                        detail=detail,
                        model=plan.model,
                        request_id=plan.request_id,
                    )
                return (
                    ProcessedMessage(
                        uid,
                        "blocked" if apply else "would_delete",
                        plan=plan,
                        error_code="DeleteAuthorizationRequired" if apply else None,
                        detail=detail if apply else None,
                    ),
                    run,
                    False,
                )
            if not apply:
                return ProcessedMessage(uid, "would_delete", plan=plan), run, False
            try:
                deleted = mailbox.delete_uid(uid)
            except PartialDeleteError:
                run = self.progress_store.record_result(
                    run.id,
                    uid=uid,
                    outcome="error",
                    winner_rule_id=plan.winner_rule_id,
                    configured_action=action,
                    model=plan.model,
                    request_id=plan.request_id,
                    error_code="PartialDeleteError",
                )
                return ProcessedMessage(uid, "error", plan=plan, error_code="PartialDeleteError"), run, True
            except Exception as exc:
                code = _safe_error_code(exc)
                run = self.progress_store.record_result(
                    run.id,
                    uid=uid,
                    outcome="error",
                    winner_rule_id=plan.winner_rule_id,
                    configured_action=action,
                    model=plan.model,
                    request_id=plan.request_id,
                    error_code=code,
                )
                return ProcessedMessage(uid, "error", plan=plan, error_code=code), run, False
            if uid not in deleted.deleted:
                run = self.progress_store.record_result(
                    run.id,
                    uid=uid,
                    outcome="error",
                    winner_rule_id=plan.winner_rule_id,
                    configured_action=action,
                    model=plan.model,
                    request_id=plan.request_id,
                    error_code="DeleteUnconfirmed",
                )
                return ProcessedMessage(uid, "error", plan=plan, error_code="DeleteUnconfirmed"), run, True
            outcome = "deleted"

        run = self.progress_store.record_result(
            run.id,
            uid=uid,
            outcome=outcome,
            winner_rule_id=plan.winner_rule_id,
            configured_action=action,
            destination=plan.destination,
            applied=True,
            confirmed=True,
            model=plan.model,
            request_id=plan.request_id,
        )
        return (
            ProcessedMessage(
                uid,
                outcome,
                plan=plan,
                destination=plan.destination,
                applied=True,
                confirmed=True,
            ),
            run,
            False,
        )

    def _invalid_plan_result(
        self,
        run: ProgressRun,
        uid: int,
        plan: RoutingPlan,
        apply: bool,
    ) -> tuple[ProcessedMessage, ProgressRun, bool]:
        if apply:
            run = self.progress_store.record_result(
                run.id,
                uid=uid,
                outcome="error",
                error_code="InvalidRoutingPlan",
            )
        return ProcessedMessage(uid, "error", plan=plan, error_code="InvalidRoutingPlan"), run, False

    def _retry(
        self,
        mailbox: ProcessingMailbox,
        evaluator: SemanticRoutingEvaluator,
        *,
        fingerprint: str,
        mode: RunMode,
        rule_scope: str | None,
        sort_direction: SortDirection,
        limit: int | None,
        metadata: MailboxRunMetadata,
        on_result: Callable[[ProcessedMessage, ProgressRun], None] | None,
        should_stop: Callable[[], bool] | None,
        allow_delete: bool,
    ) -> ProcessingReport:
        candidates = self.progress_store.list_runs(
            account_key=self.account_key,
            source_folder=mailbox.folder,
            limit=1000,
        )
        run = next(
            (
                candidate
                for candidate in candidates
                if candidate.mode == mode
                and candidate.rule_scope == rule_scope
                and candidate.rules_fingerprint == fingerprint
                and candidate.status in {"active", "completed"}
                and candidate.error_count > 0
            ),
            None,
        )
        if run is None:
            raise ProcessingError("no retryable errors match the current rules and scope")
        if run.uidvalidity != metadata.uidvalidity:
            self.progress_store.invalidate_run(run.id)
            raise ProgressResumeError("UIDVALIDITY changed; retry requires reconciliation")
        if run.high_watermark_uid > metadata.high_watermark_uid:
            raise ProgressResumeError("mailbox UIDNEXT is behind the run high-watermark")
        if run.sort_direction != sort_direction:
            raise ProcessingError("retry sort direction must match the original run")

        was_completed = run.status == "completed"
        uids = self.progress_store.retry_errors(run.id, limit=limit)
        if not uids:
            return ProcessingReport(run, (), preview=False, retry_only=True, exhausted=True)
        messages: list[ProcessedMessage] = []
        items = {item.uid: item for item in mailbox.fetch_items(uids, high_watermark_uid=run.high_watermark_uid)}
        for uid in uids:
            if should_stop is not None and should_stop():
                return ProcessingReport(
                    run,
                    tuple(messages),
                    preview=False,
                    retry_only=True,
                    exhausted=False,
                    stopped_by_user=True,
                )
            result, run, stopped = self._process_one(
                mailbox,
                evaluator,
                items.get(uid, MailboxItem(uid, skip_reason="message disappeared before body fetch")),
                run=run,
                rule_scope=rule_scope,
                apply=True,
                allow_delete=allow_delete,
            )
            messages.append(result)
            self.progress_store.upsert_check(
                _message_check_from_result(
                    result,
                    run=run,
                    scope_key=check_scope_key(rule_scope),
                    checked_at=datetime.now(timezone.utc).isoformat(timespec="microseconds"),
                    apply=True,
                )
            )
            if on_result is not None:
                on_result(result, run)
            if stopped:
                return ProcessingReport(
                    run,
                    tuple(messages),
                    preview=False,
                    retry_only=True,
                    exhausted=False,
                    stopped_on_ambiguous_move=True,
                )
        if was_completed:
            run = self.progress_store.complete_run(run.id)
        return ProcessingReport(run, tuple(messages), preview=False, retry_only=True, exhausted=was_completed)

    def _destinations(self, folder: str, rule_scope: str | None) -> tuple[str, ...]:
        rules = self.rules.enabled_rules(folder)
        if rule_scope is not None:
            rules = tuple(rule for rule in rules if rule.id == rule_scope)
        return tuple(
            dict.fromkeys(
                rule.destination
                for rule in rules
                if rule.action is RuleAction.MOVE and rule.destination is not None and rule.destination != folder
            )
        )


def _plan_matches_run(
    plan: RoutingPlan,
    *,
    folder: str,
    uid: int,
    run: ProgressRun,
    rule_scope: str | None,
    message: MailMessage,
    rules: RuleSet,
) -> bool:
    if (
        plan.folder != folder
        or plan.uid != uid
        or plan.mode != run.mode
        or plan.rule_scope != rule_scope
        or plan.rules_fingerprint != run.rules_fingerprint
    ):
        return False
    candidates = rules.enabled_rules(folder)
    if rule_scope is not None:
        candidates = tuple(rule for rule in candidates if rule.id == rule_scope)
    if tuple(result.rule_id for result in plan.rule_results) != tuple(rule.id for rule in candidates):
        return False
    matcher_hits = tuple(
        (rule, hits)
        for rule in candidates
        if (
            hits := tuple(
                matcher for matcher in rule.enabled_matchers(rules.default_match_at) if matcher.match.matches(message)
            )
        )
    )
    if plan.classification_method is ClassificationMethod.MATCHER:
        if not matcher_hits:
            return False
        winner, winner_hits = matcher_hits[0]
        if plan.winner_rule_id != winner.id or plan.winner_matcher_id != winner_hits[0].id:
            return False
        hits_by_rule = {rule.id: hits for rule, hits in matcher_hits}
        for rule, result in zip(candidates, plan.rule_results, strict=True):
            expected_hits = tuple(matcher.id for matcher in hits_by_rule.get(rule.id, ()))
            expected_state = (
                EvaluationState.MATCH
                if expected_hits
                else EvaluationState.SKIPPED
                if rule.has_jev_fallback
                else EvaluationState.NO_MATCH
            )
            if result.matcher_ids != expected_hits or result.state is not expected_state:
                return False
    elif plan.winner_matcher_id is not None or any(result.matcher_ids for result in plan.rule_results) or matcher_hits:
        return False
    if any(result.state is EvaluationState.ERROR for result in plan.rule_results):
        return plan.winner_rule_id is None and plan.configured_action is None and plan.destination is None

    first_match = next(
        (result.rule_id for result in plan.rule_results if result.state is EvaluationState.MATCH),
        None,
    )
    if first_match != plan.winner_rule_id:
        return False
    if plan.winner_rule_id is None:
        return plan.configured_action is None and plan.destination is None
    winner = next((rule for rule in candidates if rule.id == plan.winner_rule_id), None)
    return winner is not None and winner.action is plan.configured_action and winner.destination == plan.destination


def _is_eligible(
    *,
    check: MessageCheck | None,
    selection: MessageSelection,
    current_fingerprint: str,
) -> bool:
    if selection == "continue":
        return check is None
    if selection == "pending":
        return check is not None and check.status == "pending"
    if selection == "errors":
        return check is not None and check.status == "error"
    if selection == "outdated":
        return check is not None and check.status == "checked" and check.rules_fingerprint != current_fingerprint
    if selection == "all":
        return True
    raise ValueError(f"unsupported message selection: {selection}")


def _message_check_from_result(
    result: ProcessedMessage,
    *,
    run: ProgressRun,
    scope_key: str,
    checked_at: str,
    apply: bool,
) -> MessageCheck:
    if result.outcome in {"no_match", "kept", "already_there", "moved", "deleted", "reconciled_missing"}:
        status: CheckStatus = "checked"
    elif result.outcome in {"would_move", "would_delete"}:
        if apply:
            raise ProcessingError("Apply cannot persist a preview-only message outcome")
        status = "pending"
    elif result.outcome in {"error", "blocked"}:
        status = "error"
    else:
        raise ProcessingError(f"unsupported processed-message outcome: {result.outcome}")

    plan = result.plan
    return MessageCheck(
        account_key=run.account_key,
        source_folder=run.source_folder,
        uidvalidity=run.uidvalidity,
        uid=result.uid,
        scope_key=scope_key,
        rules_fingerprint=run.rules_fingerprint,
        status=status,
        outcome=result.outcome,
        winner_rule_id=plan.winner_rule_id if plan is not None else None,
        configured_action=(
            plan.configured_action.value if plan is not None and plan.configured_action is not None else None
        ),
        destination=result.destination,
        classification_method=(plan.classification_method.value if plan is not None else None),
        error_code=result.error_code,
        checked_at=checked_at,
    )


def _safe_error_code(exc: Exception) -> str:
    name = exc.__class__.__name__
    return name if name.isascii() and name.replace("_", "").isalnum() else "ProcessingError"
