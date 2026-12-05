from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace

import pytest
from pyjev.decisions import BundleDecision, ChoiceDecision
from pyjev.results import BundleResult, ChoiceResult, NoulResult

from postlatch.config import ImapSettings, Settings
from postlatch.learning_store import LearningStore
from postlatch.mailbox import MailboxItem, MailboxRunMetadata
from postlatch.message import MailMessage
from postlatch.processing_engine import ProcessingEngine
from postlatch.progress_store import MessageCheck, ProgressStore, account_identity_key
from postlatch.routing_actions import RuleAction
from postlatch.routing_config import load_routing_rules, write_routing_rules
from postlatch.routing_evaluator import SemanticRoutingEvaluator
from postlatch.routing_models import (
    ClassificationMethod,
    EvaluationState,
    LearningMode,
    LearningPolicy,
    MatcherOrigin,
    RoutingPlan,
    RoutingRule,
    RuleEvaluation,
    RuleSet,
    RuleType,
)
from postlatch.rule_candidates import build_rule_candidates
from postlatch.rules import RuleMatch


class _FakeEvaluator:
    failing_uids: set[int] = set()
    matching_uids: set[int] = {1}
    destination_override: str | None = None

    def __init__(self, **_: object) -> None:
        pass

    def __enter__(self) -> _FakeEvaluator:
        return self

    def __exit__(self, *_: object) -> None:
        return None

    def fingerprint(self, rules: RuleSet) -> str:
        return f"rules-{rules.rules!r}"

    def plan(self, folder: str, message: MailMessage, rules: RuleSet, *, rule_scope: str | None = None) -> RoutingPlan:
        if message.uid in self.failing_uids:
            raise RuntimeError("private provider details must not be stored")
        candidates = rules.enabled_rules(folder)
        if rule_scope is not None:
            candidates = tuple(rule for rule in candidates if rule.id == rule_scope)
        matched = message.uid in self.matching_uids
        result = tuple(
            RuleEvaluation(
                rule.id,
                EvaluationState.MATCH if matched else EvaluationState.NO_MATCH,
            )
            for rule in candidates
        )
        winner = candidates[0] if matched and candidates else None
        mode = "single-rule" if rule_scope is not None else "full"
        if winner is not None:
            destination = winner.destination
        else:
            destination = None
        if self.destination_override is not None:
            destination = self.destination_override
        return RoutingPlan(
            folder=folder,
            uid=message.uid,
            rule_results=result,
            winner_rule_id=winner.id if winner is not None else None,
            destination=destination,
            mode=mode,
            configured_action=winner.action if winner is not None else None,
            rule_scope=rule_scope,
            rules_fingerprint=self.fingerprint(rules),
            model="fake-model",
            request_id="fake-request",
            classification_method=ClassificationMethod.JEV if winner is not None else ClassificationMethod.NONE,
        )


class _LearningEvaluator(_FakeEvaluator):
    def plan(self, folder: str, message: MailMessage, rules: RuleSet, *, rule_scope: str | None = None) -> RoutingPlan:
        plan = super().plan(folder, message, rules, rule_scope=rule_scope)
        if plan.winner_rule_id is None:
            return plan
        return replace(
            plan,
            rule_results=tuple(
                replace(result, confidence=0.99) if result.rule_id == plan.winner_rule_id else result
                for result in plan.rule_results
            ),
            classification_method=ClassificationMethod.JEV,
        )


class _FakeLearningJev:
    def __init__(self, selected: str = "from_address_exact") -> None:
        self.selected = selected
        self.calls = 0
        self.states: list[dict[str, object]] = []

    def __enter__(self) -> _FakeLearningJev:
        return self

    def __exit__(self, *_: object) -> None:
        return None

    def evaluate(self, decision: object, *, state: dict[str, object]) -> BundleResult:
        self.calls += 1
        self.states.append(state)
        assert isinstance(decision, BundleDecision)
        choice = decision.questions["candidate"]
        assert isinstance(choice, ChoiceDecision)
        probabilities = {option: 0.0 for option in choice.options}
        probabilities[self.selected] = 0.99
        answers = {
            "candidate": ChoiceResult(
                value=self.selected,
                confidence=0.99,
                probabilities=probabilities,
                model="matcher-model",
                usage={},
                raw={},
                request_id="matcher-request",
            ),
            "safe_to_generalize": NoulResult(
                value=0.99,
                model="safety-model",
                usage={},
                raw={},
                request_id="safety-request",
            ),
            "exclusive_to_target": NoulResult(
                value=0.99,
                model="exclusive-model",
                usage={},
                raw={},
                request_id="exclusive-request",
            ),
        }
        return BundleResult(answers, model="matcher-model", usage={}, raw={}, request_id="bundle-request")


class _FakeDiscoveryJev(_FakeLearningJev):
    def evaluate(self, decision: object, *, state: dict[str, object]) -> BundleResult:
        if getattr(decision, "name", None) != "discover-rule-matcher":
            return super().evaluate(decision, state=state)
        self.calls += 1
        self.states.append(state)
        assert isinstance(decision, BundleDecision)
        choice = decision.questions["candidate"]
        assert isinstance(choice, ChoiceDecision)
        probabilities = {option: 0.0 for option in choice.options}
        probabilities[self.selected] = 0.99
        answers = {
            "candidate": ChoiceResult(
                value=self.selected,
                confidence=0.99,
                probabilities=probabilities,
                model="discovery-choice-model",
                usage={},
                raw={},
                request_id="discovery-choice-request",
            ),
            "safe_to_generalize": NoulResult(
                value=0.99,
                model="discovery-safety-model",
                usage={},
                raw={},
                request_id="discovery-safety-request",
            ),
            "exclusive_to_target": NoulResult(
                value=0.99,
                model="discovery-exclusive-model",
                usage={},
                raw={},
                request_id="discovery-exclusive-request",
            ),
        }
        return BundleResult(answers, model="discovery-model", usage={}, raw={}, request_id="discovery-request")


class _FakeMailbox:
    def __init__(self, uids: tuple[int, ...], *, writable: bool, destinations: tuple[str, ...] = ()) -> None:
        self.folder = "INBOX"
        self.writable = writable
        self.uids = list(uids)
        self.fetch_calls: list[tuple[int, ...]] = []
        self.destinations = set(destinations)
        self.high_watermark_uid = max(uids, default=0)
        self.moved: list[tuple[int, str]] = []

        self.deleted: list[int] = []

    def metadata(self) -> MailboxRunMetadata:
        return MailboxRunMetadata(uidvalidity=7, uidnext=self.high_watermark_uid + 1)

    def validate_destination(self, destination: str) -> None:
        if destination not in self.destinations:
            raise ValueError("missing destination")

    def find_next_uids(
        self,
        *,
        cursor_uid: int | None,
        high_watermark_uid: int,
        direction: str,
        limit: int,
        lower_bound_uid: int = 0,
    ) -> tuple[int, ...]:
        candidates = [uid for uid in self.uids if lower_bound_uid < uid <= high_watermark_uid]
        if direction == "oldest":
            candidates = [uid for uid in candidates if uid > (cursor_uid or lower_bound_uid)]
            return tuple(sorted(candidates)[:limit])
        candidates = [
            uid for uid in candidates if uid < (cursor_uid if cursor_uid is not None else high_watermark_uid + 1)
        ]
        return tuple(sorted(candidates, reverse=True)[:limit])

    def fetch_items(self, uids: tuple[int, ...], *, high_watermark_uid: int) -> tuple[MailboxItem, ...]:
        self.fetch_calls.append(uids)
        return tuple(
            MailboxItem(
                uid,
                MailMessage(
                    uid,
                    "subject",
                    "sender@example.org",
                    (),
                    "",
                    "body",
                    from_address="sender@example.org",
                ),
            )
            for uid in uids
            if uid in self.uids
        )

    def move_uid(self, uid: int, destination: str) -> SimpleNamespace:
        self.uids.remove(uid)
        self.moved.append((uid, destination))
        return SimpleNamespace(moved=(uid,))

    def delete_uid(self, uid: int) -> SimpleNamespace:
        self.uids.remove(uid)
        self.deleted.append(uid)
        return SimpleNamespace(deleted=(uid,))


def _settings() -> Settings:
    return Settings(
        imap=ImapSettings(host="imap.example.org", username="user@example.org"),
    )


def _rules(
    *,
    destination: str | None = "Invoices",
    action: RuleAction = RuleAction.MOVE,
) -> RuleSet:
    return RuleSet(
        (
            RoutingRule(
                id="invoice",
                enabled=True,
                type=RuleType.HEADER,
                action=action,
                destination=destination,
                match=RuleMatch(subject="invoice"),
            ),
        ),
    )


def _engine(monkeypatch, tmp_path, rules: RuleSet) -> tuple[ProcessingEngine, ProgressStore]:
    monkeypatch.setattr("postlatch.processing_engine.SemanticRoutingEvaluator", _FakeEvaluator)
    store = ProgressStore(tmp_path / "progress.sqlite3")
    engine = ProcessingEngine(settings=_settings(), rules=rules, progress_store=store)
    return engine, store


def test_discovery_processing_is_read_only(monkeypatch, tmp_path) -> None:
    engine, _store = _engine(monkeypatch, tmp_path, _rules())

    with pytest.raises(ValueError, match="Matcher discovery is read-only"):
        engine.run(None, apply=True, purpose="discover")


def _history_check(
    engine: ProcessingEngine,
    uid: int,
    *,
    status: str = "checked",
    scope_key: str = "all",
    uidvalidity: int = 7,
    fingerprint: str = "old-fingerprint",
) -> MessageCheck:
    outcome = {"checked": "no_match", "pending": "would_move", "error": "error"}[status]
    return MessageCheck(
        account_key=engine.account_key,
        source_folder="INBOX",
        uidvalidity=uidvalidity,
        uid=uid,
        scope_key=scope_key,
        rules_fingerprint=fingerprint,
        status=status,
        outcome=outcome,
        winner_rule_id=None,
        configured_action=None,
        destination=None,
        classification_method=None,
        error_code=None,
        checked_at="2026-01-01T00:00:00+00:00",
    )


def test_preview_persists_history_and_pending_apply_reevaluates(tmp_path, monkeypatch) -> None:
    _FakeEvaluator.failing_uids = set()
    _FakeEvaluator.matching_uids = {1}
    rules = _rules()
    engine, store = _engine(monkeypatch, tmp_path, rules)
    mailbox = _FakeMailbox((1, 2), writable=True, destinations=("Invoices", "Archive"))

    preview = engine.run(mailbox, apply=False, limit=2, sort_direction="oldest")
    checks = store.checks_for_uids(
        account_key=engine.account_key,
        source_folder="INBOX",
        uidvalidity=7,
        scope_key="all",
        uids=(1, 2),
    )
    assert tuple(result.uid for result in preview.messages) == (1, 2)
    assert tuple(result.outcome for result in preview.messages) == ("would_move", "no_match")
    assert (checks[1].status, checks[2].status) == ("pending", "checked")
    assert (preview.discovered_count, preview.skipped_history_count, preview.processed_count) == (2, 0, 2)
    assert store.results(preview.run.id) == ()
    assert mailbox.fetch_calls == [(1, 2)]

    repeated = engine.run(mailbox, apply=False, limit=2, sort_direction="oldest")
    assert repeated.messages == ()
    assert (repeated.discovered_count, repeated.skipped_history_count, repeated.processed_count) == (2, 2, 0)
    assert mailbox.fetch_calls == [(1, 2)]

    applied = engine.run(
        mailbox,
        apply=True,
        limit=2,
        sort_direction="oldest",
        message_selection="pending",
    )
    assert tuple(result.uid for result in applied.messages) == (1,)
    assert mailbox.moved == [(1, "Invoices")]
    assert mailbox.fetch_calls == [(1, 2), (1,)]
    assert applied.run.scanned_count == 1
    assert applied.run.moved_count == 1
    assert applied.run.status == "completed"
    assert store.get_result(applied.run.id, 1).outcome == "moved"
    assert (
        store.checks_for_uids(
            account_key=engine.account_key,
            source_folder="INBOX",
            uidvalidity=7,
            scope_key="all",
            uids=(1,),
        )[1].status
        == "checked"
    )


def test_continue_skips_250_known_uids_and_processes_limit_of_1000_eligible(tmp_path, monkeypatch) -> None:
    _FakeEvaluator.failing_uids = set()
    _FakeEvaluator.matching_uids = set()
    engine, store = _engine(monkeypatch, tmp_path, _rules())
    mailbox = _FakeMailbox(tuple(range(1, 2001)), writable=True, destinations=("Invoices",))
    store.upsert_checks(tuple(_history_check(engine, uid) for uid in range(1, 251)))

    first = engine.run(mailbox, apply=False, limit=1000, sort_direction="oldest")
    first_uids = tuple(result.uid for result in first.messages)
    assert first_uids == tuple(range(251, 1251))
    assert (first.discovered_count, first.skipped_history_count, first.processed_count) == (1250, 250, 1000)
    assert all(uid > 250 for batch in mailbox.fetch_calls for uid in batch)

    second = engine.run(mailbox, apply=False, limit=1000, sort_direction="oldest")
    assert tuple(result.uid for result in second.messages) == tuple(range(1251, 2001))
    assert (second.skipped_history_count, second.processed_count) == (1250, 750)
    assert second.exhausted is True
    assert all(uid > 250 for batch in mailbox.fetch_calls for uid in batch)


def test_continue_skips_errors_and_errors_selection_retries_them(tmp_path, monkeypatch) -> None:
    _FakeEvaluator.failing_uids = {1}
    _FakeEvaluator.matching_uids = set()
    engine, store = _engine(monkeypatch, tmp_path, _rules())
    mailbox = _FakeMailbox((1, 2), writable=True)

    first = engine.run(mailbox, apply=False, limit=2, sort_direction="oldest")
    checks = store.checks_for_uids(
        account_key=engine.account_key,
        source_folder="INBOX",
        uidvalidity=7,
        scope_key="all",
        uids=(1, 2),
    )
    assert checks[1].status == "error"
    assert checks[2].status == "checked"
    assert len(first.messages) == 2

    continued = engine.run(mailbox, apply=False, limit=2, sort_direction="oldest")
    assert continued.messages == ()
    assert continued.skipped_history_count == 2
    assert mailbox.fetch_calls == [(1, 2)]

    _FakeEvaluator.failing_uids = set()
    retried = engine.run(
        mailbox,
        apply=False,
        limit=2,
        sort_direction="oldest",
        message_selection="errors",
    )
    assert tuple(result.uid for result in retried.messages) == (1,)
    assert retried.messages[0].outcome == "no_match"
    assert (
        store.checks_for_uids(
            account_key=engine.account_key,
            source_folder="INBOX",
            uidvalidity=7,
            scope_key="all",
            uids=(1,),
        )[1].status
        == "checked"
    )


def test_pending_apply_uses_current_rules_not_preview_destination(tmp_path, monkeypatch) -> None:
    _FakeEvaluator.failing_uids = set()
    _FakeEvaluator.matching_uids = {1}
    engine, store = _engine(monkeypatch, tmp_path, _rules(destination="Invoices"))
    mailbox = _FakeMailbox((1,), writable=True, destinations=("Invoices", "Archive"))
    preview = engine.run(mailbox, apply=False, sort_direction="oldest")
    assert preview.messages[0].outcome == "would_move"

    changed_engine = ProcessingEngine(settings=_settings(), rules=_rules(destination="Archive"), progress_store=store)
    applied = changed_engine.run(
        mailbox,
        apply=True,
        sort_direction="oldest",
        message_selection="pending",
    )
    assert applied.messages[0].destination == "Archive"
    assert mailbox.moved == [(1, "Archive")]
    assert mailbox.fetch_calls == [(1,), (1,)]
    check = store.checks_for_uids(
        account_key=changed_engine.account_key,
        source_folder="INBOX",
        uidvalidity=7,
        scope_key="all",
        uids=(1,),
    )[1]
    assert check.status == "checked"
    assert check.rules_fingerprint == applied.run.rules_fingerprint


def test_continue_history_isolated_by_uidvalidity_scope_and_sort_direction(tmp_path, monkeypatch) -> None:
    _FakeEvaluator.failing_uids = set()
    _FakeEvaluator.matching_uids = set()
    engine, store = _engine(monkeypatch, tmp_path, _rules())
    mailbox = _FakeMailbox((1, 2, 3), writable=True, destinations=("Invoices",))
    store.upsert_checks(
        (
            _history_check(engine, 1, uidvalidity=42),
            _history_check(engine, 2, scope_key="rule:invoice"),
        )
    )

    newest = engine.run(mailbox, apply=False, limit=1, sort_direction="newest")
    assert tuple(result.uid for result in newest.messages) == (3,)
    older = engine.run(mailbox, apply=False, limit=1, sort_direction="oldest")
    assert tuple(result.uid for result in older.messages) == (1,)
    scoped = engine.run(mailbox, apply=False, limit=1, sort_direction="oldest")
    assert tuple(result.uid for result in scoped.messages) == (2,)

    current_scope = store.checks_for_uids(
        account_key=engine.account_key,
        source_folder="INBOX",
        uidvalidity=7,
        scope_key="all",
        uids=(1, 2, 3),
    )
    assert set(current_scope) == {1, 2, 3}


def test_outdated_selection_is_explicit_and_all_rechecks_every_message(tmp_path, monkeypatch) -> None:
    _FakeEvaluator.failing_uids = set()
    _FakeEvaluator.matching_uids = set()
    engine, store = _engine(monkeypatch, tmp_path, _rules())
    mailbox = _FakeMailbox((10, 11, 12), writable=True)
    current_fingerprint = _FakeEvaluator().fingerprint(engine.rules)
    store.upsert_checks(
        (
            _history_check(engine, 10, fingerprint="old-fingerprint"),
            _history_check(engine, 11, fingerprint=current_fingerprint),
            _history_check(engine, 12, status="pending", fingerprint=current_fingerprint),
        )
    )

    continued = engine.run(mailbox, apply=False, sort_direction="oldest")
    assert continued.messages == ()
    assert continued.skipped_history_count == 3
    assert mailbox.fetch_calls == []

    outdated = engine.run(mailbox, apply=False, sort_direction="oldest", message_selection="outdated")
    assert tuple(result.uid for result in outdated.messages) == (10,)
    check = store.checks_for_uids(
        account_key=engine.account_key,
        source_folder="INBOX",
        uidvalidity=7,
        scope_key="all",
        uids=(10,),
    )[10]
    assert check.rules_fingerprint == current_fingerprint

    all_messages = engine.run(mailbox, apply=False, sort_direction="oldest", message_selection="all")
    assert tuple(result.uid for result in all_messages.messages) == (10, 11, 12)


def test_single_rule_nonmatch_is_checkpointed_without_moving(tmp_path, monkeypatch) -> None:
    _FakeEvaluator.failing_uids = set()
    _FakeEvaluator.matching_uids = {1}
    engine, store = _engine(monkeypatch, tmp_path, _rules())
    mailbox = _FakeMailbox((2,), writable=True, destinations=("Invoices",))

    report = engine.run(mailbox, apply=True, rule_scope="invoice", sort_direction="oldest")

    assert report.messages[0].outcome == "no_match"
    assert mailbox.moved == []
    assert report.run.mode == "single-rule"
    assert report.run.no_match_count == 1
    assert report.run.moved_count == 0
    assert store.get_result(report.run.id, 2).outcome == "no_match"


def test_retry_errors_reuses_run_and_replaces_error_with_confirmed_move(tmp_path, monkeypatch) -> None:
    _FakeEvaluator.failing_uids = {1}
    _FakeEvaluator.matching_uids = {1}
    engine, store = _engine(monkeypatch, tmp_path, _rules())
    mailbox = _FakeMailbox((1,), writable=True, destinations=("Invoices", "Archive"))

    first = engine.run(mailbox, apply=True, sort_direction="oldest")
    assert first.run.status == "completed"
    assert first.run.error_count == 1
    assert store.errors(first.run.id)[0].error_code == "RuntimeError"
    assert (
        store.checks_for_uids(
            account_key=engine.account_key,
            source_folder="INBOX",
            uidvalidity=7,
            scope_key="all",
            uids=(1,),
        )[1].status
        == "error"
    )
    assert mailbox.moved == []

    _FakeEvaluator.failing_uids = set()
    retried = engine.run(mailbox, apply=True, sort_direction="oldest", retry_errors=True)

    assert retried.run.id == first.run.id
    assert retried.messages[0].outcome == "moved"
    assert mailbox.moved == [(1, "Invoices")]
    assert retried.run.status == "completed"
    assert retried.run.error_count == 0
    assert retried.run.moved_count == 1
    assert (
        store.checks_for_uids(
            account_key=engine.account_key,
            source_folder="INBOX",
            uidvalidity=7,
            scope_key="all",
            uids=(1,),
        )[1].status
        == "checked"
    )
    assert store.get_result(first.run.id, 1).error_code is None


def test_changed_fingerprint_supersedes_active_run(tmp_path, monkeypatch) -> None:
    _FakeEvaluator.failing_uids = set()
    _FakeEvaluator.matching_uids = {1, 2}
    engine, store = _engine(monkeypatch, tmp_path, _rules())
    mailbox = _FakeMailbox((1, 2), writable=True, destinations=("Invoices", "Other"))
    first = engine.run(mailbox, apply=True, limit=1, sort_direction="oldest")
    assert first.run.status == "active"

    changed = ProcessingEngine(
        settings=_settings(),
        rules=_rules(destination="Other"),
        progress_store=store,
    )
    second = changed.run(mailbox, apply=True, limit=1, sort_direction="oldest")

    assert second.run.id != first.run.id
    assert store.get_run(first.run.id).status == "superseded"
    assert second.messages[0].uid == 2
    assert second.messages[0].destination == "Other"


def test_engine_rejects_destination_not_bound_to_configured_winner(tmp_path, monkeypatch) -> None:
    _FakeEvaluator.failing_uids = set()
    _FakeEvaluator.matching_uids = {1}
    _FakeEvaluator.destination_override = "Unconfigured"
    engine, store = _engine(monkeypatch, tmp_path, _rules())
    mailbox = _FakeMailbox((1,), writable=True, destinations=("Invoices", "Archive"))

    try:
        report = engine.run(mailbox, apply=True, sort_direction="oldest")
    finally:
        _FakeEvaluator.destination_override = None

    assert report.messages[0].error_code == "InvalidRoutingPlan"
    assert mailbox.moved == []
    assert store.get_result(report.run.id, 1).error_code == "InvalidRoutingPlan"


def test_engine_account_key_uses_existing_account_identity_hash(tmp_path, monkeypatch) -> None:
    engine, _ = _engine(monkeypatch, tmp_path, _rules())
    assert engine.account_key == account_identity_key(_settings())


def test_engine_streams_each_result_with_latest_run_counters(tmp_path, monkeypatch) -> None:
    _FakeEvaluator.failing_uids = set()
    _FakeEvaluator.matching_uids = {1}
    engine, _ = _engine(monkeypatch, tmp_path, _rules())
    mailbox = _FakeMailbox((1, 2), writable=True, destinations=("Invoices", "Archive"))
    seen: list[tuple[int, int]] = []

    report = engine.run(
        mailbox,
        apply=True,
        limit=2,
        sort_direction="oldest",
        on_result=lambda message, run: seen.append((message.uid, run.scanned_count)),
    )

    assert tuple(uid for uid, _ in seen) == (1, 2)
    assert tuple(count for _, count in seen) == (1, 2)
    assert tuple(message.uid for message in report.messages) == tuple(uid for uid, _ in seen)


def test_apply_records_already_there_without_attempting_move(tmp_path, monkeypatch) -> None:
    _FakeEvaluator.failing_uids = set()
    _FakeEvaluator.matching_uids = {1}
    engine, store = _engine(monkeypatch, tmp_path, _rules(destination="INBOX"))
    mailbox = _FakeMailbox((1,), writable=True)

    report = engine.run(mailbox, apply=True, sort_direction="oldest")

    assert report.messages[0].outcome == "already_there"
    assert report.messages[0].destination == "INBOX"
    assert mailbox.moved == []
    assert store.get_result(report.run.id, 1).outcome == "already_there"
    assert report.run.moved_count == 0


def test_retry_streams_results_and_stops_safely_between_uids(tmp_path, monkeypatch) -> None:
    _FakeEvaluator.failing_uids = {1, 2}
    _FakeEvaluator.matching_uids = {1}
    engine, store = _engine(monkeypatch, tmp_path, _rules())
    mailbox = _FakeMailbox((1, 2), writable=True, destinations=("Invoices", "Archive"))
    first = engine.run(mailbox, apply=True, sort_direction="oldest")
    assert first.run.error_count == 2

    _FakeEvaluator.failing_uids = set()
    seen: list[int] = []
    report = engine.run(
        mailbox,
        apply=True,
        retry_errors=True,
        sort_direction="oldest",
        on_result=lambda message, _run: seen.append(message.uid),
        should_stop=lambda: len(seen) == 1,
    )

    assert seen == [1]
    assert [message.uid for message in report.messages] == [1]
    assert report.stopped_by_user is True
    assert report.stopped_on_ambiguous_move is False
    assert report.run.status == "active"
    assert store.get_result(report.run.id, 2).error_code == "RuntimeError"


def test_keep_action_is_counted_as_acted_without_mailbox_mutation(tmp_path, monkeypatch) -> None:
    _FakeEvaluator.failing_uids = set()
    _FakeEvaluator.matching_uids = {1}
    engine, store = _engine(monkeypatch, tmp_path, _rules(destination=None, action=RuleAction.KEEP))
    mailbox = _FakeMailbox((1,), writable=True)

    report = engine.run(mailbox, apply=True, sort_direction="oldest")
    result = store.get_result(report.run.id, 1)

    assert report.messages[0].outcome == "kept"
    assert report.messages[0].applied and report.messages[0].confirmed
    assert mailbox.moved == []
    assert mailbox.deleted == []
    assert result.configured_action is RuleAction.KEEP
    assert (report.run.acted_count, report.run.kept_count, report.run.moved_count) == (1, 1, 0)


def _learning_rules(*, max_calls: int = 20, definition: str = "Invoice notices") -> RuleSet:
    return RuleSet(
        (
            RoutingRule(
                "invoice",
                True,
                RuleType.SEMANTIC,
                destination="Invoices",
                definition=definition,
                learning=LearningMode.AUTO,
            ),
        ),
        learning_policy=LearningPolicy(max_learning_calls_per_run=max_calls),
    )


def _learning_engine(monkeypatch, tmp_path, rules: RuleSet, jev: _FakeLearningJev, rules_path=None):
    monkeypatch.setattr("postlatch.processing_engine.SemanticRoutingEvaluator", _LearningEvaluator)
    monkeypatch.setattr(_LearningEvaluator, "matching_uids", {1, 2})
    store = ProgressStore(tmp_path / "progress.sqlite3")
    engine = ProcessingEngine(
        settings=_settings(),
        rules=rules,
        progress_store=store,
        learning_store=LearningStore(tmp_path / "learning.sqlite3"),
        rules_path=rules_path,
        learning_jev_factory=lambda: jev,
    )
    return engine, store


def test_discovery_persists_review_only_and_never_auto_merges_under_auto_learning(tmp_path, monkeypatch) -> None:
    rules = _learning_rules()
    rules_path = tmp_path / "rules.toml"
    write_routing_rules(rules, rules_path)
    original_rules = rules_path.read_bytes()
    message = MailMessage(
        uid=1,
        subject="subject",
        sender="sender@example.org",
        recipients=(),
        date="",
        body="secret body",
        from_address="sender@example.org",
    )
    candidate = next(item for item in build_rule_candidates(message) if item.id == "from_address_exact")
    jev = _FakeDiscoveryJev(candidate.fingerprint)
    engine, _ = _learning_engine(monkeypatch, tmp_path, rules, jev, rules_path)

    report = engine.run(
        _FakeMailbox((1, 2), writable=False),
        apply=False,
        purpose="discover",
        message_selection="all",
        sort_direction="oldest",
    )

    assert jev.calls == 1
    assert report.jev_classifications == 2
    assert report.learning_calls == 0
    assert report.new_matchers == 0
    assert report.discovery_candidate_groups == 1
    assert report.discovery_repeated_groups == 1
    assert report.discovery_checks == 1
    assert report.discovery_suggestions == 1
    assert report.discovery_deferred == 0
    assert len(report.discovery_proposal_ids) == 1
    assert rules_path.read_bytes() == original_rules

    store = LearningStore(tmp_path / "learning.sqlite3")
    suggestion = store.get_discovery_suggestion(
        account_key=engine.account_key,
        proposal_id=report.discovery_proposal_ids[0],
    )
    assert suggestion is not None
    assert suggestion.status == "review"
    assert suggestion.target_action == "move"
    assert len(suggestion.evidence) == 2
    assert "secret body" not in repr(suggestion.evidence)
    assert "secret body" not in repr(jev.states)
    assert store.history(account_key=engine.account_key) == ()


def test_discovery_check_budget_defers_groups_without_jev(tmp_path, monkeypatch) -> None:
    base_rules = _learning_rules()
    rules = replace(
        base_rules,
        learning_policy=replace(base_rules.learning_policy, max_discovery_checks_per_run=0),
    )
    rules_path = tmp_path / "rules.toml"
    write_routing_rules(rules, rules_path)
    message = MailMessage(
        uid=1,
        subject="subject",
        sender="sender@example.org",
        recipients=(),
        date="",
        body="body",
        from_address="sender@example.org",
    )
    candidate = next(item for item in build_rule_candidates(message) if item.id == "from_address_exact")
    jev = _FakeDiscoveryJev(candidate.fingerprint)
    engine, _ = _learning_engine(monkeypatch, tmp_path, rules, jev, rules_path)

    report = engine.run(
        _FakeMailbox((1, 2), writable=False),
        apply=False,
        purpose="discover",
        message_selection="all",
        sort_direction="oldest",
    )

    assert jev.calls == 0
    assert report.discovery_checks == 0
    assert report.discovery_suggestions == 0
    assert report.discovery_deferred == 1


def test_processing_defers_auto_matcher_merge_until_batch_completion(tmp_path, monkeypatch) -> None:
    rules = _learning_rules()
    rules_path = tmp_path / "rules.toml"
    write_routing_rules(rules, rules_path)
    jev = _FakeLearningJev()
    engine, _ = _learning_engine(monkeypatch, tmp_path, rules, jev, rules_path)
    mailbox = _FakeMailbox((1,), writable=True, destinations=("Invoices",))
    callback_matcher_counts: list[int] = []

    report = engine.run(
        mailbox,
        apply=True,
        sort_direction="oldest",
        on_result=lambda _message, _run: callback_matcher_counts.append(
            len(load_routing_rules(rules_path).rules[0].matchers)
        ),
    )

    saved = load_routing_rules(rules_path)
    assert callback_matcher_counts == [0]
    assert len(saved.rules[0].matchers) == 1
    assert saved.rules[0].matchers[0].origin is MatcherOrigin.LEARNED
    assert jev.calls == 1
    assert report.learning_calls == 1
    assert report.new_matchers == 1
    assert report.jev_classifications == 1
    assert report.learning_events[-1].status == "merged"


def test_learned_matcher_resolves_later_message_without_jev(tmp_path, monkeypatch) -> None:
    class HybridJev(_FakeLearningJev):
        def evaluate(self, decision, *, state):
            if decision.name == "learn-rule-matcher":
                return super().evaluate(decision, state=state)
            self.calls += 1
            answers = {
                key: NoulResult(
                    value=0.99 if key == "semantic__invoice" else 0.0,
                    model="semantic-model",
                    usage={},
                    raw={},
                    request_id="semantic-request",
                )
                for key in decision.questions
            }
            return BundleResult(
                answers,
                model="semantic-model",
                usage={},
                raw={},
                request_id="semantic-bundle",
            )

    jev = HybridJev()
    rules = _learning_rules()
    rules_path = tmp_path / "rules.toml"
    write_routing_rules(rules, rules_path)
    progress_path = tmp_path / "progress.sqlite3"
    learning_path = tmp_path / "learning.sqlite3"
    monkeypatch.setattr("postlatch.processing_engine.SemanticRoutingEvaluator", SemanticRoutingEvaluator)
    monkeypatch.setattr("postlatch.routing_evaluator.new_decision_engine", lambda: jev)
    first_engine = ProcessingEngine(
        settings=_settings(),
        rules=rules,
        progress_store=ProgressStore(progress_path),
        learning_store=LearningStore(learning_path),
        rules_path=rules_path,
        learning_jev_factory=lambda: jev,
    )
    first_report = first_engine.run(
        _FakeMailbox((1,), writable=True, destinations=("Invoices",)),
        apply=True,
        sort_direction="oldest",
    )

    assert first_report.jev_classifications == 1
    assert first_report.new_matchers == 1
    assert jev.calls == 2
    learned_rules = load_routing_rules(rules_path)
    assert learned_rules.rules[0].matchers[0].origin is MatcherOrigin.LEARNED

    def unexpected_jev():
        raise AssertionError("JEV must not be constructed after the learned Matcher hits")

    monkeypatch.setattr("postlatch.routing_evaluator.new_decision_engine", unexpected_jev)
    second_engine = ProcessingEngine(
        settings=_settings(),
        rules=learned_rules,
        progress_store=ProgressStore(progress_path),
        learning_store=LearningStore(learning_path),
        rules_path=rules_path,
        learning_jev_factory=unexpected_jev,
    )
    second_report = second_engine.run(
        _FakeMailbox((1,), writable=False, destinations=("Invoices",)),
        apply=False,
        sort_direction="oldest",
        message_selection="all",
    )

    assert second_report.matcher_classifications == 1
    assert second_report.jev_avoided == 1
    assert second_report.learning_calls == 0


def test_accepted_discovery_matcher_routes_without_constructing_jev(tmp_path, monkeypatch) -> None:
    from postlatch.application.rules import MatcherDiscoveryReviewOperation
    from postlatch.routing_rule_service import RoutingRuleService

    rules = _learning_rules()
    rules_path = tmp_path / "rules.toml"
    write_routing_rules(rules, rules_path)
    original_rules = rules_path.read_bytes()
    learning_store = LearningStore(tmp_path / "learning.sqlite3")
    sample = _FakeMailbox((1,), writable=False).fetch_items((1,), high_watermark_uid=1)[0].message
    candidate = next(item for item in build_rule_candidates(sample) if item.id == "from_address_exact")
    jev = _FakeDiscoveryJev(candidate.fingerprint)
    discovery_engine, _progress_store = _learning_engine(monkeypatch, tmp_path, rules, jev, rules_path)

    discovery_report = discovery_engine.run(
        _FakeMailbox((1, 2), writable=False),
        apply=False,
        sort_direction="oldest",
        purpose="discover",
        message_selection="all",
    )

    assert rules_path.read_bytes() == original_rules
    assert len(discovery_report.discovery_proposal_ids) == 1
    suggestion = learning_store.get_discovery_suggestion(
        account_key=discovery_engine.account_key,
        proposal_id=discovery_report.discovery_proposal_ids[0],
    )
    assert suggestion is not None and suggestion.status == "review"

    review = MatcherDiscoveryReviewOperation(
        RoutingRuleService(rules_path),
        account_key=discovery_engine.account_key,
        learning_store=learning_store,
    )
    accepted = review.accept(suggestion.proposal_id)
    assert accepted.rules.rules[0].matchers[0].origin is MatcherOrigin.LEARNED
    assert accepted.rules.rules[0].matchers[0].match == candidate.match
    assert not accepted.rules.rules[0].matchers[0].is_stale(accepted.rules.rules[0], accepted.rules.default_match_at)
    accepted_rules_file = rules_path.read_bytes()

    def unexpected_jev():
        raise AssertionError("accepted discovery Matcher must bypass JEV construction")

    monkeypatch.setattr("postlatch.processing_engine.SemanticRoutingEvaluator", SemanticRoutingEvaluator)
    monkeypatch.setattr("postlatch.routing_evaluator.new_decision_engine", unexpected_jev)
    routing_engine = ProcessingEngine(
        settings=_settings(),
        rules=accepted.rules,
        progress_store=ProgressStore(tmp_path / "route-progress.sqlite3"),
        learning_store=learning_store,
        rules_path=rules_path,
        learning_jev_factory=unexpected_jev,
    )
    routed = routing_engine.run(
        _FakeMailbox((3,), writable=False),
        apply=False,
        sort_direction="oldest",
        message_selection="all",
    )

    assert routed.processed_count == 1, routed
    assert routed.matcher_classifications == 1
    assert routed.jev_avoided == 1
    assert routed.learning_calls == 0
    assert rules_path.read_bytes() == accepted_rules_file


def test_rejected_candidate_cache_skips_repeat_learning_but_not_classification(tmp_path, monkeypatch) -> None:
    rules = _learning_rules()
    jev = _FakeLearningJev("__none__")
    engine, _ = _learning_engine(monkeypatch, tmp_path, rules, jev)
    mailbox = _FakeMailbox((1, 2), writable=True, destinations=("Invoices",))

    report = engine.run(mailbox, apply=False, sort_direction="oldest")

    assert jev.calls == 1
    assert report.jev_classifications == 2
    assert report.learning_calls == 1
    assert report.rejected_candidates > 0
    assert any(event.status == "cached_rejection" for event in report.learning_events)


def test_learning_budget_defers_observation_without_changing_classification(tmp_path, monkeypatch) -> None:
    rules = _learning_rules(max_calls=0)
    jev = _FakeLearningJev()
    engine, _ = _learning_engine(monkeypatch, tmp_path, rules, jev)
    mailbox = _FakeMailbox((1,), writable=True, destinations=("Invoices",))

    report = engine.run(mailbox, apply=False, sort_direction="oldest")

    assert report.messages[0].plan is not None
    assert report.messages[0].plan.winner_rule_id == "invoice"
    assert report.learning_calls == 0
    assert report.deferred_learning == 1
    assert jev.calls == 0


def test_changed_rules_file_keeps_auto_proposal_for_review(tmp_path, monkeypatch) -> None:
    rules = _learning_rules()
    rules_path = tmp_path / "rules.toml"
    write_routing_rules(rules, rules_path)
    jev = _FakeLearningJev()
    engine, _ = _learning_engine(monkeypatch, tmp_path, rules, jev, rules_path)
    mailbox = _FakeMailbox((1,), writable=True, destinations=("Invoices",))
    changed_rules = _learning_rules(definition="Changed invoice meaning")

    report = engine.run(
        mailbox,
        apply=True,
        sort_direction="oldest",
        on_result=lambda _message, _run: write_routing_rules(changed_rules, rules_path),
    )

    assert load_routing_rules(rules_path).rules[0].matchers == ()
    assert report.new_matchers == 0
    assert report.review_suggestions == 1
    assert any(event.status == "merge_review" for event in report.learning_events)


def test_delete_without_authorization_is_blocked_and_persisted(tmp_path, monkeypatch) -> None:
    _FakeEvaluator.failing_uids = set()
    _FakeEvaluator.matching_uids = {1}
    engine, store = _engine(monkeypatch, tmp_path, _rules(destination=None, action=RuleAction.DELETE))
    mailbox = _FakeMailbox((1,), writable=True)

    report = engine.run(mailbox, apply=True, sort_direction="oldest")
    result = store.get_result(report.run.id, 1)

    assert report.messages[0].outcome == "blocked"
    assert report.messages[0].error_code == "DeleteAuthorizationRequired"
    assert "allow-delete" in report.messages[0].detail
    assert mailbox.deleted == []
    assert result.configured_action is RuleAction.DELETE
    assert result.detail == report.messages[0].detail
    assert report.run.error_count == 1


def test_authorized_delete_records_deleted_outcome_and_counters(tmp_path, monkeypatch) -> None:
    _FakeEvaluator.failing_uids = set()
    _FakeEvaluator.matching_uids = {1}
    engine, store = _engine(monkeypatch, tmp_path, _rules(destination=None, action=RuleAction.DELETE))
    mailbox = _FakeMailbox((1,), writable=True)

    report = engine.run(mailbox, apply=True, allow_delete=True, sort_direction="oldest")
    result = store.get_result(report.run.id, 1)

    assert report.messages[0].outcome == "deleted"
    assert report.messages[0].applied and report.messages[0].confirmed
    assert mailbox.deleted == [1]
    assert result.configured_action is RuleAction.DELETE
    assert result.outcome == "deleted"
    assert (report.run.acted_count, report.run.deleted_count, report.run.moved_count) == (1, 1, 0)


def test_delete_preview_never_mutates_and_requires_no_authorization(tmp_path, monkeypatch) -> None:
    _FakeEvaluator.failing_uids = set()
    _FakeEvaluator.matching_uids = {1}
    engine, store = _engine(monkeypatch, tmp_path, _rules(destination=None, action=RuleAction.DELETE))
    mailbox = _FakeMailbox((1,), writable=False)

    report = engine.run(mailbox, apply=False, sort_direction="oldest")

    assert report.messages[0].outcome == "would_delete"
    assert mailbox.deleted == []
    assert report.run.scanned_count == 0
    assert store.results(report.run.id) == ()


def test_processing_engine_rejects_non_boolean_delete_authorization(tmp_path, monkeypatch) -> None:
    engine, _ = _engine(monkeypatch, tmp_path, _rules(destination=None, action=RuleAction.DELETE))
    mailbox = _FakeMailbox((1,), writable=True)

    with pytest.raises(ValueError, match="allow_delete must be a boolean"):
        engine.run(mailbox, apply=True, allow_delete="yes")

    assert mailbox.deleted == []


def test_matcher_classification_telemetry_is_reported_without_learning_state(tmp_path, monkeypatch) -> None:
    _FakeEvaluator.failing_uids = set()
    _FakeEvaluator.matching_uids = {1}
    _FakeEvaluator.destination_override = None

    class MatcherEvaluator(_FakeEvaluator):
        def plan(self, folder, message, rules, *, rule_scope=None):
            plan = super().plan(folder, message, rules, rule_scope=rule_scope)
            if plan.winner_rule_id is None:
                return plan
            return replace(
                plan,
                rule_results=tuple(
                    replace(result, matcher_ids=("migrated-001",)) if result.rule_id == plan.winner_rule_id else result
                    for result in plan.rule_results
                ),
                model=None,
                request_id=None,
                classification_method=ClassificationMethod.MATCHER,
                winner_matcher_id="migrated-001",
            )

    monkeypatch.setattr("postlatch.processing_engine.SemanticRoutingEvaluator", MatcherEvaluator)
    store = ProgressStore(tmp_path / "progress.sqlite3")
    engine = ProcessingEngine(settings=_settings(), rules=_rules(), progress_store=store)
    report = engine.run(
        _FakeMailbox((1,), writable=True, destinations=("Invoices",)),
        apply=False,
        sort_direction="oldest",
    )

    assert report.matcher_classifications == 1
    assert report.jev_classifications == 0
    assert report.jev_avoided == 1


def test_recipe_background_learning_respects_off_review_and_auto(
    tmp_path,
    monkeypatch,
) -> None:
    for mode, expected_calls, expected_reviews, expected_new in (
        (LearningMode.OFF, 0, 0, 0),
        (LearningMode.REVIEW, 1, 1, 0),
        (LearningMode.AUTO, 1, 0, 1),
    ):
        rules = RuleSet(
            (
                RoutingRule(
                    "spam",
                    True,
                    RuleType.RECIPE,
                    destination="INBOX.Junk",
                    recipe="spam",
                    learning=mode,
                ),
            )
        )
        rules_path = tmp_path / f"rules-{mode.value}.toml"
        write_routing_rules(rules, rules_path)
        jev = _FakeLearningJev()
        state_path = tmp_path / mode.value
        state_path.mkdir()
        engine, _ = _learning_engine(monkeypatch, state_path, rules, jev, rules_path)

        report = engine.run(
            _FakeMailbox((1,), writable=True, destinations=("INBOX.Junk",)),
            apply=True,
            sort_direction="oldest",
        )

        assert jev.calls == expected_calls
        assert report.learning_calls == expected_calls
        assert report.review_suggestions == expected_reviews
        assert report.new_matchers == expected_new
        if mode is LearningMode.AUTO:
            learned = load_routing_rules(rules_path).rules[0].matchers
            assert len(learned) == 1
            assert learned[0].origin is MatcherOrigin.LEARNED


def test_background_learning_skips_header_and_delete_rules(tmp_path, monkeypatch) -> None:
    header = RoutingRule(
        "header",
        True,
        RuleType.HEADER,
        action=RuleAction.KEEP,
        match=RuleMatch(from_address="sender@example.org"),
    )
    delete = RoutingRule(
        "delete",
        True,
        RuleType.SEMANTIC,
        action=RuleAction.DELETE,
        definition="Disposable notices",
        learning=LearningMode.OFF,
    )

    for rule in (header, delete):
        jev = _FakeLearningJev()
        state_path = tmp_path / rule.id
        state_path.mkdir()
        engine, _ = _learning_engine(monkeypatch, state_path, RuleSet((rule,)), jev)
        report = engine.run(
            _FakeMailbox((1,), writable=False),
            apply=False,
            sort_direction="oldest",
        )
        assert jev.calls == 0
        assert report.learning_calls == 0


def test_background_learning_uses_future_scope_competitors(tmp_path, monkeypatch) -> None:
    spam = RoutingRule(
        "spam",
        True,
        RuleType.RECIPE,
        action=RuleAction.MOVE,
        destination="INBOX.Junk",
        recipe="spam",
        learning=LearningMode.AUTO,
    )
    finance = RoutingRule(
        "finance",
        True,
        RuleType.SEMANTIC,
        action=RuleAction.KEEP,
        definition="Finance messages",
        source_folders=("INBOX.Finance",),
    )
    rules = RuleSet((spam, finance))
    rules_path = tmp_path / "rules.toml"
    write_routing_rules(rules, rules_path)
    jev = _FakeLearningJev()
    state_path = tmp_path / "engine"
    state_path.mkdir()
    engine, _ = _learning_engine(monkeypatch, state_path, rules, jev, rules_path)

    engine.run(
        _FakeMailbox((1,), writable=False),
        apply=False,
        sort_direction="oldest",
    )

    assert jev.calls == 1
    assert [rule["id"] for rule in jev.states[0]["competing_rules"]] == ["finance"]
