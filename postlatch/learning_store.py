from __future__ import annotations

import hashlib
import json
import math
import os
import sqlite3
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from .identity import APP_NAME

LearningDecision = Literal["accepted", "rejected", "review", "suppressed"]


@dataclass(frozen=True, slots=True)
class LearningRecord:
    account_key: str
    rule_id: str
    classification_fingerprint: str
    candidate_fingerprint: str
    decision: LearningDecision
    candidate: dict[str, str]
    semantic_confidence: float | None
    candidate_confidence: float | None
    safe_probability: float | None
    exclusive_probability: float | None
    model: str | None
    request_id: str | None
    created_at: str
    last_seen_at: str


DiscoverySuggestionStatus = Literal["review", "accepted", "suppressed", "stale"]


@dataclass(frozen=True, slots=True)
class DiscoveryEvidenceRecord:
    source_folder: str
    uidvalidity: int
    uid: int
    jev_rule_id: str | None
    semantic_confidence: float | None
    from_address: str
    subject: str


@dataclass(frozen=True, slots=True)
class DiscoverySuggestionRecord:
    proposal_id: str
    account_key: str
    rule_id: str
    target_action: str
    classification_fingerprint: str
    candidate_fingerprint: str
    candidate: dict[str, str]
    support_count: int
    sample_match_count: int
    candidate_confidence: float
    safe_probability: float
    exclusive_probability: float
    status: DiscoverySuggestionStatus
    model: str | None
    request_id: str | None
    created_at: str
    last_seen_at: str
    evidence: tuple[DiscoveryEvidenceRecord, ...]


def default_learning_path() -> Path:
    state_home = os.environ.get("XDG_STATE_HOME")
    base = Path(state_home) if state_home else Path.home() / ".local" / "state"
    return base / APP_NAME / "learning.sqlite3"


class LearningStore:
    """Local history and suppression cache for Matcher learning."""

    def __init__(self, path: Path | str | None = None) -> None:
        self.path = Path(path) if path is not None else default_learning_path()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connection() as connection:
            connection.execute(
                """CREATE TABLE IF NOT EXISTS matcher_learning (
                    account_key TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    classification_fingerprint TEXT NOT NULL,
                    candidate_fingerprint TEXT NOT NULL,
                    decision TEXT NOT NULL CHECK (decision IN ('accepted', 'rejected', 'review', 'suppressed')),
                    candidate_json TEXT NOT NULL,
                    semantic_confidence REAL,
                    candidate_confidence REAL,
                    safe_probability REAL,
                    exclusive_probability REAL,
                    model TEXT,
                    request_id TEXT,
                    created_at TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL,
                    PRIMARY KEY (account_key, rule_id, classification_fingerprint, candidate_fingerprint)
                )"""
            )
            connection.execute(
                """CREATE TABLE IF NOT EXISTS matcher_discovery_suggestions (
                    proposal_id TEXT PRIMARY KEY,
                    account_key TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    target_action TEXT NOT NULL,
                    classification_fingerprint TEXT NOT NULL,
                    candidate_fingerprint TEXT NOT NULL,
                    candidate_json TEXT NOT NULL,
                    support_count INTEGER NOT NULL CHECK (support_count > 0),
                    sample_match_count INTEGER NOT NULL CHECK (sample_match_count >= 0),
                    candidate_confidence REAL NOT NULL,
                    safe_probability REAL NOT NULL,
                    exclusive_probability REAL NOT NULL,
                    status TEXT NOT NULL CHECK (status IN ('review', 'accepted', 'suppressed', 'stale')),
                    model TEXT,
                    request_id TEXT,
                    created_at TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL,
                    UNIQUE (account_key, rule_id, classification_fingerprint, candidate_fingerprint)
                )"""
            )
            connection.execute(
                """CREATE TABLE IF NOT EXISTS matcher_discovery_evidence (
                    proposal_id TEXT NOT NULL,
                    ordinal INTEGER NOT NULL CHECK (ordinal >= 0),
                    source_folder TEXT NOT NULL,
                    uidvalidity INTEGER NOT NULL,
                    uid INTEGER NOT NULL,
                    jev_rule_id TEXT,
                    semantic_confidence REAL,
                    from_address TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    PRIMARY KEY (proposal_id, ordinal)
                )"""
            )
            connection.execute(
                """CREATE INDEX IF NOT EXISTS matcher_discovery_status_idx
                   ON matcher_discovery_suggestions(account_key, status, last_seen_at DESC)"""
            )
            connection.commit()

    def get(
        self,
        *,
        account_key: str,
        rule_id: str,
        classification_fingerprint: str,
        candidate_fingerprint: str,
    ) -> LearningRecord | None:
        with self._connection() as connection:
            row = connection.execute(
                """SELECT * FROM matcher_learning WHERE account_key = ? AND rule_id = ?
                   AND classification_fingerprint = ? AND candidate_fingerprint = ?""",
                (account_key, rule_id, classification_fingerprint, candidate_fingerprint),
            ).fetchone()
        return _record(row) if row is not None else None

    def record(
        self,
        *,
        account_key: str,
        rule_id: str,
        classification_fingerprint: str,
        candidate_fingerprint: str,
        decision: LearningDecision,
        candidate: dict[str, str],
        semantic_confidence: float | None = None,
        candidate_confidence: float | None = None,
        safe_probability: float | None = None,
        exclusive_probability: float | None = None,
        model: str | None = None,
        request_id: str | None = None,
    ) -> LearningRecord:
        if decision not in {"accepted", "rejected", "review", "suppressed"}:
            raise ValueError("invalid Matcher-learning decision")
        encoded = json.dumps(candidate, sort_keys=True, separators=(",", ":"))
        now = _now()
        with self._transaction() as connection:
            connection.execute(
                """INSERT INTO matcher_learning (
                    account_key, rule_id, classification_fingerprint, candidate_fingerprint,
                    decision, candidate_json, semantic_confidence, candidate_confidence,
                    safe_probability, exclusive_probability, model, request_id, created_at, last_seen_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(account_key, rule_id, classification_fingerprint, candidate_fingerprint)
                DO UPDATE SET decision = excluded.decision, candidate_json = excluded.candidate_json,
                    semantic_confidence = excluded.semantic_confidence,
                    candidate_confidence = excluded.candidate_confidence,
                    safe_probability = excluded.safe_probability,
                    exclusive_probability = excluded.exclusive_probability,
                    model = excluded.model, request_id = excluded.request_id,
                    last_seen_at = excluded.last_seen_at""",
                (
                    account_key,
                    rule_id,
                    classification_fingerprint,
                    candidate_fingerprint,
                    decision,
                    encoded,
                    semantic_confidence,
                    candidate_confidence,
                    safe_probability,
                    exclusive_probability,
                    model,
                    request_id,
                    now,
                    now,
                ),
            )
            row = connection.execute(
                """SELECT * FROM matcher_learning WHERE account_key = ? AND rule_id = ?
                   AND classification_fingerprint = ? AND candidate_fingerprint = ?""",
                (account_key, rule_id, classification_fingerprint, candidate_fingerprint),
            ).fetchone()
        assert row is not None
        return _record(row)

    def touch(self, record: LearningRecord) -> None:
        with self._transaction() as connection:
            connection.execute(
                """UPDATE matcher_learning SET last_seen_at = ? WHERE account_key = ? AND rule_id = ?
                   AND classification_fingerprint = ? AND candidate_fingerprint = ?""",
                (
                    _now(),
                    record.account_key,
                    record.rule_id,
                    record.classification_fingerprint,
                    record.candidate_fingerprint,
                ),
            )

    def suppress(
        self,
        *,
        account_key: str,
        rule_id: str,
        classification_fingerprint: str,
        candidate_fingerprint: str,
        candidate: dict[str, str],
    ) -> LearningRecord:
        return self.record(
            account_key=account_key,
            rule_id=rule_id,
            classification_fingerprint=classification_fingerprint,
            candidate_fingerprint=candidate_fingerprint,
            decision="suppressed",
            candidate=candidate,
        )

    def clear_suppression(
        self,
        *,
        account_key: str,
        rule_id: str,
        classification_fingerprint: str,
        candidate_fingerprint: str,
    ) -> bool:
        with self._transaction() as connection:
            cursor = connection.execute(
                """DELETE FROM matcher_learning WHERE account_key = ? AND rule_id = ?
                   AND classification_fingerprint = ? AND candidate_fingerprint = ? AND decision = 'suppressed'""",
                (account_key, rule_id, classification_fingerprint, candidate_fingerprint),
            )
        return cursor.rowcount > 0

    def forget(
        self,
        *,
        account_key: str,
        rule_id: str,
        classification_fingerprint: str,
        candidate_fingerprint: str,
    ) -> bool:
        with self._transaction() as connection:
            cursor = connection.execute(
                """DELETE FROM matcher_learning WHERE account_key = ? AND rule_id = ?
                   AND classification_fingerprint = ? AND candidate_fingerprint = ?""",
                (account_key, rule_id, classification_fingerprint, candidate_fingerprint),
            )
        return cursor.rowcount > 0

    def history(
        self,
        *,
        account_key: str,
        rule_id: str | None = None,
        limit: int = 100,
    ) -> tuple[LearningRecord, ...]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
            raise ValueError("learning history limit must be between 1 and 1000")
        query = "SELECT * FROM matcher_learning WHERE account_key = ?"
        values: tuple[object, ...] = (account_key,)
        if rule_id is not None:
            query += " AND rule_id = ?"
            values += (rule_id,)
        query += " ORDER BY last_seen_at DESC LIMIT ?"
        values += (limit,)
        with self._connection() as connection:
            rows = connection.execute(query, values).fetchall()
        return tuple(_record(row) for row in rows)

    def record_discovery_suggestion(
        self,
        *,
        account_key: str,
        rule_id: str,
        target_action: str,
        classification_fingerprint: str,
        candidate_fingerprint: str,
        candidate: dict[str, str],
        support_count: int,
        sample_match_count: int,
        candidate_confidence: float,
        safe_probability: float,
        exclusive_probability: float,
        model: str | None = None,
        request_id: str | None = None,
        evidence: Sequence[dict[str, object]] = (),
    ) -> DiscoverySuggestionRecord:
        _require_text(account_key, "account key")
        _require_text(rule_id, "Rule id")
        _require_text(classification_fingerprint, "classification fingerprint")
        _require_text(candidate_fingerprint, "candidate fingerprint")
        bounded_action = _require_text(target_action, "target action", max_length=32)
        if isinstance(support_count, bool) or not isinstance(support_count, int) or support_count < 1:
            raise ValueError("discovery support count must be a positive integer")
        if isinstance(sample_match_count, bool) or not isinstance(sample_match_count, int) or sample_match_count < 0:
            raise ValueError("discovery sample match count must be a non-negative integer")
        clean_candidate = _candidate(candidate)
        clean_evidence = tuple(_evidence(item) for item in evidence[:MAX_DISCOVERY_EVIDENCE])
        confidence = _probability(candidate_confidence, "candidate confidence")
        safe = _probability(safe_probability, "generalization probability")
        exclusive = _probability(exclusive_probability, "Rule exclusivity probability")
        bounded_model = _optional_text(model, "model", 512)
        bounded_request_id = _optional_text(request_id, "request id", 512)
        proposal_id = _discovery_proposal_id(
            account_key,
            rule_id,
            classification_fingerprint,
            candidate_fingerprint,
        )
        encoded_candidate = json.dumps(clean_candidate, sort_keys=True, separators=(",", ":"))
        now = _now()
        with self._transaction() as connection:
            connection.execute(
                """INSERT INTO matcher_discovery_suggestions (
                    proposal_id, account_key, rule_id, target_action, classification_fingerprint, candidate_fingerprint,
                    candidate_json, support_count, sample_match_count, candidate_confidence, safe_probability,
                    exclusive_probability, status, model, request_id, created_at, last_seen_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'review', ?, ?, ?, ?)
                ON CONFLICT(proposal_id) DO UPDATE SET
                    target_action = excluded.target_action,
                    candidate_json = excluded.candidate_json,
                    support_count = excluded.support_count,
                    sample_match_count = excluded.sample_match_count,
                    candidate_confidence = excluded.candidate_confidence,
                    safe_probability = excluded.safe_probability,
                    exclusive_probability = excluded.exclusive_probability,
                    status = CASE
                        WHEN matcher_discovery_suggestions.status IN ('accepted', 'suppressed')
                        THEN matcher_discovery_suggestions.status
                        ELSE 'review'
                    END,
                    model = excluded.model,
                    request_id = excluded.request_id,
                    last_seen_at = excluded.last_seen_at""",
                (
                    proposal_id,
                    account_key,
                    rule_id,
                    bounded_action,
                    classification_fingerprint,
                    candidate_fingerprint,
                    encoded_candidate,
                    support_count,
                    sample_match_count,
                    confidence,
                    safe,
                    exclusive,
                    bounded_model,
                    bounded_request_id,
                    now,
                    now,
                ),
            )
            connection.execute(
                "DELETE FROM matcher_discovery_evidence WHERE proposal_id = ?",
                (proposal_id,),
            )
            connection.executemany(
                """INSERT INTO matcher_discovery_evidence (
                    proposal_id, ordinal, source_folder, uidvalidity, uid, jev_rule_id,
                    semantic_confidence, from_address, subject
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    (
                        proposal_id,
                        ordinal,
                        item.source_folder,
                        item.uidvalidity,
                        item.uid,
                        item.jev_rule_id,
                        item.semantic_confidence,
                        item.from_address,
                        item.subject,
                    )
                    for ordinal, item in enumerate(clean_evidence)
                ),
            )
            row = connection.execute(
                "SELECT * FROM matcher_discovery_suggestions WHERE proposal_id = ?",
                (proposal_id,),
            ).fetchone()
            assert row is not None
            return _discovery_suggestion_record(connection, row)

    def get_discovery_suggestion(self, *, account_key: str, proposal_id: str) -> DiscoverySuggestionRecord | None:
        with self._connection() as connection:
            row = connection.execute(
                "SELECT * FROM matcher_discovery_suggestions WHERE account_key = ? AND proposal_id = ?",
                (account_key, proposal_id),
            ).fetchone()
            return _discovery_suggestion_record(connection, row) if row is not None else None

    def discovery_suggestions(
        self,
        *,
        account_key: str,
        status: DiscoverySuggestionStatus | None = None,
        rule_id: str | None = None,
        limit: int = 100,
    ) -> tuple[DiscoverySuggestionRecord, ...]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
            raise ValueError("discovery suggestion limit must be between 1 and 1000")
        if status is not None and status not in {"review", "accepted", "suppressed", "stale"}:
            raise ValueError("invalid discovery suggestion status")
        query = "SELECT * FROM matcher_discovery_suggestions WHERE account_key = ?"
        values: tuple[object, ...] = (account_key,)
        if status is not None:
            query += " AND status = ?"
            values += (status,)
        if rule_id is not None:
            query += " AND rule_id = ?"
            values += (rule_id,)
        query += " ORDER BY last_seen_at DESC, proposal_id LIMIT ?"
        values += (limit,)
        with self._connection() as connection:
            rows = connection.execute(query, values).fetchall()
            return tuple(_discovery_suggestion_record(connection, row) for row in rows)

    def set_discovery_suggestion_status(
        self,
        *,
        account_key: str,
        proposal_id: str,
        status: DiscoverySuggestionStatus,
        expected_status: DiscoverySuggestionStatus | None = None,
    ) -> DiscoverySuggestionRecord | None:
        if status not in {"review", "accepted", "suppressed", "stale"}:
            raise ValueError("invalid discovery suggestion status")
        if expected_status is not None and expected_status not in {"review", "accepted", "suppressed", "stale"}:
            raise ValueError("invalid expected discovery suggestion status")
        query = (
            "UPDATE matcher_discovery_suggestions SET status = ?, last_seen_at = ? "
            "WHERE account_key = ? AND proposal_id = ?"
        )
        values: tuple[object, ...] = (status, _now(), account_key, proposal_id)
        if expected_status is not None:
            query += " AND status = ?"
            values += (expected_status,)
        with self._transaction() as connection:
            cursor = connection.execute(query, values)
            if cursor.rowcount == 0:
                return None
            row = connection.execute(
                "SELECT * FROM matcher_discovery_suggestions WHERE account_key = ? AND proposal_id = ?",
                (account_key, proposal_id),
            ).fetchone()
            assert row is not None
            return _discovery_suggestion_record(connection, row)

    def clear_discovery_suppression(self, *, account_key: str, proposal_id: str) -> bool:
        with self._transaction() as connection:
            cursor = connection.execute(
                """UPDATE matcher_discovery_suggestions SET status = 'review', last_seen_at = ?
                   WHERE account_key = ? AND proposal_id = ? AND status = 'suppressed'""",
                (_now(), account_key, proposal_id),
            )
            return cursor.rowcount > 0

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.path, timeout=30)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout = 30000")
        try:
            yield connection
        finally:
            connection.close()

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.path, timeout=30)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout = 30000")
        try:
            connection.execute("BEGIN IMMEDIATE")
            yield connection
            connection.commit()
        except BaseException:
            connection.rollback()
            raise
        finally:
            connection.close()


MAX_DISCOVERY_EVIDENCE = 10
MAX_DISCOVERY_TEXT_LENGTH = 2048


def _discovery_proposal_id(
    account_key: str,
    rule_id: str,
    classification_fingerprint: str,
    candidate_fingerprint: str,
) -> str:
    identity = json.dumps(
        [account_key, rule_id, classification_fingerprint, candidate_fingerprint],
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return "sha256:" + hashlib.sha256(identity.encode("utf-8")).hexdigest()


def _discovery_suggestion_record(
    connection: sqlite3.Connection,
    row: sqlite3.Row,
) -> DiscoverySuggestionRecord:
    evidence_rows = connection.execute(
        "SELECT * FROM matcher_discovery_evidence WHERE proposal_id = ? ORDER BY ordinal",
        (row["proposal_id"],),
    ).fetchall()
    return DiscoverySuggestionRecord(
        proposal_id=row["proposal_id"],
        account_key=row["account_key"],
        rule_id=row["rule_id"],
        target_action=row["target_action"],
        classification_fingerprint=row["classification_fingerprint"],
        candidate_fingerprint=row["candidate_fingerprint"],
        candidate=json.loads(row["candidate_json"]),
        support_count=row["support_count"],
        sample_match_count=row["sample_match_count"],
        candidate_confidence=row["candidate_confidence"],
        safe_probability=row["safe_probability"],
        exclusive_probability=row["exclusive_probability"],
        status=row["status"],
        model=row["model"],
        request_id=row["request_id"],
        created_at=row["created_at"],
        last_seen_at=row["last_seen_at"],
        evidence=tuple(
            DiscoveryEvidenceRecord(
                source_folder=item["source_folder"],
                uidvalidity=item["uidvalidity"],
                uid=item["uid"],
                jev_rule_id=item["jev_rule_id"],
                semantic_confidence=item["semantic_confidence"],
                from_address=item["from_address"],
                subject=item["subject"],
            )
            for item in evidence_rows
        ),
    )


def _require_text(value: object, label: str, *, max_length: int = 512) -> str:
    if not isinstance(value, str) or not value or len(value) > max_length:
        raise ValueError(f"{label} must be a non-empty string of at most {max_length} characters")
    return value


def _optional_text(value: object, label: str, max_length: int) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or len(value) > max_length:
        raise ValueError(f"{label} must be at most {max_length} characters")
    return value


def _bounded_metadata_text(value: object, label: str, *, allow_empty: bool = True) -> str:
    if not isinstance(value, str) or (not allow_empty and not value):
        raise ValueError(f"discovery evidence {label} must be text")
    return value[:MAX_DISCOVERY_TEXT_LENGTH]


def _candidate(candidate: object) -> dict[str, str]:
    if not isinstance(candidate, dict) or not candidate:
        raise ValueError("discovery candidate must be a non-empty Matcher mapping")
    if any(
        not isinstance(key, str)
        or not key
        or len(key) > 128
        or not isinstance(value, str)
        or not value
        or len(value) > MAX_DISCOVERY_TEXT_LENGTH
        for key, value in candidate.items()
    ):
        raise ValueError("discovery candidate must contain bounded non-empty text values")
    return dict(candidate)


def _evidence(value: object) -> DiscoveryEvidenceRecord:
    allowed = {
        "source_folder",
        "uidvalidity",
        "uid",
        "jev_rule_id",
        "semantic_confidence",
        "from_address",
        "subject",
    }
    if not isinstance(value, dict) or set(value) - allowed:
        raise ValueError("discovery evidence contains unsupported fields")
    folder = _bounded_metadata_text(value.get("source_folder"), "source folder", allow_empty=False)
    uidvalidity = value.get("uidvalidity")
    uid = value.get("uid")
    if isinstance(uidvalidity, bool) or not isinstance(uidvalidity, int) or uidvalidity < 0:
        raise ValueError("discovery evidence UIDVALIDITY must be a non-negative integer")
    if isinstance(uid, bool) or not isinstance(uid, int) or uid < 1:
        raise ValueError("discovery evidence UID must be a positive integer")
    jev_rule_id = _optional_text(value.get("jev_rule_id"), "JEV Rule id", 128)
    semantic_confidence_value = value.get("semantic_confidence")
    semantic_confidence = (
        None
        if semantic_confidence_value is None
        else _probability(semantic_confidence_value, "evidence semantic confidence")
    )
    return DiscoveryEvidenceRecord(
        source_folder=folder,
        uidvalidity=uidvalidity,
        uid=uid,
        jev_rule_id=jev_rule_id,
        semantic_confidence=semantic_confidence,
        from_address=_bounded_metadata_text(value.get("from_address", ""), "sender"),
        subject=_bounded_metadata_text(value.get("subject", ""), "subject"),
    )


def _probability(value: object, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{label} must be a probability")
    probability = float(value)
    if not math.isfinite(probability) or not 0 <= probability <= 1:
        raise ValueError(f"{label} must be between 0 and 1")
    return probability


def _record(row: sqlite3.Row) -> LearningRecord:
    return LearningRecord(
        account_key=row["account_key"],
        rule_id=row["rule_id"],
        classification_fingerprint=row["classification_fingerprint"],
        candidate_fingerprint=row["candidate_fingerprint"],
        decision=row["decision"],
        candidate=json.loads(row["candidate_json"]),
        semantic_confidence=row["semantic_confidence"],
        candidate_confidence=row["candidate_confidence"],
        safe_probability=row["safe_probability"],
        exclusive_probability=row["exclusive_probability"],
        model=row["model"],
        request_id=row["request_id"],
        created_at=row["created_at"],
        last_seen_at=row["last_seen_at"],
    )


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")
