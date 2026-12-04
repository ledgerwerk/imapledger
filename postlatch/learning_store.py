from __future__ import annotations

import json
import os
import sqlite3
from collections.abc import Iterator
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
