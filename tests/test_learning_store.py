from __future__ import annotations

import sqlite3

import pytest

from postlatch.learning_store import LearningStore, default_learning_path


def test_learning_store_keys_history_by_rule_fingerprint_and_candidate(tmp_path) -> None:
    store = LearningStore(tmp_path / "learning.sqlite3")
    values = {
        "account_key": "account-a",
        "rule_id": "newsletter",
        "classification_fingerprint": "sha256:rule-a",
        "candidate_fingerprint": "sha256:candidate-a",
        "candidate": {"from_address": "news@example.org"},
    }

    stored = store.record(**values, decision="rejected", semantic_confidence=0.98)

    assert store.get(**{key: value for key, value in values.items() if key != "candidate"}) == stored
    assert (
        store.get(
            account_key="account-a",
            rule_id="newsletter",
            classification_fingerprint="sha256:rule-b",
            candidate_fingerprint="sha256:candidate-a",
        )
        is None
    )
    assert store.history(account_key="account-a", rule_id="newsletter") == (stored,)
    assert store.history(account_key="account-b") == ()


def test_learning_store_suppression_can_be_cleared_without_touching_rejections(tmp_path) -> None:
    store = LearningStore(tmp_path / "learning.sqlite3")
    key = {
        "account_key": "account-a",
        "rule_id": "newsletter",
        "classification_fingerprint": "sha256:rule-a",
        "candidate_fingerprint": "sha256:candidate-a",
        "candidate": {"from_address": "news@example.org"},
    }
    suppressed = store.suppress(**key)

    assert suppressed.decision == "suppressed"
    assert store.clear_suppression(
        account_key="account-a",
        rule_id="newsletter",
        classification_fingerprint="sha256:rule-a",
        candidate_fingerprint="sha256:candidate-a",
    )
    assert (
        store.get(
            account_key="account-a",
            rule_id="newsletter",
            classification_fingerprint="sha256:rule-a",
            candidate_fingerprint="sha256:candidate-a",
        )
        is None
    )
    assert not store.clear_suppression(
        account_key="account-a",
        rule_id="newsletter",
        classification_fingerprint="sha256:rule-a",
        candidate_fingerprint="sha256:candidate-a",
    )


def test_learning_store_upserts_latest_decision_and_touches_last_seen(tmp_path) -> None:
    store = LearningStore(tmp_path / "learning.sqlite3")
    values = {
        "account_key": "account-a",
        "rule_id": "newsletter",
        "classification_fingerprint": "sha256:rule-a",
        "candidate_fingerprint": "sha256:candidate-a",
        "candidate": {"from_address": "news@example.org"},
    }
    first = store.record(**values, decision="review", candidate_confidence=0.7)
    accepted = store.record(**values, decision="accepted", candidate_confidence=0.99)

    assert accepted.created_at == first.created_at
    assert accepted.decision == "accepted"
    assert accepted.candidate_confidence == 0.99
    assert store.history(account_key="account-a") == (accepted,)


def test_default_learning_path_uses_xdg_state_home(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    assert default_learning_path() == tmp_path / "postlatch" / "learning.sqlite3"


def _discovery_values():
    return {
        "account_key": "account-a",
        "rule_id": "newsletter",
        "target_action": "keep",
        "classification_fingerprint": "sha256:rule-a",
        "candidate_fingerprint": "sha256:candidate-a",
        "candidate": {"from_address": "news@example.org"},
        "support_count": 3,
        "sample_match_count": 4,
        "candidate_confidence": 0.98,
        "safe_probability": 0.99,
        "exclusive_probability": 0.99,
        "model": "discovery-model",
        "request_id": "discovery-request",
    }


def _discovery_evidence(uid: int) -> dict[str, object]:
    return {
        "source_folder": "INBOX",
        "uidvalidity": 7,
        "uid": uid,
        "jev_rule_id": "newsletter",
        "semantic_confidence": 0.99,
        "from_address": "news@example.org",
        "subject": "Monthly Newsletter",
    }


def test_learning_store_persists_stable_discovery_suggestions_and_bounded_metadata(tmp_path) -> None:
    path = tmp_path / "learning.sqlite3"
    store = LearningStore(path)
    values = _discovery_values()

    first = store.record_discovery_suggestion(
        **values,
        evidence=tuple(_discovery_evidence(uid) for uid in range(1, 13)),
    )
    loaded = store.get_discovery_suggestion(account_key="account-a", proposal_id=first.proposal_id)

    reopened = LearningStore(path)
    assert reopened.get_discovery_suggestion(account_key="account-a", proposal_id=first.proposal_id) == first
    assert loaded == first
    assert first.proposal_id.startswith("sha256:")
    assert first.status == "review"
    assert len(first.evidence) == 10
    assert tuple(item.uid for item in first.evidence) == tuple(range(1, 11))
    assert first.evidence[0].subject == "Monthly Newsletter"
    with sqlite3.connect(path) as connection:
        evidence_columns = {row[1] for row in connection.execute("PRAGMA table_info(matcher_discovery_evidence)")}
    assert "body" not in evidence_columns

    updated = store.record_discovery_suggestion(
        **{**values, "candidate_confidence": 0.95},
        evidence=(_discovery_evidence(1),),
    )
    assert updated.proposal_id == first.proposal_id
    assert updated.created_at == first.created_at
    assert updated.candidate_confidence == 0.95
    assert len(updated.evidence) == 1
    assert store.discovery_suggestions(account_key="account-a", status="review") == (updated,)
    assert store.get_discovery_suggestion(account_key="account-b", proposal_id=first.proposal_id) is None

    with pytest.raises(ValueError, match="unsupported fields"):
        store.record_discovery_suggestion(
            **values,
            evidence=({**_discovery_evidence(2), "body": "must not persist"},),
        )


def test_learning_store_tracks_discovery_review_lifecycle_and_suppression(tmp_path) -> None:
    store = LearningStore(tmp_path / "learning.sqlite3")
    suggestion = store.record_discovery_suggestion(**_discovery_values(), evidence=(_discovery_evidence(1),))

    accepted = store.set_discovery_suggestion_status(
        account_key="account-a",
        proposal_id=suggestion.proposal_id,
        status="accepted",
        expected_status="review",
    )
    assert accepted is not None and accepted.status == "accepted"
    refreshed_accepted = store.record_discovery_suggestion(
        **_discovery_values(),
        evidence=(_discovery_evidence(2),),
    )
    assert refreshed_accepted.status == "accepted"
    assert (
        store.set_discovery_suggestion_status(
            account_key="account-a",
            proposal_id=suggestion.proposal_id,
            status="suppressed",
            expected_status="review",
        )
        is None
    )

    stale = store.set_discovery_suggestion_status(
        account_key="account-a",
        proposal_id=suggestion.proposal_id,
        status="stale",
        expected_status="accepted",
    )
    assert stale is not None and stale.status == "stale"
    rediscovered = store.record_discovery_suggestion(**_discovery_values(), evidence=(_discovery_evidence(2),))
    assert rediscovered.status == "review"

    suppressed = store.set_discovery_suggestion_status(
        account_key="account-a",
        proposal_id=suggestion.proposal_id,
        status="suppressed",
        expected_status="review",
    )
    assert suppressed is not None and suppressed.status == "suppressed"
    still_suppressed = store.record_discovery_suggestion(
        **_discovery_values(),
        evidence=(_discovery_evidence(3),),
    )
    assert still_suppressed.status == "suppressed"
    assert not store.discovery_suggestions(account_key="account-a", status="review")
    assert store.clear_discovery_suppression(account_key="account-a", proposal_id=suggestion.proposal_id)
    assert store.discovery_suggestions(account_key="account-a", status="review")[0].status == "review"
