from __future__ import annotations

from imapledger.learning_store import LearningStore, default_learning_path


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
    assert default_learning_path() == tmp_path / "imapledger" / "learning.sqlite3"
