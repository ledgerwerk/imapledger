from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Protocol

from pyjev import DecisionEngine
from pyjev.decisions import Decision
from pyjev.results import BoxResult, BundleResult, ChoiceResult, NoulResult, ScoreResult

DecisionResult = NoulResult | ChoiceResult | ScoreResult | BoxResult | BundleResult


class DecisionEvaluator(Protocol):
    def evaluate(
        self,
        decision: Decision,
        *,
        state: Any,
        model: str | None = None,
        assets: Mapping[str, Any] | None = None,
    ) -> DecisionResult: ...

    def __enter__(self) -> DecisionEvaluator: ...

    def __exit__(self, exc_type: object, exc_value: object, traceback: object) -> None: ...


def new_decision_engine(*, images: bool = False) -> DecisionEngine:
    """Create imapledger's PyJEV v0.2 execution engine.

    Provider selection is intentionally fixed to TypeSafe in this migration.
    """
    return DecisionEngine(provider="typesafe", images=images)
