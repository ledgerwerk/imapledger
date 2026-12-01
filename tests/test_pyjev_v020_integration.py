from __future__ import annotations

from typing import Any

from pyjev import DecisionEngine
from pyjev.providers import ProviderCapabilities, ProviderRequest, ProviderResponse
from pyjev.results import NoulResult

from imapledger.message import MailMessage
from imapledger.routing_evaluator import RoutingEvaluator
from imapledger.routing_models import RoutingRule, RuleSet, RuleType


class FakeProvider:
    name = "imapledger-test"
    capabilities = ProviderCapabilities(
        primitives=frozenset({"noul", "choice", "score"}),
        structured_entries=True,
        bundles=True,
        max_choice_options=255,
        max_score_levels=10,
    )

    def __init__(self) -> None:
        self.requests: list[ProviderRequest] = []
        self.closed = False

    def execute(self, request: ProviderRequest) -> ProviderResponse:
        self.requests.append(request)
        answers = {
            name: NoulResult(
                value=0.95,
                model="fake-model",
                usage={},
                raw={"noul": 0.95},
                request_id="fake-request",
            )
            for name in request.questions
        }
        return ProviderResponse(
            provider=self.name,
            model="fake-model",
            answers=answers,
            usage={},
            request_id="fake-request",
            raw={},
        )

    def models(self) -> list[dict[str, Any]]:
        return []

    def close(self) -> None:
        self.closed = True


def _message() -> MailMessage:
    return MailMessage(
        77,
        "subject",
        "sender@example.org",
        (),
        "",
        "mail body",
        from_address="sender@example.org",
    )


def _semantic(rule_id: str, destination: str) -> RoutingRule:
    return RoutingRule(
        id=rule_id,
        enabled=True,
        type=RuleType.SEMANTIC,
        destination=destination,
        description=f"Messages belonging to {rule_id}.",
        match_at=0.9,
    )


def test_routing_uses_real_pyjev_decision_engine_with_one_fake_provider_request() -> None:
    provider = FakeProvider()
    engine = DecisionEngine(provider=provider)
    rules = RuleSet(
        (
            _semantic("invoice", "INBOX.Invoices"),
            _semantic("newsletter", "INBOX.Newsletters"),
        )
    )

    with RoutingEvaluator(engine_factory=lambda: engine) as evaluator:
        plan = evaluator.plan("INBOX.Archive", _message(), rules)

    assert len(provider.requests) == 1
    assert set(provider.requests[0].questions) == {"semantic__invoice", "semantic__newsletter"}
    assert plan.winner_rule_id == "invoice"
    assert plan.model == "fake-model"
    assert plan.request_id == "fake-request"
