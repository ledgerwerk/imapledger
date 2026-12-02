from __future__ import annotations

from ..message import MailSummary
from ..routing_models import RoutingAction, RoutingPlan
from .state import WorkbenchState


def visible_messages(state: WorkbenchState) -> tuple[MailSummary, ...]:
    if not state.message_filter:
        return state.rows
    needle = state.message_filter.casefold()
    return tuple(
        summary
        for summary in state.rows
        if needle
        in " ".join((str(summary.uid), summary.sender, summary.subject, summary.date, summary.message_id)).casefold()
    )


def apply_unavailable_reason(state: WorkbenchState, *, action_service_available: bool = True) -> str | None:
    if state.opened_message is None:
        return "Open a message before applying a rule."
    detail = state.opened_detail
    if (
        detail is None
        or detail.item.message is None
        or detail.folder != state.opened_message.folder
        or detail.uidvalidity != state.opened_message.uidvalidity
        or detail.item.uid != state.opened_message.uid
    ):
        return "Wait until the opened message detail is loaded before applying a rule."
    if state.evaluation is None:
        return "Evaluate this message with c first."
    if state.evaluation_ref != state.opened_message:
        return "The evaluation belongs to a different message. Evaluate this message again."
    if state.evaluation_read_only:
        return "This evaluation is read-only. Re-evaluate the message before applying a rule."
    if state.evaluation_running:
        return "Rule evaluation is still running."
    if state.action_running:
        return "A message action is already running."
    if not action_service_available:
        return "The message action service is unavailable."
    plan = state.evaluation
    if not isinstance(plan, RoutingPlan):
        return "The current evaluation is not actionable."
    if plan.folder != state.opened_message.folder or plan.uid != state.opened_message.uid:
        return "The evaluation target does not match the opened message. Evaluate this message again."
    if plan.action is RoutingAction.KEEP_IN_PLACE:
        return "The current rule plan keeps this message in place. No action is needed."
    if plan.action is RoutingAction.ALREADY_THERE:
        return "The message is already in the rule's destination."
    if plan.action is RoutingAction.ERROR:
        return "The rule evaluation has errors. Resolve them before applying a rule."
    if plan.winner_rule_id is None or plan.configured_action is None:
        return "The evaluation has no winning rule to apply."
    if plan.action is RoutingAction.MOVE and plan.destination is None:
        return "The MOVE plan has no destination."
    return None
