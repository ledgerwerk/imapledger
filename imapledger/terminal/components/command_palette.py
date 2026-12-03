from __future__ import annotations

from ..actions import ACTION_SPECS, ActionResolution, action_availability, action_context, action_matches_context
from ..state import UiMode, WorkbenchState


def matching_actions(query: str, state: WorkbenchState) -> tuple[ActionResolution, ...]:
    needle = query.casefold().strip()
    context = action_context(state)
    actions = tuple(
        action_availability(spec, state)
        for spec in ACTION_SPECS
        if action_matches_context(spec, context, mode=UiMode.NORMAL)
    )
    if not needle:
        return actions
    return tuple(
        action
        for action in actions
        if needle
        in " ".join(
            (
                action.spec.label,
                action.spec.id,
                action.spec.group,
                " ".join(action.spec.display_keys),
                action.spec.operation_id or "",
            )
        ).casefold()
    )
