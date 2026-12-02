from __future__ import annotations

from ..actions import ACTION_SPECS, ActionResolution, action_availability
from ..state import UiMode, WorkbenchState


def matching_actions(query: str, state: WorkbenchState) -> tuple[ActionResolution, ...]:
    needle = query.casefold().strip()
    actions = tuple(
        action_availability(spec, state)
        for spec in ACTION_SPECS
        if spec.workspace in (None, state.workspace) and UiMode.NORMAL in spec.modes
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
                " ".join(action.spec.keys),
                action.spec.operation_id or "",
            )
        ).casefold()
    )
