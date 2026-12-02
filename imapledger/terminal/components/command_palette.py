from __future__ import annotations

from ..actions import ActionSpec, visible_actions
from ..state import UiMode, WorkbenchState


def matching_actions(query: str, state: WorkbenchState) -> tuple[ActionSpec, ...]:
    needle = query.casefold().strip()
    actions = visible_actions(state) if state.mode is UiMode.SEARCH else visible_actions(state)
    if not needle:
        return actions
    return tuple(
        action
        for action in actions
        if needle in " ".join((action.label, action.id, action.group, " ".join(action.keys))).casefold()
    )
