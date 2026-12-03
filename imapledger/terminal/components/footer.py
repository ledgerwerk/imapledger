from __future__ import annotations

from prompt_toolkit.formatted_text import StyleAndTextTuples
from prompt_toolkit.utils import get_cwidth

from ..actions import visible_actions
from ..state import WorkbenchState


def footer_fragments(state: WorkbenchState, *, width: int) -> StyleAndTextTuples:
    available_width = max(1, width - 2)
    fragments: StyleAndTextTuples = [("class:footer.label", " ")]
    parts: list[str] = []
    actions = visible_actions(state)
    help_action = next((spec for spec in actions if spec.id == "global.help"), None)
    help_label = None if help_action is None else f"{', '.join(help_action.display_keys)} {help_action.label}"
    for spec in actions:
        if spec.id == "global.help":
            continue
        shortcut = ", ".join(spec.display_keys)
        label = f"{shortcut} {spec.label}"
        candidate = "   ".join((*parts, label))
        candidate_with_help = "   ".join((candidate, help_label)) if help_label is not None else candidate
        if sum(max(get_cwidth(char), 0) for char in candidate_with_help) <= available_width:
            if parts:
                fragments.append(("class:footer.label", "   "))
            fragments.extend(
                [
                    ("class:footer.key", shortcut),
                    ("class:footer.label", f" {spec.label}"),
                ]
            )
            parts.append(label)
    if help_action is not None and help_label is not None:
        candidate = "   ".join((*parts, help_label))
        if sum(max(get_cwidth(char), 0) for char in candidate) <= available_width:
            if parts:
                fragments.append(("class:footer.label", "   "))
            fragments.extend(
                [
                    ("class:footer.key", ", ".join(help_action.display_keys)),
                    ("class:footer.label", f" {help_action.label}"),
                ]
            )
    return fragments
