from __future__ import annotations

from prompt_toolkit.formatted_text import StyleAndTextTuples
from prompt_toolkit.utils import get_cwidth

from ..actions import visible_actions
from ..state import WorkbenchState


def footer_fragments(state: WorkbenchState, *, width: int) -> StyleAndTextTuples:
    available_width = max(1, width - 2)
    parts: list[str] = []
    for spec in visible_actions(state):
        shortcut = ", ".join(spec.keys)
        label = f"{shortcut} {spec.label}"
        candidate = "   ".join((*parts, label))
        if sum(max(get_cwidth(char), 0) for char in candidate) <= available_width:
            parts.append(label)
    return [("class:footer", f" {'   '.join(parts)}")]
