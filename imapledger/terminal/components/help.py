from __future__ import annotations

from prompt_toolkit.formatted_text import StyleAndTextTuples

from ..actions import visible_actions
from ..state import WorkbenchState


def help_fragments(state: WorkbenchState) -> StyleAndTextTuples:
    fragments: StyleAndTextTuples = [("class:header", " HELP · Commands from the action registry\n\n")]
    current_group = ""
    for spec in visible_actions(state):
        if spec.group != current_group:
            current_group = spec.group
            fragments.append(("class:header", f"\n {current_group}\n"))
        fragments.append(("", f" {', '.join(spec.display_keys):<12} {spec.label}\n"))
    fragments.append(("class:header", "\n Safety\n"))
    fragments.append(("class:muted", " c evaluates the opened message.\n"))
    fragments.append(("class:muted", " e explains the current result without re-evaluation.\n"))
    fragments.append(("class:muted", " a applies the current plan after confirmation and backend validation.\n"))
    fragments.append(("class:muted", " DELETE requires d authorization followed by y confirmation.\n"))
    fragments.append(("class:muted", " Enter or Escape cancels.\n"))
    fragments.append(("class:muted", " i explicitly analyzes embedded images.\n"))
    fragments.append(("class:muted", " I prompts before fetching remote images.\n"))
    fragments.append(("class:muted", " Image assessments are informational only.\n"))
    fragments.append(("class:muted", " Images never apply mail actions.\n"))
    fragments.append(("class:muted", "\n Esc closes help"))
    return fragments
