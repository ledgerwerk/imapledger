from __future__ import annotations

from prompt_toolkit.formatted_text import StyleAndTextTuples

from ..sanitize import terminal_line
from ..state import EditorOverlay


def editor_prompt(overlay: EditorOverlay) -> StyleAndTextTuples:
    title = terminal_line(overlay.title)
    label = f"\n {terminal_line(overlay.field_label)}: " if overlay.field_label else ""
    instruction = "Ctrl-S save · Enter newline · Esc cancel" if overlay.multiline else "Enter save · Esc cancel"
    return [("class:header", f" {title} · {instruction}{label}\n")]
