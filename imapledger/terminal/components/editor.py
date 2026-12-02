from __future__ import annotations

from prompt_toolkit.formatted_text import StyleAndTextTuples

from ..sanitize import terminal_line
from ..state import EditorOverlay


def editor_prompt(overlay: EditorOverlay) -> StyleAndTextTuples:
    label = "Secret" if overlay.secret else terminal_line(overlay.title)
    instruction = "Ctrl-S save · Enter newline · Esc cancel" if overlay.multiline else "Enter save · Esc cancel"
    return [("class:header", f" {label} · {instruction}\n")]
