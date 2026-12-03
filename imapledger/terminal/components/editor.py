from __future__ import annotations

from prompt_toolkit.formatted_text import StyleAndTextTuples

from ..sanitize import terminal_line
from ..state import EditorOverlay


def editor_prompt(overlay: EditorOverlay) -> StyleAndTextTuples:
    title = terminal_line(overlay.title)
    label = f"\n {terminal_line(overlay.field_label)}: " if overlay.field_label else ""
    save_key = overlay.save_key or ("Ctrl-S" if overlay.multiline else "Enter")
    if overlay.read_only:
        instruction = f"Read-only · {overlay.cancel_key} close"
    elif overlay.multiline:
        instruction = f"{save_key} save · Enter newline · {overlay.cancel_key} cancel"
    else:
        instruction = f"{save_key} save · {overlay.cancel_key} cancel"
    modified = " · modified" if overlay.dirty else ""
    fragments = [("class:header", f" {title}{modified} · {instruction}{label}\n")]
    if overlay.validation_error:
        fragments.append(("class:error", f" {terminal_line(overlay.validation_error)}\n"))
    return fragments
