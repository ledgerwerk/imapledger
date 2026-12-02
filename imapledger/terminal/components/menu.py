from __future__ import annotations

from prompt_toolkit.formatted_text import StyleAndTextTuples

from ..sanitize import terminal_line
from ..state import MenuOverlay


def menu_fragments(menu: MenuOverlay) -> StyleAndTextTuples:
    fragments: StyleAndTextTuples = [("class:header", f" {terminal_line(menu.title)}\n")]
    for index, choice in enumerate(menu.choices):
        style = "class:list.selected" if index == menu.selected_index else ""
        fragments.append((style, f"{'>' if index == menu.selected_index else ' '} {terminal_line(choice)}\n"))
    fragments.append(("class:muted", "\n j/k move · Enter select · Esc cancel"))
    return fragments
