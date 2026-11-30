from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any

from textual.events import Resize
from textual.widgets import Static


class MainPane(str, Enum):
    FOLDERS = "folders"
    MESSAGES = "messages"
    DETAIL = "message-detail"


@dataclass(frozen=True, slots=True)
class ShortcutHint:
    key: str
    label: str


class ContextShortcutBar(Static):
    def __init__(self, **kwargs: Any) -> None:
        self._hints: tuple[ShortcutHint, ...] = ()
        super().__init__("", markup=False, **kwargs)

    def update_hints(self, hints: tuple[ShortcutHint, ...]) -> None:
        self._hints = hints
        self._render_hints(self.size.width)

    def on_resize(self, event: Resize) -> None:
        self._render_hints(event.size.width)

    def _render_hints(self, width: int) -> None:
        separator = "   "

        def render(hints: tuple[ShortcutHint, ...]) -> str:
            return separator.join(f"{hint.key} {hint.label}" for hint in hints)

        full_line = render(self._hints)
        if width <= 0 or len(full_line) <= width:
            self.update(full_line)
            return

        essential = tuple(hint for hint in self._hints if hint.key in {"h", "q"})
        selected: list[ShortcutHint] = []
        for hint in self._hints:
            if hint in essential:
                continue
            if len(render((*selected, hint, *essential))) <= width:
                selected.append(hint)

        line = render((*selected, *essential))
        self.update(line if len(line) <= width else line[:width])
