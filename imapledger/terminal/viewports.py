from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Viewport:
    cursor: int
    start: int
    height: int
    total: int

    def move(self, delta: int) -> Viewport:
        return Viewport(self.cursor + delta, self.start, self.height, self.total).ensure_visible()

    def page(self, delta_pages: int) -> Viewport:
        return self.move(delta_pages * max(self.height, 1))

    def first(self) -> Viewport:
        return Viewport(0, self.start, self.height, self.total).ensure_visible()

    def last(self) -> Viewport:
        return Viewport(max(self.total - 1, 0), self.start, self.height, self.total).ensure_visible()

    def ensure_visible(self) -> Viewport:
        height = max(self.height, 1)
        total = max(self.total, 0)
        cursor = min(max(self.cursor, 0), max(total - 1, 0))
        start = min(max(self.start, 0), max(total - height, 0))
        if cursor < start:
            start = cursor
        elif cursor >= start + height:
            start = cursor - height + 1
        return Viewport(cursor, start, height, total)
