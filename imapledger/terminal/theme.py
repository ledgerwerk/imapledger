from __future__ import annotations

import os
from collections.abc import Mapping

from prompt_toolkit.styles import Style

_COLOR_STYLES = {
    "header": "bold fg:ansicyan",
    "header.brand": "bold fg:ansibrightcyan",
    "workspace": "fg:ansigray",
    "workspace.active": "bold fg:ansiyellow",
    "connection.connected": "bold fg:ansigreen",
    "connection.disconnected": "bold fg:ansiyellow",
    "connection.error": "bold fg:ansired",
    "panel.title": "bold fg:ansicyan",
    "panel.title.focused": "bold fg:ansibrightcyan",
    "panel.separator": "fg:ansibrightblack",
    "panel.border.focused": "bold fg:ansicyan",
    "list.selected": "reverse",
    "list.read": "fg:ansigray",
    "list.unread": "bold fg:ansicyan",
    "list.disabled": "dim",
    "list.dim": "dim",
    "status": "fg:ansicyan",
    "status.running": "bold fg:ansiyellow",
    "status.completed": "bold fg:ansigreen",
    "status.stopped": "bold fg:ansiyellow",
    "status.failed": "bold fg:ansired",
    "job.live": "bold fg:ansigreen",
    "job.paused": "bold fg:ansiyellow",
    "job.preview": "fg:ansicyan",
    "job.apply": "bold fg:ansiyellow",
    "outcome.match": "fg:ansigreen",
    "outcome.no-match": "fg:ansigray",
    "outcome.would-move": "fg:ansiyellow",
    "outcome.moved": "fg:ansigreen",
    "outcome.error": "bold fg:ansired",
    "rule": "bold fg:ansicyan",
    "rule.matcher": "fg:ansimagenta",
    "rule.jev": "fg:ansimagenta",
    "warning": "bold fg:ansiyellow",
    "error": "bold fg:ansired",
    "success": "bold fg:ansigreen",
    "muted": "dim",
    "footer": "fg:ansigray",
    "footer.key": "bold fg:ansicyan",
    "footer.label": "fg:ansigray",
}

_MONOCHROME_STYLES = {
    "header": "bold",
    "header.brand": "bold underline",
    "workspace": "",
    "workspace.active": "bold underline",
    "connection.connected": "bold",
    "connection.disconnected": "bold underline",
    "connection.error": "bold underline",
    "panel.title": "bold",
    "panel.title.focused": "bold underline",
    "panel.separator": "dim",
    "panel.border.focused": "bold",
    "list.selected": "reverse",
    "list.read": "dim",
    "list.unread": "bold",
    "list.disabled": "dim",
    "list.dim": "dim",
    "status": "",
    "status.running": "bold",
    "status.completed": "bold",
    "status.stopped": "bold underline",
    "status.failed": "bold underline",
    "job.live": "bold",
    "job.paused": "bold underline",
    "job.preview": "underline",
    "job.apply": "bold underline",
    "outcome.match": "bold",
    "outcome.no-match": "dim",
    "outcome.would-move": "underline",
    "outcome.moved": "bold",
    "outcome.error": "bold underline",
    "rule": "bold",
    "rule.matcher": "underline",
    "rule.jev": "underline",
    "warning": "bold underline",
    "error": "bold underline",
    "success": "bold",
    "muted": "dim",
    "footer": "",
    "footer.key": "bold underline",
    "footer.label": "",
}


def build_style(*, color: bool = True) -> Style:
    return Style.from_dict(_COLOR_STYLES if color else _MONOCHROME_STYLES)


def color_enabled_from_environment(environ: Mapping[str, str] | None = None) -> bool:
    environment = os.environ if environ is None else environ
    return not bool(environment.get("NO_COLOR"))
