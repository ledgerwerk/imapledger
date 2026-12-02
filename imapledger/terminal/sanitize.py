from __future__ import annotations

import re
import unicodedata

from prompt_toolkit.utils import get_cwidth

_STRING_CONTROL = re.compile(
    r"(?:\x1b\]|\x1bP|\x1bX|\x1b\^|\x1b_|\x9d|\x90|\x98|\x9e|\x9f).*?(?:\x07|\x1b\\|\x9c|$)",
    re.DOTALL,
)
_CSI = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]")
_ESC = re.compile(r"\x1b[ -/]*[@-~]")


def terminal_safe(text: str) -> str:
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = _STRING_CONTROL.sub("", text)
    text = _CSI.sub("", text)
    text = _ESC.sub("", text)
    return "".join(char for char in text if char in "\n\t" or unicodedata.category(char) not in {"Cc", "Cs"})


def terminal_line(text: str) -> str:
    return " ".join(terminal_safe(text).replace("\t", " ").splitlines())


def truncate_display_width(text: str, width: int, *, suffix: str = "…") -> str:
    if width <= 0:
        return ""
    text = terminal_safe(text)
    if sum(max(get_cwidth(char), 0) for char in text) <= width:
        return text
    suffix_width = sum(max(get_cwidth(char), 0) for char in suffix)
    available = max(0, width - suffix_width)
    result: list[str] = []
    used = 0
    for char in text:
        char_width = max(get_cwidth(char), 0)
        if used + char_width > available:
            break
        result.append(char)
        used += char_width
    return "".join(result) + (suffix if suffix_width <= width else "")
