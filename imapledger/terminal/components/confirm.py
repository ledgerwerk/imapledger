from __future__ import annotations

from prompt_toolkit.formatted_text import StyleAndTextTuples

from ..events import ApplyRequest
from ..sanitize import terminal_line
from ..state import ConfirmOverlay


def confirm_fragments(confirmation: ConfirmOverlay) -> StyleAndTextTuples:
    fragments: StyleAndTextTuples = [("class:warning", f" {terminal_line(confirmation.title)}\n\n")]
    fragments.extend(("", f" {terminal_line(line)}\n") for line in confirmation.lines)
    if confirmation.confirm_kind == "mail.apply" and isinstance(confirmation.payload, ApplyRequest):
        if confirmation.payload.plan.action.value == "delete":
            authorization = "granted" if confirmation.delete_authorized else "not granted"
            fragments.append(("class:warning", f"\n Hard DELETE authorization: {authorization}.\n"))
            fragments.append(("class:footer", " d toggle DELETE authorization · y confirm · Enter/n/Esc cancel"))
            return fragments
    if confirmation.confirm_kind == "rules.migration.apply":
        result = getattr(confirmation.payload, "result", None)
        rules = getattr(getattr(result, "rules", None), "rules", ())
        if any(getattr(rule.action, "value", None) == "delete" for rule in rules):
            authorization = "granted" if confirmation.delete_authorized else "not granted"
            fragments.append(("class:warning", f"\n DELETE authorization: {authorization}.\n"))
            fragments.append(
                ("class:footer", " d toggle DELETE authorization · y apply migration · Enter/n/Esc cancel")
            )
            return fragments
    if confirmation.confirm_kind == "jobs.rule-run.apply" and confirmation.destructive:
        authorization = "granted" if confirmation.delete_authorized else "not granted"
        fragments.append(("class:warning", f"\n Configured DELETE authorization: {authorization}.\n"))
        fragments.append(("class:footer", " d toggle DELETE authorization · y confirm run · Enter/n/Esc cancel"))
        return fragments
    if confirmation.confirm_kind == "mail.images.remote":
        fragments.append(("class:footer", "\n y fetch and analyze · Enter/n/Esc cancel"))
        return fragments
    fragments.append(("class:footer", "\n y confirm · Enter/n/Esc cancel"))
    return fragments
