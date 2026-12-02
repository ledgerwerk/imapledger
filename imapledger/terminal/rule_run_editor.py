from __future__ import annotations

import json
import tomllib


def rule_run_editor_text(request: object, available_folders: tuple[str, ...] = ()) -> str:
    folders = json.dumps(list(getattr(request, "folders", ())), ensure_ascii=False)
    limit = getattr(request, "limit", 10)
    limit_text = "" if limit is None else str(limit)
    scope = json.dumps(getattr(request, "rule_scope", None) or "", ensure_ascii=False)
    apply = str(bool(getattr(request, "apply", False))).lower()
    new_run = str(bool(getattr(request, "new_run", False))).lower()
    retry_errors = str(bool(getattr(request, "retry_errors", False))).lower()
    return (
        "# Choose source folders from the selectable mailbox folders.\n"
        f"# Available: {json.dumps(list(available_folders), ensure_ascii=False)}\n"
        f"folders = {folders}\n"
        f"apply = {apply}\n"
        f"limit = {limit_text or json.dumps('')}\n"
        f"sort = {json.dumps(getattr(request, 'sort', 'oldest'))}\n"
        f"rule_scope = {scope}\n"
        f"new_run = {new_run}\n"
        f"retry_errors = {retry_errors}\n"
    )


def parse_rule_run_editor(source: str) -> object:
    from ..application.rule_run import RuleRunRequest

    values = tomllib.loads(source)
    allowed = {"folders", "apply", "limit", "sort", "rule_scope", "new_run", "retry_errors"}
    unknown = set(values) - allowed
    if unknown:
        raise ValueError(f"unknown option(s): {', '.join(sorted(unknown))}")

    folders = values.get("folders")
    if not isinstance(folders, list) or not folders or any(not isinstance(folder, str) for folder in folders):
        raise ValueError("folders must be a non-empty array of folder names")

    for name in ("apply", "new_run", "retry_errors"):
        if name in values and not isinstance(values[name], bool):
            raise ValueError(f"{name} must be true or false")

    limit_value = values.get("limit", 10)
    if isinstance(limit_value, str) and not limit_value.strip():
        limit = None
    elif isinstance(limit_value, int) and not isinstance(limit_value, bool):
        limit = limit_value
    else:
        raise ValueError("limit must be a positive integer or an empty string for unlimited")

    sort = values.get("sort", "oldest")
    if sort not in {"oldest", "newest"}:
        raise ValueError("sort must be oldest or newest")
    rule_scope = values.get("rule_scope", "")
    if not isinstance(rule_scope, str):
        raise ValueError("rule_scope must be a string")

    return RuleRunRequest(
        folders=tuple(folders),
        apply=values.get("apply", False),
        limit=limit,
        sort=sort,
        rule_scope=rule_scope.strip() or None,
        new_run=values.get("new_run", False),
        retry_errors=values.get("retry_errors", False),
    )
