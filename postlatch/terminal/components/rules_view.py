from __future__ import annotations

from prompt_toolkit.formatted_text import StyleAndTextTuples

from ...application.rules import matcher_values
from ...rule_recipes import list_recipes
from ...rules import describe_match
from ..sanitize import terminal_line, terminal_safe, truncate_display_width
from ..state import WorkbenchState


def rule_list_rows(state: WorkbenchState, *, width: int, focused: bool) -> StyleAndTextTuples:
    rules = state.routing_rules
    fragments: StyleAndTextTuples = [
        (
            "class:panel.title.focused" if focused else "class:panel.title",
            f" RULES · {len(rules.rules)} rules · {sum(rule.enabled for rule in rules.rules)} enabled\n",
        )
    ]
    if not rules.rules:
        if state.rules_error:
            message = "Rules could not be loaded. Press M to preview migration."
        elif not state.rule_service_available:
            message = "Load a valid local configuration before editing rules."
        else:
            message = "No rules. Press n to create one or browse recipes."
        fragments.append(("class:muted", f"   {message}\n"))
        return fragments
    for index, rule in enumerate(rules.rules):
        selected = index == state.rule_index
        style = "class:list.selected" if selected and focused else ""
        enabled = "on" if rule.enabled else "off"
        stale = sum(matcher.is_stale(rule, rules.default_match_at) for matcher in rule.matchers)
        active = sum(
            matcher.enabled and not matcher.is_stale(rule, rules.default_match_at) for matcher in rule.matchers
        )
        action = rule.action.value.upper()
        if rule.destination:
            action += f" → {rule.destination}"
        title = (
            f"{'>' if selected else ' '} {index + 1:>2} {enabled:<3} {rule.id} · {action} "
            f"· {active} active / {stale} stale"
        )
        fragments.append((style, truncate_display_width(terminal_line(title), max(1, width - 1)) + "\n"))
    return fragments


def rules_detail_rows(state: WorkbenchState, *, width: int, visible_lines: int = 20) -> StyleAndTextTuples:
    view = state.rules_view
    if view == "suggestions":
        rows = _discovery_suggestion_rows(state, width)
    elif view == "suggestion-detail":
        rows = _discovery_suggestion_detail_rows(state, width)
    elif view == "matchers":
        rows = _matcher_rows(state, width)
    elif view == "recipes":
        rows = _recipe_rows(state, width)
    elif view == "history":
        rows = _history_rows(state, width)
    elif view == "learning-preview":
        rows = _learning_preview_rows(state, width)
    elif view == "migration":
        rows = _migration_rows(state, width)
    elif view == "test":
        rows = _test_rows(state, width)
    elif view == "toml":
        rows = _toml_rows(state, width)
    else:
        rows = _rule_detail_rows(state, width)
    lines = [(style, line) for style, text in rows for line in text.splitlines(keepends=True)]
    start = min(max(state.rules_scroll, 0), max(len(lines) - visible_lines, 0))
    if state.rules_panel == "list" and view in {"matchers", "recipes", "history", "suggestions"}:
        selected = next(
            (index for index, (style, _) in enumerate(lines) if "class:list.selected" in style),
            None,
        )
        if selected is not None:
            start = min(max(start, selected - visible_lines + 1), max(len(lines) - visible_lines, 0))
    return lines[start : start + visible_lines]


def _rule_detail_rows(state: WorkbenchState, width: int) -> StyleAndTextTuples:
    rule = _selected_rule(state)
    if state.rules_error:
        return [
            ("class:warning", f" Rules file could not be loaded ({terminal_line(state.rules_error)}).\n"),
            ("class:muted", " Use M to preview explicit legacy migration.\n"),
        ]
    if not state.rule_service_available:
        return [("class:warning", " Load a valid local configuration before editing rules.\n")]
    if rule is None:
        return [("class:muted", " Select a rule to inspect its definition and Matcher status.\n")]
    rules = state.routing_rules
    action = rule.action.value.upper()
    if rule.destination:
        action += f" → {rule.destination}"
    stale = sum(matcher.is_stale(rule, rules.default_match_at) for matcher in rule.matchers)
    learned = sum(matcher.origin.value == "learned" for matcher in rule.matchers)
    manual = sum(matcher.origin.value != "learned" for matcher in rule.matchers)
    fragments: StyleAndTextTuples = [
        ("class:header", f" {terminal_line(rule.id)}\n"),
        ("", f" Type: {rule.type.value}\n"),
        ("", f" State: {'enabled' if rule.enabled else 'disabled'}\n"),
        ("", f" Action: {terminal_line(action)}\n"),
        ("", f" Learning: {rule.learning.value}\n"),
        ("", f" Source folders: {terminal_line(', '.join(rule.source_folders) or 'all folders')}\n"),
        ("", f" Matchers: {len(rule.matchers)} ({manual} manual/migrated, {learned} learned, {stale} stale)\n"),
    ]
    if rule.recipe:
        fragments.append(("", f" Recipe: {terminal_line(rule.recipe)}\n"))
    if rule.options:
        fragments.append(("", f" Options: {terminal_line(str(dict(rule.options)))}\n"))
    if rule.definition:
        fragments.append(("class:header", "\n Definition\n"))
        fragments.extend(("", f" {terminal_line(line)}\n") for line in terminal_safe(rule.definition).splitlines())
    if not rule.definition and not rule.matchers:
        fragments.append(("class:muted", "\n No semantic definition or Matcher is configured.\n"))
    fragments.append(("class:muted", "\n Rule priority is top to bottom. No match leaves the message in place.\n"))
    return _fit(fragments, width)


def _matcher_rows(state: WorkbenchState, width: int) -> StyleAndTextTuples:
    rule = _selected_rule(state)
    if rule is None:
        return [("class:warning", " Select a rule before managing Matchers.\n")]
    fragments: StyleAndTextTuples = [("class:header", f" {rule.id} · Matchers\n")]
    if not rule.matchers:
        fragments.append(("class:muted", " No Matchers are configured. Press n to add a manual Matcher.\n"))
        return fragments
    for index, matcher in enumerate(rule.matchers):
        stale = matcher.is_stale(rule, state.routing_rules.default_match_at)
        status = "stale" if stale else "enabled" if matcher.enabled else "disabled"
        selected = index == state.matcher_index
        style = "class:list.selected" if selected else ""
        fragments.append(
            (
                style,
                truncate_display_width(
                    terminal_line(f"{'>' if selected else ' '} {status} · {matcher.id} · {matcher.origin.value}"),
                    max(1, width - 1),
                )
                + "\n",
            )
        )
        if selected:
            fragments.append(("", f"   Condition: {terminal_line(describe_match(matcher.match))}\n"))
            if matcher.learned_for:
                fragments.append(("class:muted", f"   Learned for: {terminal_line(matcher.learned_for)}\n"))
            if stale:
                fragments.append(
                    (
                        "class:warning",
                        "   Definition changed. Revalidate before relying on this learned Matcher.\n",
                    )
                )
    return _fit(fragments, width)


def _recipe_rows(state: WorkbenchState, width: int) -> StyleAndTextTuples:
    recipes = list_recipes(
        category=None if state.recipe_category == "All" else state.recipe_category,
        search=state.recipe_query or None,
    )
    fragments: StyleAndTextTuples = [
        (
            "class:header",
            f" Recipe catalog · {terminal_line(state.recipe_category)} · "
            f"search {terminal_line(state.recipe_query or 'none')}\n",
        )
    ]
    if not recipes:
        fragments.append(("class:muted", " No recipes match these filters.\n"))
        return fragments
    index = min(state.rule_index, len(recipes) - 1)
    for i, recipe in enumerate(recipes):
        selected = i == index
        fragments.append(
            (
                "class:list.selected" if selected else "",
                truncate_display_width(
                    terminal_line(f"{'>' if selected else ' '} {recipe.title} · {recipe.category} · {recipe.id}"),
                    max(1, width - 1),
                )
                + "\n",
            )
        )
    recipe = recipes[index]
    fragments.extend(
        (
            ("class:header", "\n Recipe details\n"),
            ("", f" {terminal_line(recipe.description)}\n"),
            ("", f" Default rule ID: {terminal_line(recipe.default_rule_id)}\n"),
            ("", f" Default action: {recipe.default_action.value}\n"),
        )
    )
    if recipe.uses_model:
        fragments.append(("class:muted", " Uses the configured model for classification.\n"))
    return _fit(fragments, width)


def _history_rows(state: WorkbenchState, width: int) -> StyleAndTextTuples:
    rule = _selected_rule(state)
    rule_id = state.learning_history[0].rule_id if state.learning_history else rule.id if rule else "all rules"
    fragments: StyleAndTextTuples = [("class:header", f" Learning history · {terminal_line(rule_id)}\n")]
    if not state.learning_history:
        fragments.append(("class:muted", " No local learning history is recorded.\n"))
        return fragments
    for index, record in enumerate(state.learning_history):
        style = "class:list.selected" if index == state.rule_index else ""
        row = terminal_line(
            f"{'>' if index == state.rule_index else ' '} {record.last_seen_at} · {record.rule_id} · {record.decision}"
        )
        fragments.append((style, truncate_display_width(row, max(1, width - 1)) + "\n"))
        if record.decision == "suppressed":
            fragments.append(
                (
                    "class:muted",
                    f"   Candidate fingerprint: {terminal_line(record.candidate_fingerprint)}\n",
                )
            )
            fragments.append(("", f"   Condition: {terminal_line(str(record.candidate))}\n"))
    return _fit(fragments, width)


def _discovery_suggestion_rows(state: WorkbenchState, width: int) -> StyleAndTextTuples:
    filter_rule_id = state.discovery_suggestion_rule_filter
    scope = f"Rule {terminal_line(filter_rule_id)}" if filter_rule_id else "all Rules"
    suggestions = state.discovery_suggestions
    fragments: StyleAndTextTuples = [
        ("class:header", f" Matcher discovery suggestions · {len(suggestions)} pending · {scope}\n")
    ]
    if not suggestions:
        fragments.append(
            ("class:muted", " No pending suggestions. Run Discover Matchers or return to the Rules list.\n")
        )
        return fragments
    for index, suggestion in enumerate(suggestions):
        selected = index == state.discovery_suggestion_index
        style = "class:list.selected" if selected else ""
        candidate = describe_match(matcher_values(suggestion.candidate))
        row = (
            f"{'>' if selected else ' '} {suggestion.rule_id} · support {suggestion.support_count} · "
            f"safe {suggestion.safe_probability:.0%} · {candidate}"
        )
        fragments.append((style, truncate_display_width(terminal_line(row), max(1, width - 1)) + "\n"))
        if selected:
            fragments.append(
                ("class:muted", f"   Proposal {terminal_line(suggestion.proposal_id[:20])} · Enter to inspect\n")
            )
    return fragments


def _discovery_suggestion_detail_rows(state: WorkbenchState, width: int) -> StyleAndTextTuples:
    if not 0 <= state.discovery_suggestion_index < len(state.discovery_suggestions):
        return [("class:muted", " No pending Matcher suggestion is selected.\n")]
    suggestion = state.discovery_suggestions[state.discovery_suggestion_index]
    fragments: StyleAndTextTuples = [
        ("class:header", f" Matcher suggestion · {terminal_line(suggestion.rule_id)}\n"),
        ("", f" Proposal ID: {terminal_line(suggestion.proposal_id)}\n"),
        ("", f" Action: {terminal_line(suggestion.target_action)}\n"),
        ("", f" Candidate: {terminal_line(describe_match(matcher_values(suggestion.candidate)))}\n"),
        ("", f" Support: {suggestion.support_count} messages · {suggestion.sample_match_count} sample matches\n"),
        (
            "",
            f" Confidence: {suggestion.candidate_confidence:.2f} · safe {suggestion.safe_probability:.2f} · "
            f"exclusive {suggestion.exclusive_probability:.2f}\n",
        ),
        ("", f" Model: {terminal_line(suggestion.model or 'unknown')} · status {suggestion.status}\n"),
        ("class:header", "\n Stored source examples (metadata only)\n"),
    ]
    if not suggestion.evidence:
        fragments.append(("class:warning", " No source examples are available for inspection.\n"))
    for index, example in enumerate(suggestion.evidence):
        selected = index == state.discovery_example_index
        marker = ">" if selected else " "
        style = "class:list.selected" if selected else ""
        fragments.append(
            (
                style,
                f" {marker} {index + 1}. {terminal_line(example.source_folder)} · UID {example.uid} "
                f"(UIDVALIDITY {example.uidvalidity})\n",
            )
        )
        fragments.append(("", f"    From: {terminal_line(example.from_address or '(unknown)')}\n"))
        fragments.append(("", f"    Subject: {terminal_line(example.subject or '(no subject)')}\n"))
    fragments.append(
        (
            "class:muted",
            "\n Press h/l to browse examples, e to open, a to accept, or x to reject. "
            "Acceptance adds only the deterministic Matcher.\n",
        )
    )
    return _fit(fragments, width)


def _learning_preview_rows(state: WorkbenchState, width: int) -> StyleAndTextTuples:
    preview = state.learning_preview
    if preview is None:
        return [("class:muted", " No learning proposal is available.\n")]
    lines = [
        ("class:header", " Learning proposal\n"),
        ("", f" Source example: {state.learning_preview_ref.folder} UID {state.learning_preview_ref.uid}\n"),
        ("", f" Target rule: {terminal_line(preview.target_rule_id)}\n"),
        ("", f" Proposal status: {terminal_line(preview.status)}\n"),
    ]
    context = getattr(preview, "target_rule_context", None) or {}
    source_folders = context.get("source_folders", ())
    scope = ", ".join(terminal_line(str(folder)) for folder in source_folders) or "all source folders"
    lines.append(
        (
            "class:warning",
            f" Scope warning: this Matcher applies to {scope}, not only the example message.\n",
        )
    )
    if preview.semantic_fit is not None:
        lines.append(("", f" Classification fit: {preview.semantic_fit:.2f}\n"))
    if preview.proposed_matcher is not None:
        lines.append(("", f" Candidate: {terminal_line(describe_match(preview.proposed_matcher))}\n"))
    for label, field in (
        ("Candidate confidence", "candidate_confidence"),
        ("Generalization safety", "safe_probability"),
        ("Competing-rule exclusivity", "exclusive_probability"),
    ):
        value = getattr(preview, field)
        if value is not None:
            lines.append(("", f" {label}: {value:.2f}\n"))
    if preview.status == "review":
        lines.append(("class:warning", " Below the automatic-learning thresholds. Review carefully before saving.\n"))
    if preview.conflict_rule_id:
        lines.append(
            (
                "class:warning",
                f" Conflicts with higher-priority rule {terminal_line(preview.conflict_rule_id)}.\n",
            )
        )
    if preview.status in {"no-safe-candidate", "message-does-not-fit-rule", "conflict"}:
        lines.append(("class:warning", " This proposal cannot be saved.\n"))
    lines.append(("class:muted", " Saving adds a deterministic Matcher only. The example message is never routed.\n"))
    return _fit(lines, width)


def _migration_rows(state: WorkbenchState, width: int) -> StyleAndTextTuples:
    preview = state.migration_preview
    if preview is None:
        return [("class:muted", " No legacy migration preview is available.\n")]
    result = preview.result
    fragments: StyleAndTextTuples = [
        ("class:header", " Legacy rule migration preview\n"),
        ("", f" Source schema: {result.source_schema}\n"),
        ("", f" Rules after migration: {len(result.rules.rules)}\n"),
        ("", f" Source digest: {terminal_line(preview.source_digest)}\n"),
    ]
    if result.warnings:
        fragments.append(("class:warning", " Warnings\n"))
        fragments.extend(("", f"  {terminal_line(warning)}\n") for warning in result.warnings)
    if any(rule.action.value == "delete" for rule in result.rules.rules):
        fragments.append(
            (
                "class:warning",
                " Migration creates a DELETE rule. Applying requires d authorization and y confirmation.\n",
            )
        )
    fragments.append(("class:muted", " The source file is rechecked before migration is written.\n"))
    return _fit(fragments, width)


def _test_rows(state: WorkbenchState, width: int) -> StyleAndTextTuples:
    plan = state.rule_test_plan
    if state.rule_test_running:
        return [("class:status", " Testing the selected rule against the opened message. No action will be applied.\n")]
    if plan is None:
        return [("class:muted", " No rule test result is available.\n")]
    fragments: StyleAndTextTuples = [
        ("class:header", f" Rule test · {terminal_line(plan.folder)} UID {plan.uid}\n"),
        ("", f" Classification: {plan.classification_method.value}\n"),
        ("", f" Result: {plan.action.value}\n"),
        ("", f" Destination: {terminal_line(plan.destination or 'none')}\n"),
    ]
    for result in plan.rule_results:
        confidence = "" if result.confidence is None else f" · {result.confidence:.0%} confidence"
        detail = "" if not result.detail else f" · {terminal_line(result.detail)}"
        fragments.append(("", f" {terminal_line(result.rule_id)} · {result.state.value}{confidence}{detail}\n"))
    fragments.append(("class:muted", "\n Read-only. No message was moved or deleted.\n"))
    return _fit(fragments, width)


def _toml_rows(state: WorkbenchState, width: int) -> StyleAndTextTuples:
    lines = terminal_safe(state.rules_toml_preview).splitlines()
    fragments: StyleAndTextTuples = [("class:header", " Rules TOML preview · read-only\n")]
    fragments.extend(("", truncate_display_width(terminal_line(line), max(1, width - 1)) + "\n") for line in lines)
    return fragments


def _selected_rule(state: WorkbenchState):
    if not 0 <= state.rule_index < len(state.routing_rules.rules):
        return None
    return state.routing_rules.rules[state.rule_index]


def _fit(fragments: StyleAndTextTuples, width: int) -> StyleAndTextTuples:
    return [
        (style, truncate_display_width(text, max(1, width - 1)) if text.endswith("\n") else text)
        for style, text in fragments
    ]
