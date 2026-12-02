from __future__ import annotations

from dataclasses import dataclass, field

from .jobs import JobState, selected_job_item
from .state import ConfirmOverlay, MailPanel, UiMode, WorkbenchState, Workspace


@dataclass(frozen=True, slots=True)
class ActionSpec:
    id: str
    keys: tuple[str, ...]
    label: str
    group: str
    workspace: Workspace | None = None
    modes: frozenset[UiMode] = field(default_factory=lambda: frozenset({UiMode.NORMAL}))
    priority: int = 50
    panels: frozenset[MailPanel] | None = None
    views: frozenset[str] | None = None


ACTION_SPECS = (
    ActionSpec("workspace.mail", ("1",), "Mail", "Workspace"),
    ActionSpec("workspace.rules", ("2",), "Rules", "Workspace"),
    ActionSpec("workspace.jobs", ("3",), "Jobs", "Workspace"),
    ActionSpec("workspace.config-ledger", ("4",), "Config Ledger", "Workspace"),
    ActionSpec("workspace.system", ("5",), "System", "Workspace"),
    ActionSpec("jobs.next", ("j", "down"), "Next job", "Jobs", Workspace.JOBS, priority=1, views=frozenset({"list"})),
    ActionSpec(
        "jobs.previous", ("k", "up"), "Previous job", "Jobs", Workspace.JOBS, priority=1, views=frozenset({"list"})
    ),
    ActionSpec(
        "jobs.select", ("enter",), "Inspect selected run", "Jobs", Workspace.JOBS, priority=1, views=frozenset({"list"})
    ),
    ActionSpec(
        "jobs.detail.down",
        ("j", "down"),
        "Scroll results down",
        "Jobs",
        Workspace.JOBS,
        priority=1,
        views=frozenset({"detail", "errors"}),
    ),
    ActionSpec(
        "jobs.detail.up",
        ("k", "up"),
        "Scroll results up",
        "Jobs",
        Workspace.JOBS,
        priority=1,
        views=frozenset({"detail", "errors"}),
    ),
    ActionSpec(
        "jobs.stop",
        ("s",),
        "Request cooperative stop",
        "Jobs",
        Workspace.JOBS,
        priority=10,
        views=frozenset({"list", "detail"}),
    ),
    ActionSpec(
        "jobs.errors", ("e",), "Show errors", "Jobs", Workspace.JOBS, priority=10, views=frozenset({"list", "detail"})
    ),
    ActionSpec(
        "jobs.retry",
        ("r",),
        "Retry stored errors",
        "Jobs",
        Workspace.JOBS,
        priority=10,
        views=frozenset({"list", "detail"}),
    ),
    ActionSpec(
        "jobs.reset",
        ("D",),
        "Reset folder progress",
        "Jobs",
        Workspace.JOBS,
        priority=10,
        views=frozenset({"list", "detail"}),
    ),
    ActionSpec("jobs.filter", ("/",), "Filter runs", "Jobs", Workspace.JOBS, priority=9, views=frozenset({"list"})),
    ActionSpec(
        "jobs.refresh", ("R",), "Refresh saved progress", "Jobs", Workspace.JOBS, priority=10, views=frozenset({"list"})
    ),
    ActionSpec(
        "config.next",
        ("j", "down"),
        "Next Config Ledger item",
        "Config Ledger",
        Workspace.CONFIG_LEDGER,
        priority=1,
    ),
    ActionSpec(
        "config.previous",
        ("k", "up"),
        "Previous Config Ledger item",
        "Config Ledger",
        Workspace.CONFIG_LEDGER,
        priority=1,
    ),
    ActionSpec(
        "config.enter",
        ("enter",),
        "Inspect Config Ledger item",
        "Config Ledger",
        Workspace.CONFIG_LEDGER,
        priority=2,
    ),
    ActionSpec(
        "config.versions",
        ("v",),
        "Show snapshot versions",
        "Config Ledger",
        Workspace.CONFIG_LEDGER,
        priority=10,
    ),
    ActionSpec("config.cat", ("c",), "View snapshot", "Config Ledger", Workspace.CONFIG_LEDGER, priority=10),
    ActionSpec("config.diff", ("d",), "Diff snapshot", "Config Ledger", Workspace.CONFIG_LEDGER, priority=10),
    ActionSpec("config.push", ("p",), "Push local snapshot", "Config Ledger", Workspace.CONFIG_LEDGER, priority=10),
    ActionSpec("config.pull", ("P",), "Preview snapshot pull", "Config Ledger", Workspace.CONFIG_LEDGER, priority=10),
    ActionSpec(
        "config.refresh",
        ("r",),
        "Refresh Config Ledger",
        "Config Ledger",
        Workspace.CONFIG_LEDGER,
        priority=10,
    ),
    ActionSpec("system.setup", ("e", "enter"), "Set up or edit connection", "System", Workspace.SYSTEM, priority=10),
    ActionSpec("system.connect", ("c",), "Connect to IMAP", "System", Workspace.SYSTEM, priority=10),
    ActionSpec("system.disconnect", ("d",), "Disconnect from IMAP", "System", Workspace.SYSTEM, priority=10),
    ActionSpec("system.doctor", ("D",), "Run Doctor", "System", Workspace.SYSTEM, priority=10),
    ActionSpec("system.credentials.set", ("k",), "Set or replace credential", "System", Workspace.SYSTEM, priority=10),
    ActionSpec(
        "system.credentials.delete",
        ("x",),
        "Delete stored credential",
        "System",
        Workspace.SYSTEM,
        priority=10,
    ),
    ActionSpec("system.vault.passphrase", ("p",), "Change vault passphrase", "System", Workspace.SYSTEM, priority=10),
    ActionSpec(
        "system.effective-config",
        ("v",),
        "Show effective configuration",
        "System",
        Workspace.SYSTEM,
        priority=10,
    ),
    ActionSpec("system.reload", ("r",), "Reload local configuration", "System", Workspace.SYSTEM, priority=10),
    ActionSpec(
        "workspace.rules.jump",
        ("R",),
        "Rules workspace",
        "Workspace",
        Workspace.MAIL,
        panels=frozenset({MailPanel.FOLDERS}),
    ),
    ActionSpec("rules.next", ("j", "down"), "Next rule item", "Rules", Workspace.RULES, priority=1),
    ActionSpec("rules.previous", ("k", "up"), "Previous rule item", "Rules", Workspace.RULES, priority=1),
    ActionSpec("rules.new", ("n",), "New rule", "Rules", Workspace.RULES, priority=10, views=frozenset({"list"})),
    ActionSpec("rules.edit", ("e",), "Edit rule", "Rules", Workspace.RULES, priority=10, views=frozenset({"list"})),
    ActionSpec(
        "rules.toggle",
        ("space",),
        "Enable or disable rule",
        "Rules",
        Workspace.RULES,
        priority=10,
        views=frozenset({"list"}),
    ),
    ActionSpec(
        "rules.move-down", ("J",), "Move rule down", "Rules", Workspace.RULES, priority=10, views=frozenset({"list"})
    ),
    ActionSpec(
        "rules.move-up", ("K",), "Move rule up", "Rules", Workspace.RULES, priority=10, views=frozenset({"list"})
    ),
    ActionSpec(
        "rules.matchers", ("m",), "Manage Matchers", "Rules", Workspace.RULES, priority=10, views=frozenset({"list"})
    ),
    ActionSpec(
        "rules.learning-history",
        ("l",),
        "Learning history",
        "Rules",
        Workspace.RULES,
        priority=10,
        views=frozenset({"list"}),
    ),
    ActionSpec("rules.test", ("t",), "Test rule", "Rules", Workspace.RULES, priority=10, views=frozenset({"list"})),
    ActionSpec(
        "rules.preview-toml",
        ("p",),
        "Preview rules TOML",
        "Rules",
        Workspace.RULES,
        priority=10,
        views=frozenset({"list"}),
    ),
    ActionSpec("rules.remove", ("D",), "Remove rule", "Rules", Workspace.RULES, priority=10, views=frozenset({"list"})),
    ActionSpec(
        "rules.migrate",
        ("M",),
        "Preview legacy migration",
        "Rules",
        Workspace.RULES,
        priority=10,
        views=frozenset({"list"}),
    ),
    ActionSpec(
        "rules.migration.apply",
        ("y",),
        "Apply migration preview",
        "Rules",
        Workspace.RULES,
        priority=10,
        views=frozenset({"migration"}),
    ),
    ActionSpec(
        "rules.recipes", ("r",), "Browse recipes", "Rules", Workspace.RULES, priority=10, views=frozenset({"list"})
    ),
    ActionSpec(
        "rules.select",
        ("enter",),
        "Inspect or select",
        "Rules",
        Workspace.RULES,
        priority=1,
        views=frozenset({"list", "recipes"}),
    ),
    ActionSpec(
        "rules.matchers.new",
        ("n",),
        "Add Matcher",
        "Matcher",
        Workspace.RULES,
        priority=10,
        views=frozenset({"matchers"}),
    ),
    ActionSpec(
        "rules.matchers.edit",
        ("e",),
        "Edit Matcher",
        "Matcher",
        Workspace.RULES,
        priority=10,
        views=frozenset({"matchers"}),
    ),
    ActionSpec(
        "rules.matchers.toggle",
        ("space",),
        "Enable or disable Matcher",
        "Matcher",
        Workspace.RULES,
        priority=10,
        views=frozenset({"matchers"}),
    ),
    ActionSpec(
        "rules.matchers.remove",
        ("D",),
        "Remove Matcher",
        "Matcher",
        Workspace.RULES,
        priority=10,
        views=frozenset({"matchers"}),
    ),
    ActionSpec(
        "rules.matchers.revalidate",
        ("r",),
        "Revalidate learned Matcher",
        "Matcher",
        Workspace.RULES,
        priority=10,
        views=frozenset({"matchers"}),
    ),
    ActionSpec(
        "rules.matchers.convert",
        ("c",),
        "Convert learned Matcher to manual",
        "Matcher",
        Workspace.RULES,
        priority=10,
        views=frozenset({"matchers"}),
    ),
    ActionSpec(
        "rules.matchers.history",
        ("H",),
        "Learning history",
        "Matcher",
        Workspace.RULES,
        priority=10,
        views=frozenset({"matchers"}),
    ),
    ActionSpec(
        "rules.recipe.search",
        ("/",),
        "Search recipes",
        "Recipes",
        Workspace.RULES,
        priority=10,
        views=frozenset({"recipes"}),
    ),
    ActionSpec(
        "rules.recipe.category",
        ("c",),
        "Filter recipe category",
        "Recipes",
        Workspace.RULES,
        priority=10,
        views=frozenset({"recipes"}),
    ),
    ActionSpec(
        "rules.recipe.use",
        ("n",),
        "Create rule from recipe",
        "Recipes",
        Workspace.RULES,
        priority=10,
        views=frozenset({"recipes"}),
    ),
    ActionSpec(
        "rules.history.clear",
        ("x",),
        "Clear suppression",
        "History",
        Workspace.RULES,
        priority=10,
        views=frozenset({"history"}),
    ),
    ActionSpec(
        "rules.learning.save",
        ("s",),
        "Save Matcher proposal",
        "Learning",
        Workspace.RULES,
        priority=10,
        views=frozenset({"learning-preview"}),
    ),
    ActionSpec("global.palette", (":",), "Command palette", "Global", priority=21),
    ActionSpec("global.help", ("?", "h"), "Help", "Global", priority=20),
    ActionSpec("global.refresh", ("r",), "Refresh", "Global", Workspace.MAIL, priority=30),
    ActionSpec("global.quit", ("q",), "Quit", "Global", priority=22),
    ActionSpec("global.close", ("escape",), "Close or cancel", "Global", modes=frozenset(UiMode)),
    ActionSpec("panel.next", ("tab", "right", "L"), "Next panel", "Navigation", priority=5),
    ActionSpec("panel.previous", ("s-tab", "left", "H"), "Previous panel", "Navigation", priority=5),
    ActionSpec(
        "mail.detail.scroll-down",
        ("j", "down"),
        "Scroll detail down",
        "Navigation",
        Workspace.MAIL,
        priority=1,
        panels=frozenset({MailPanel.DETAIL}),
    ),
    ActionSpec(
        "mail.detail.scroll-up",
        ("k", "up"),
        "Scroll detail up",
        "Navigation",
        Workspace.MAIL,
        priority=1,
        panels=frozenset({MailPanel.DETAIL}),
    ),
    ActionSpec(
        "mail.detail.top",
        ("g",),
        "Top of detail",
        "Navigation",
        Workspace.MAIL,
        priority=1,
        panels=frozenset({MailPanel.DETAIL}),
    ),
    ActionSpec(
        "mail.detail.bottom",
        ("G",),
        "Bottom of detail",
        "Navigation",
        Workspace.MAIL,
        priority=1,
        panels=frozenset({MailPanel.DETAIL}),
    ),
    ActionSpec(
        "mail.detail.page-up",
        ("pageup",),
        "Scroll detail up one page",
        "Navigation",
        Workspace.MAIL,
        priority=2,
        panels=frozenset({MailPanel.DETAIL}),
    ),
    ActionSpec(
        "mail.detail.page-down",
        ("pagedown",),
        "Scroll detail down one page",
        "Navigation",
        Workspace.MAIL,
        priority=2,
        panels=frozenset({MailPanel.DETAIL}),
    ),
    ActionSpec(
        "mail.detail.body",
        ("b",),
        "Body tab",
        "Mail",
        Workspace.MAIL,
        priority=10,
        panels=frozenset({MailPanel.DETAIL}),
    ),
    ActionSpec(
        "mail.detail.decision",
        ("v",),
        "Decision tab",
        "Mail",
        Workspace.MAIL,
        priority=10,
        panels=frozenset({MailPanel.DETAIL}),
    ),
    ActionSpec(
        "mail.detail.images",
        ("M",),
        "Images tab",
        "Mail",
        Workspace.MAIL,
        priority=10,
        panels=frozenset({MailPanel.DETAIL}),
    ),
    ActionSpec(
        "mail.detail.headers",
        ("u",),
        "Headers tab",
        "Mail",
        Workspace.MAIL,
        priority=10,
        panels=frozenset({MailPanel.DETAIL}),
    ),
    ActionSpec("list.page-down", ("pagedown",), "Page down", "Navigation", Workspace.MAIL, priority=2),
    ActionSpec("list.page-up", ("pageup",), "Page up", "Navigation", Workspace.MAIL, priority=3),
    ActionSpec("list.next", ("j", "down"), "Next item", "Navigation", Workspace.MAIL, priority=2),
    ActionSpec("list.previous", ("k", "up"), "Previous item", "Navigation", Workspace.MAIL, priority=3),
    ActionSpec("list.first", ("g", "home"), "First item", "Navigation", Workspace.MAIL, priority=3),
    ActionSpec("list.last", ("G", "end"), "Last item", "Navigation", Workspace.MAIL, priority=3),
    ActionSpec("mail.open", ("enter",), "Open or inspect", "Mail", Workspace.MAIL, priority=1),
    ActionSpec(
        "mail.folder.create",
        ("n",),
        "Create folder",
        "Mail",
        Workspace.MAIL,
        priority=10,
        panels=frozenset({MailPanel.FOLDERS}),
    ),
    ActionSpec(
        "mail.folder.rename",
        ("f2",),
        "Rename folder",
        "Mail",
        Workspace.MAIL,
        priority=11,
        panels=frozenset({MailPanel.FOLDERS}),
    ),
    ActionSpec(
        "mail.folder.delete",
        ("D",),
        "Delete empty folder",
        "Mail",
        Workspace.MAIL,
        priority=12,
        panels=frozenset({MailPanel.FOLDERS}),
    ),
    ActionSpec(
        "mail.page.previous",
        ("[",),
        "Previous server page",
        "Mail",
        Workspace.MAIL,
        priority=8,
        panels=frozenset({MailPanel.MESSAGES, MailPanel.FOLDERS}),
    ),
    ActionSpec(
        "mail.page.next",
        ("]",),
        "Next server page",
        "Mail",
        Workspace.MAIL,
        priority=8,
        panels=frozenset({MailPanel.MESSAGES, MailPanel.FOLDERS}),
    ),
    ActionSpec(
        "mail.sort",
        ("o",),
        "Sort order",
        "Mail",
        Workspace.MAIL,
        priority=10,
        panels=frozenset({MailPanel.MESSAGES}),
    ),
    ActionSpec(
        "mail.page-size",
        ("z",),
        "Page size",
        "Mail",
        Workspace.MAIL,
        priority=10,
        panels=frozenset({MailPanel.MESSAGES}),
    ),
    ActionSpec(
        "mail.filter",
        ("/",),
        "Filter loaded messages",
        "Mail",
        Workspace.MAIL,
        priority=9,
        panels=frozenset({MailPanel.MESSAGES}),
    ),
    ActionSpec(
        "mail.preview-rules",
        ("x",),
        "Preview next 10",
        "Mail",
        Workspace.MAIL,
        priority=10,
        panels=frozenset({MailPanel.FOLDERS}),
    ),
    ActionSpec(
        "mail.rule-run",
        ("X",),
        "Rule run options",
        "Mail",
        Workspace.MAIL,
        priority=10,
        panels=frozenset({MailPanel.FOLDERS}),
    ),
    ActionSpec(
        "mail.evaluate",
        ("c",),
        "Evaluate opened message",
        "Mail",
        Workspace.MAIL,
        priority=9,
        panels=frozenset({MailPanel.MESSAGES, MailPanel.DETAIL}),
    ),
    ActionSpec(
        "mail.explain",
        ("e",),
        "Explain evaluation",
        "Mail",
        Workspace.MAIL,
        priority=10,
        panels=frozenset({MailPanel.MESSAGES, MailPanel.DETAIL}),
    ),
    ActionSpec(
        "mail.apply",
        ("a",),
        "Apply evaluation",
        "Mail",
        Workspace.MAIL,
        priority=11,
        panels=frozenset({MailPanel.MESSAGES, MailPanel.DETAIL}),
    ),
    ActionSpec(
        "mail.learn",
        ("l",),
        "Learn from opened message",
        "Mail",
        Workspace.MAIL,
        priority=11,
        panels=frozenset({MailPanel.MESSAGES, MailPanel.DETAIL}),
    ),
    ActionSpec(
        "mail.images.embedded",
        ("i",),
        "Analyze embedded images",
        "Mail",
        Workspace.MAIL,
        priority=12,
        panels=frozenset({MailPanel.MESSAGES, MailPanel.DETAIL}),
    ),
    ActionSpec(
        "mail.images.remote",
        ("I",),
        "Review remote images",
        "Mail",
        Workspace.MAIL,
        priority=12,
        panels=frozenset({MailPanel.MESSAGES, MailPanel.DETAIL}),
    ),
    ActionSpec("overlay.next", ("j", "down"), "Next choice", "Overlay", modes=frozenset({UiMode.MENU})),
    ActionSpec("overlay.previous", ("k", "up"), "Previous choice", "Overlay", modes=frozenset({UiMode.MENU})),
    ActionSpec("overlay.select", ("enter",), "Select choice", "Overlay", modes=frozenset({UiMode.MENU})),
    ActionSpec("palette.next", ("j", "down"), "Next command", "Palette", modes=frozenset({UiMode.SEARCH})),
    ActionSpec("palette.previous", ("k", "up"), "Previous command", "Palette", modes=frozenset({UiMode.SEARCH})),
    ActionSpec("palette.select", ("enter",), "Run command", "Palette", modes=frozenset({UiMode.SEARCH})),
    ActionSpec("confirm.yes", ("y",), "Confirm", "Confirmation", modes=frozenset({UiMode.CONFIRM})),
    ActionSpec(
        "confirm.authorize-delete",
        ("d",),
        "Authorize DELETE",
        "Confirmation",
        modes=frozenset({UiMode.CONFIRM}),
    ),
    ActionSpec("confirm.no", ("n", "enter"), "Cancel", "Confirmation", modes=frozenset({UiMode.CONFIRM})),
    ActionSpec("editor.submit", ("enter",), "Save", "Editing", modes=frozenset({UiMode.EDIT})),
    ActionSpec("editor.save", ("c-s",), "Save", "Editing", modes=frozenset({UiMode.EDIT})),
)

_ACTION_BY_ID = {spec.id: spec for spec in ACTION_SPECS}


def action_for_key(key: str, state: WorkbenchState) -> ActionSpec | None:
    if state.mode is UiMode.HELP:
        return _ACTION_BY_ID["global.close"] if key in {"escape", "q", "h", "?"} else None
    if state.mode is UiMode.EDIT:
        overlay = state.overlay
        if key == "escape":
            return _ACTION_BY_ID["global.close"]
        if key == "enter" and getattr(overlay, "multiline", False):
            return None
        if key in {"enter", "c-s"}:
            return _ACTION_BY_ID["editor.submit"]
        return None
    if state.mode is UiMode.CONFIRM:
        overlay = state.overlay
        if isinstance(overlay, ConfirmOverlay) and key == "d":
            if overlay.confirm_kind == "mail.apply":
                plan = getattr(overlay.payload, "plan", None)
                if getattr(getattr(plan, "action", None), "value", None) == "delete":
                    return _ACTION_BY_ID["confirm.authorize-delete"]
            if overlay.confirm_kind == "rules.migration.apply":
                result = getattr(overlay.payload, "result", None)
                rules = getattr(getattr(result, "rules", None), "rules", ())
                if any(getattr(rule.action, "value", None) == "delete" for rule in rules):
                    return _ACTION_BY_ID["confirm.authorize-delete"]
            if overlay.confirm_kind == "jobs.rule-run.apply" and overlay.destructive:
                return _ACTION_BY_ID["confirm.authorize-delete"]
        if key in {"escape", "q", "n", "enter"}:
            return _ACTION_BY_ID["confirm.no"]
        if key == "y":
            return _ACTION_BY_ID["confirm.yes"]
        return None
    if state.mode is UiMode.MENU:
        if key in {"escape", "q"}:
            return _ACTION_BY_ID["global.close"]
        return next((spec for spec in ACTION_SPECS if key in spec.keys and UiMode.MENU in spec.modes), None)
    if state.mode is UiMode.SEARCH:
        if key == "escape":
            return _ACTION_BY_ID["global.close"]
        return next((spec for spec in ACTION_SPECS if key in spec.keys and UiMode.SEARCH in spec.modes), None)
    return next(
        (
            spec
            for spec in ACTION_SPECS
            if key in spec.keys
            and state.mode in spec.modes
            and spec.workspace in (None, state.workspace)
            and (spec.panels is None or state.mail_panel in spec.panels)
            and (spec.views is None or _state_view(state) in spec.views)
            and _job_action_available(spec, state)
        ),
        None,
    )


def action_spec(action_id: str) -> ActionSpec:
    return _ACTION_BY_ID[action_id]


def _state_view(state: WorkbenchState) -> str:
    return state.jobs_view if state.workspace is Workspace.JOBS else state.rules_view


def _selected_jobs_item(state: WorkbenchState) -> object | None:
    if state.selected_progress_run_id:
        return next(
            (run for run in state.progress_runs if getattr(run, "id", None) == state.selected_progress_run_id),
            None,
        )
    return selected_job_item(state)


def _job_action_available(spec: ActionSpec, state: WorkbenchState) -> bool:
    if state.workspace is not Workspace.JOBS or spec.id not in {
        "jobs.stop",
        "jobs.errors",
        "jobs.retry",
        "jobs.reset",
    }:
        return True
    item = _selected_jobs_item(state)
    if spec.id == "jobs.stop":
        return isinstance(item, JobState) and item.status == "running"
    if spec.id == "jobs.errors":
        if isinstance(item, JobState):
            return bool(item.live_error_count)
        return bool(getattr(item, "error_count", 0))
    if spec.id == "jobs.retry":
        return (
            item is not None
            and not isinstance(item, JobState)
            and bool(getattr(item, "error_count", 0))
            and state.connection_status == "CONNECTED"
        )
    return item is not None and not isinstance(item, JobState)


def visible_actions(state: WorkbenchState) -> tuple[ActionSpec, ...]:
    return tuple(
        sorted(
            (
                spec
                for spec in ACTION_SPECS
                if spec.workspace in (None, state.workspace)
                and UiMode.NORMAL in spec.modes
                and (spec.panels is None or state.mail_panel in spec.panels)
                and (spec.views is None or _state_view(state) in spec.views)
                and _job_action_available(spec, state)
            ),
            key=lambda spec: spec.priority,
        )
    )
