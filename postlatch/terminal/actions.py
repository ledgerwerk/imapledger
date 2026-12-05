from __future__ import annotations

from dataclasses import dataclass, field, replace

from ..mailbox import UnsafeMailboxOperation
from .folder_form import FolderCreateOverlay, FolderRenameOverlay, folder_form_request
from .jobs import PROGRESS_RESULT_PAGE_SIZE, JobState, selected_job_item
from .rule_run_form import RULE_RUN_FIELDS, RuleRunOverlay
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

    operation_id: str | None = None
    key_sequences: tuple[tuple[str, ...], ...] = ()

    @property
    def display_keys(self) -> tuple[str, ...]:
        sequences = tuple("gg" if sequence == ("g", "g") else " ".join(sequence) for sequence in self.key_sequences)
        return (*self.keys, *sequences)


@dataclass(frozen=True, slots=True)
class ActionResolution:
    spec: ActionSpec
    enabled: bool
    reason: str | None = None


@dataclass(frozen=True, slots=True)
class ActionContext:
    workspace: Workspace
    mode: UiMode
    panel: MailPanel | None
    view: str


ACTION_SPECS = (
    ActionSpec("workspace.mail", ("1",), "Mail", "Workspace", key_sequences=(("g", "m"),)),
    ActionSpec("workspace.rules", ("2",), "Rules", "Workspace", key_sequences=(("g", "r"),)),
    ActionSpec("workspace.jobs", ("3",), "Jobs", "Workspace", key_sequences=(("g", "j"),)),
    ActionSpec("workspace.config-ledger", ("4",), "Config Ledger", "Workspace", key_sequences=(("g", "c"),)),
    ActionSpec("workspace.system", ("5",), "System", "Workspace", key_sequences=(("g", "s"),)),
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
        "jobs.page.next",
        ("pagedown", "]"),
        "Next saved result page",
        "Jobs",
        Workspace.JOBS,
        priority=2,
        views=frozenset({"detail", "errors"}),
    ),
    ActionSpec(
        "jobs.page.previous",
        ("pageup", "["),
        "Previous saved result page",
        "Jobs",
        Workspace.JOBS,
        priority=2,
        views=frozenset({"detail", "errors"}),
    ),
    ActionSpec(
        "jobs.page.first",
        ("home",),
        "First saved result page",
        "Jobs",
        Workspace.JOBS,
        priority=2,
        views=frozenset({"detail", "errors"}),
        key_sequences=(("g", "g"),),
    ),
    ActionSpec(
        "jobs.page.last",
        ("G",),
        "Last saved result page",
        "Jobs",
        Workspace.JOBS,
        priority=3,
        views=frozenset({"detail", "errors"}),
    ),
    ActionSpec(
        "jobs.follow",
        ("G",),
        "Follow live output",
        "Jobs",
        Workspace.JOBS,
        priority=2,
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
        "jobs.discovery-suggestions",
        ("S",),
        "Review Matcher suggestions",
        "Jobs",
        Workspace.JOBS,
        priority=10,
        views=frozenset({"list", "detail"}),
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
    ActionSpec("system.connect", ("s",), "Connect to IMAP", "System", priority=10),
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
    ActionSpec(
        "rules.next",
        ("j", "down"),
        "Next rule item",
        "Rules",
        Workspace.RULES,
        priority=1,
        views=frozenset({"list", "matchers", "recipes", "history", "suggestions"}),
    ),
    ActionSpec(
        "rules.previous",
        ("k", "up"),
        "Previous rule item",
        "Rules",
        Workspace.RULES,
        priority=1,
        views=frozenset({"list", "matchers", "recipes", "history", "suggestions"}),
    ),
    ActionSpec(
        "rules.detail.down",
        ("j", "down"),
        "Scroll detail down",
        "Rules",
        Workspace.RULES,
        priority=1,
        views=frozenset(
            {"detail-pane", "detail", "learning-preview", "migration", "test", "toml", "suggestion-detail"},
        ),
    ),
    ActionSpec(
        "rules.detail.up",
        ("k", "up"),
        "Scroll detail up",
        "Rules",
        Workspace.RULES,
        priority=1,
        views=frozenset(
            {"detail-pane", "detail", "learning-preview", "migration", "test", "toml", "suggestion-detail"},
        ),
    ),
    ActionSpec(
        "rules.detail.page-down",
        ("pagedown",),
        "Scroll detail one page down",
        "Rules",
        Workspace.RULES,
        priority=2,
        views=frozenset(
            {"detail-pane", "detail", "learning-preview", "migration", "test", "toml", "suggestion-detail"},
        ),
    ),
    ActionSpec(
        "rules.detail.page-up",
        ("pageup",),
        "Scroll detail one page up",
        "Rules",
        Workspace.RULES,
        priority=2,
        views=frozenset(
            {"detail-pane", "detail", "learning-preview", "migration", "test", "toml", "suggestion-detail"},
        ),
    ),
    ActionSpec(
        "rules.detail.top",
        ("home",),
        "Top of Rules detail",
        "Rules",
        Workspace.RULES,
        priority=1,
        views=frozenset(
            {"detail-pane", "detail", "learning-preview", "migration", "test", "toml", "suggestion-detail"},
        ),
        key_sequences=(("g", "g"),),
    ),
    ActionSpec(
        "rules.detail.bottom",
        ("G", "end"),
        "Bottom of Rules detail",
        "Rules",
        Workspace.RULES,
        priority=1,
        views=frozenset(
            {"detail-pane", "detail", "learning-preview", "migration", "test", "toml", "suggestion-detail"},
        ),
    ),
    ActionSpec(
        "rules.panel.next",
        ("tab", "right"),
        "Focus Rules detail",
        "Navigation",
        Workspace.RULES,
        priority=5,
        views=frozenset({"list", "matchers", "recipes", "history", "suggestions"}),
    ),
    ActionSpec(
        "rules.panel.previous",
        ("s-tab", "left"),
        "Focus Rules list",
        "Navigation",
        Workspace.RULES,
        priority=5,
        views=frozenset({"detail-pane"}),
    ),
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
    ActionSpec(
        "rules.discovery-suggestions",
        ("S",),
        "Review all Matcher suggestions",
        "Rules",
        Workspace.RULES,
        priority=10,
        views=frozenset({"list", "detail", "matchers", "recipes", "history"}),
    ),
    ActionSpec(
        "rules.discovery-suggestions-for-rule",
        ("s",),
        "Review suggestions for selected Rule",
        "Rules",
        Workspace.RULES,
        priority=10,
        views=frozenset({"list", "detail", "matchers"}),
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
        "rules.suggestion.select",
        ("enter",),
        "Inspect selected suggestion",
        "Matcher suggestions",
        Workspace.RULES,
        priority=1,
        views=frozenset({"suggestions"}),
    ),
    ActionSpec(
        "rules.select",
        ("enter",),
        "Inspect or select",
        "Rules",
        Workspace.RULES,
        priority=1,
        views=frozenset({"list", "recipes", "suggestions"}),
    ),
    ActionSpec(
        "rules.suggestion.accept",
        ("a",),
        "Accept suggestion",
        "Matcher suggestion",
        Workspace.RULES,
        priority=10,
        views=frozenset({"suggestion-detail"}),
    ),
    ActionSpec(
        "rules.suggestion.reject",
        ("x",),
        "Reject and suppress suggestion",
        "Matcher suggestion",
        Workspace.RULES,
        priority=10,
        views=frozenset({"suggestion-detail"}),
    ),
    ActionSpec(
        "rules.suggestion.example.open",
        ("e",),
        "Open selected example",
        "Matcher suggestion",
        Workspace.RULES,
        priority=10,
        views=frozenset({"suggestion-detail"}),
    ),
    ActionSpec(
        "rules.suggestion.example.previous",
        ("h",),
        "Previous suggestion example",
        "Matcher suggestion",
        Workspace.RULES,
        priority=2,
        views=frozenset({"suggestion-detail"}),
    ),
    ActionSpec(
        "rules.suggestion.example.next",
        ("l",),
        "Next suggestion example",
        "Matcher suggestion",
        Workspace.RULES,
        priority=2,
        views=frozenset({"suggestion-detail"}),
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
    ActionSpec("panel.next", ("tab", "right", "L"), "Next panel", "Navigation", Workspace.MAIL, priority=5),
    ActionSpec("panel.previous", ("s-tab", "left", "H"), "Previous panel", "Navigation", Workspace.MAIL, priority=5),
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
        ("home",),
        "Top of detail",
        "Navigation",
        Workspace.MAIL,
        priority=1,
        panels=frozenset({MailPanel.DETAIL}),
        key_sequences=(("g", "g"),),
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
        "Open Body section",
        "Mail",
        Workspace.MAIL,
        priority=10,
        panels=frozenset({MailPanel.DETAIL}),
    ),
    ActionSpec(
        "mail.detail.decision",
        ("v",),
        "Open Decision section",
        "Mail",
        Workspace.MAIL,
        priority=10,
        panels=frozenset({MailPanel.DETAIL}),
    ),
    ActionSpec(
        "mail.detail.images",
        ("M",),
        "Open Images section",
        "Mail",
        Workspace.MAIL,
        priority=10,
        panels=frozenset({MailPanel.DETAIL}),
    ),
    ActionSpec(
        "mail.detail.headers",
        ("u",),
        "Open Headers section",
        "Mail",
        Workspace.MAIL,
        priority=10,
        panels=frozenset({MailPanel.DETAIL}),
    ),
    ActionSpec(
        "mail.detail.mime",
        ("m",),
        "Open MIME section",
        "Mail",
        Workspace.MAIL,
        priority=10,
        panels=frozenset({MailPanel.DETAIL}),
    ),
    ActionSpec(
        "mail.detail.section.next",
        ("J",),
        "Next detail section",
        "Navigation",
        Workspace.MAIL,
        priority=1,
        panels=frozenset({MailPanel.DETAIL}),
    ),
    ActionSpec(
        "mail.detail.section.previous",
        ("K",),
        "Previous detail section",
        "Navigation",
        Workspace.MAIL,
        priority=1,
        panels=frozenset({MailPanel.DETAIL}),
    ),
    ActionSpec(
        "mail.detail.toggle",
        ("enter", "space"),
        "Toggle detail section",
        "Navigation",
        Workspace.MAIL,
        priority=1,
        panels=frozenset({MailPanel.DETAIL}),
    ),
    ActionSpec("list.page-down", ("pagedown",), "Page down", "Navigation", Workspace.MAIL, priority=2),
    ActionSpec("list.page-up", ("pageup",), "Page up", "Navigation", Workspace.MAIL, priority=3),
    ActionSpec("list.next", ("j", "down"), "Next item", "Navigation", Workspace.MAIL, priority=2),
    ActionSpec("list.previous", ("k", "up"), "Previous item", "Navigation", Workspace.MAIL, priority=3),
    ActionSpec(
        "list.first",
        ("home",),
        "First item",
        "Navigation",
        Workspace.MAIL,
        priority=3,
        key_sequences=(("g", "g"),),
    ),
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
        "mail.search",
        (),
        "Search current mailbox",
        "Mail",
        Workspace.MAIL,
        priority=9,
        panels=frozenset({MailPanel.MESSAGES, MailPanel.DETAIL}),
        key_sequences=(("g", "/"),),
    ),
    ActionSpec(
        "mail.rule-run",
        ("X",),
        "Run rules…",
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
    ActionSpec(
        "folder-form.next-field",
        ("tab", "j", "down"),
        "Next field",
        "Folder form",
        workspace=Workspace.MAIL,
        modes=frozenset({UiMode.FORM}),
        priority=1,
    ),
    ActionSpec(
        "folder-form.previous-field",
        ("s-tab", "k", "up"),
        "Previous field",
        "Folder form",
        workspace=Workspace.MAIL,
        modes=frozenset({UiMode.FORM}),
        priority=1,
    ),
    ActionSpec(
        "folder-form.previous-parent",
        ("h", "left"),
        "Previous parent",
        "Folder form",
        workspace=Workspace.MAIL,
        modes=frozenset({UiMode.FORM}),
        priority=1,
    ),
    ActionSpec(
        "folder-form.next-parent",
        ("l", "right"),
        "Next parent",
        "Folder form",
        workspace=Workspace.MAIL,
        modes=frozenset({UiMode.FORM}),
        priority=1,
    ),
    ActionSpec(
        "folder-form.first-field",
        ("home",),
        "Parent field",
        "Folder form",
        workspace=Workspace.MAIL,
        modes=frozenset({UiMode.FORM}),
        key_sequences=(("g", "g"),),
        priority=1,
    ),
    ActionSpec(
        "folder-form.last-field",
        ("end",),
        "Name field",
        "Folder form",
        workspace=Workspace.MAIL,
        modes=frozenset({UiMode.FORM}),
        priority=1,
    ),
    ActionSpec(
        "folder-form.submit",
        ("enter", "c-s"),
        "Create or rename folder",
        "Folder form",
        workspace=Workspace.MAIL,
        modes=frozenset({UiMode.FORM}),
        priority=1,
    ),
    ActionSpec(
        "folder-form.cancel",
        ("escape",),
        "Cancel folder form",
        "Folder form",
        workspace=Workspace.MAIL,
        modes=frozenset({UiMode.FORM}),
        priority=1,
    ),
    ActionSpec(
        "rule-run-form.next-field",
        ("j", "down"),
        "Next field",
        "Rule run",
        modes=frozenset({UiMode.FORM}),
        priority=1,
    ),
    ActionSpec(
        "rule-run-form.previous-field",
        ("k", "up"),
        "Previous field",
        "Rule run",
        modes=frozenset({UiMode.FORM}),
        priority=1,
    ),
    ActionSpec(
        "rule-run-form.previous-value",
        ("h", "left"),
        "Previous value",
        "Rule run",
        modes=frozenset({UiMode.FORM}),
        priority=1,
    ),
    ActionSpec(
        "rule-run-form.next-value",
        ("l", "right"),
        "Next value",
        "Rule run",
        modes=frozenset({UiMode.FORM}),
        priority=1,
    ),
    ActionSpec(
        "rule-run-form.toggle",
        ("space",),
        "Toggle or select",
        "Rule run",
        modes=frozenset({UiMode.FORM}),
        priority=1,
    ),
    ActionSpec(
        "rule-run-form.open-folders",
        ("enter",),
        "Open source folders",
        "Rule run",
        modes=frozenset({UiMode.FORM}),
        priority=1,
    ),
    ActionSpec(
        "rule-run-form.accept-folders",
        ("enter",),
        "Accept source folders",
        "Rule run",
        modes=frozenset({UiMode.FORM}),
        priority=1,
    ),
    ActionSpec(
        "rule-run-form.submit",
        ("enter",),
        "Start rule run",
        "Rule run",
        modes=frozenset({UiMode.FORM}),
        priority=1,
    ),
    ActionSpec(
        "rule-run-form.cancel",
        ("escape",),
        "Cancel rule run",
        "Rule run",
        modes=frozenset({UiMode.FORM}),
        priority=1,
    ),
    ActionSpec(
        "rule-run-form.close-folders",
        ("escape",),
        "Close source folders",
        "Rule run",
        modes=frozenset({UiMode.FORM}),
        priority=1,
    ),
    ActionSpec(
        "rule-run-form.first",
        ("home",),
        "First field or folder",
        "Rule run",
        modes=frozenset({UiMode.FORM}),
        key_sequences=(("g", "g"),),
        priority=1,
    ),
    ActionSpec(
        "rule-run-form.last",
        ("end",),
        "Last field or folder",
        "Rule run",
        modes=frozenset({UiMode.FORM}),
        priority=1,
    ),
    ActionSpec("overlay.next", ("j", "down"), "Next choice", "Overlay", modes=frozenset({UiMode.MENU})),
    ActionSpec("overlay.previous", ("k", "up"), "Previous choice", "Overlay", modes=frozenset({UiMode.MENU})),
    ActionSpec("overlay.select", ("enter",), "Select choice", "Overlay", modes=frozenset({UiMode.MENU})),
    ActionSpec("palette.next", ("down", "c-n"), "Next command", "Palette", modes=frozenset({UiMode.SEARCH})),
    ActionSpec("palette.previous", ("up", "c-p"), "Previous command", "Palette", modes=frozenset({UiMode.SEARCH})),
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
_OPERATION_LINKS = {
    "system.setup": "init",
    "system.effective-config": "config.show",
    "system.doctor": "doctor",
    "workspace.mail": "folders",
    "mail.explain": "explain",
    "list.next": "mail.list",
    "workspace.system": "auth.status",
    "system.credentials.set": "auth.set",
    "system.credentials.delete": "auth.delete",
    "system.vault.passphrase": "auth.change_passphrase",
    "mail.preview-rules": "rule.preview",
    "mail.rule-run": "rule.apply",
    "mail.evaluate": "rule.evaluate",
    "rules.migrate": "rule.migrate",
    "workspace.rules": "rule.list",
    "rules.select": "rule.show",
    "rules.new": "rule.add",
    "rules.edit": "rule.edit",
    "rules.move-down": "rule.move",
    "rules.remove": "rule.remove",
    "mail.learn": "rule.learn",
    "rules.learning-history": "rule.learning",
    "rules.test": "rule.test",
    "workspace.jobs": "progress.list",
    "jobs.select": "progress.show",
    "jobs.errors": "progress.errors",
    "jobs.reset": "progress.reset",
    "mail.open": "mail.show",
    "workspace.config-ledger": "config_ledger.list",
    "config.versions": "config_ledger.versions",
    "config.push": "config_ledger.push",
    "config.pull": "config_ledger.pull",
    "config.diff": "config_ledger.diff",
    "config.cat": "config_ledger.cat",
}
ACTION_SPECS = tuple(replace(spec, operation_id=_OPERATION_LINKS.get(spec.id)) for spec in ACTION_SPECS)

_ACTION_BY_ID = {spec.id: spec for spec in ACTION_SPECS}


def active_rule_job(state: WorkbenchState) -> bool:
    return any(job.status in {"running", "stop-requested"} for job in state.jobs)


_SESSION_ACTIONS = frozenset(
    {
        "system.connect",
        "system.disconnect",
        "system.reload",
        "system.setup",
        "system.credentials.set",
        "system.credentials.delete",
        "system.vault.passphrase",
    }
)


def action_for_key(key: str, state: WorkbenchState) -> ActionSpec | None:
    context = action_context(state)
    sequence = ("g", "g") if key == "gg" else tuple(key.split()) if " " in key else ()
    if sequence:
        return _sequence_action(sequence, context)
    if context.mode is UiMode.FORM and isinstance(state.overlay, (FolderCreateOverlay, FolderRenameOverlay)):
        if key == "escape":
            return _ACTION_BY_ID["folder-form.cancel"]
        if key in {"enter", "c-s"}:
            if (
                key == "enter"
                and isinstance(state.overlay, FolderCreateOverlay)
                and state.overlay.draft.field_index == 0
            ):
                return _ACTION_BY_ID["folder-form.next-field"]
            return _ACTION_BY_ID["folder-form.submit"]
        if isinstance(state.overlay, FolderCreateOverlay):
            if key == "tab":
                return _ACTION_BY_ID["folder-form.next-field"]
            if key == "s-tab":
                return _ACTION_BY_ID["folder-form.previous-field"]
            if key in {"home", "end"}:
                action_id = "folder-form.first-field" if key == "home" else "folder-form.last-field"
                return _ACTION_BY_ID[action_id]
            if state.overlay.draft.field_index == 0:
                if key in {"j", "down"}:
                    return _ACTION_BY_ID["folder-form.next-field"]
                if key in {"k", "up"}:
                    return _ACTION_BY_ID["folder-form.previous-field"]
                if key in {"h", "left"}:
                    return _ACTION_BY_ID["folder-form.previous-parent"]
                if key in {"l", "right"}:
                    return _ACTION_BY_ID["folder-form.next-parent"]
        return None
    if context.mode is UiMode.FORM and isinstance(state.overlay, RuleRunOverlay):
        draft = state.overlay.draft
        if key == "escape":
            action_id = "rule-run-form.close-folders" if draft.folder_picker_open else "rule-run-form.cancel"
            return _ACTION_BY_ID[action_id]
        if key == "enter":
            if draft.folder_picker_open:
                return _ACTION_BY_ID["rule-run-form.accept-folders"]
            if draft.field_index == 0:
                return _ACTION_BY_ID["rule-run-form.open-folders"]
            if draft.field_index == len(RULE_RUN_FIELDS) - 1:
                return _ACTION_BY_ID["rule-run-form.submit"]
            action_id = "rule-run-form.toggle" if draft.field_index in {1, 5} else "rule-run-form.next-value"
            return _ACTION_BY_ID[action_id]
        return next(
            (spec for spec in ACTION_SPECS if spec.id.startswith("rule-run-form.") and key in spec.keys),
            None,
        )
    if context.mode is UiMode.HELP:
        return _ACTION_BY_ID["global.close"] if key in {"escape", "q", "h", "?"} else None
    if context.mode is UiMode.EDIT:
        overlay = state.overlay
        if key == "escape":
            return _ACTION_BY_ID["global.close"]
        if getattr(overlay, "read_only", False):
            return None
        if key == "enter" and getattr(overlay, "multiline", False):
            return None
        if key in {"enter", "c-s"}:
            return _ACTION_BY_ID["editor.submit"]
        return None
    if context.mode is UiMode.CONFIRM:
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
    if context.mode is UiMode.MENU:
        if key in {"escape", "q"}:
            return _ACTION_BY_ID["global.close"]
        return next((spec for spec in ACTION_SPECS if key in spec.keys and UiMode.MENU in spec.modes), None)
    if context.mode is UiMode.SEARCH:
        if key == "escape":
            return _ACTION_BY_ID["global.close"]
        return next((spec for spec in ACTION_SPECS if key in spec.keys and UiMode.SEARCH in spec.modes), None)
    if (
        context.workspace is Workspace.JOBS
        and context.mode is UiMode.NORMAL
        and key == "G"
        and state.jobs_view in {"detail", "errors"}
        and state.selected_progress_run_id is not None
    ):
        return _ACTION_BY_ID["jobs.page.last"]
    candidates = (spec for spec in ACTION_SPECS if key in spec.keys and action_matches_context(spec, context))
    return min(candidates, key=lambda spec: (spec.workspace is None, spec.panels is None, spec.priority), default=None)


def action_availability(spec: ActionSpec, state: WorkbenchState) -> ActionResolution:
    if active_rule_job(state) and (spec.id in _SESSION_ACTIONS or spec.id == "global.quit"):
        return ActionResolution(spec, False, "A rule job is still running. Press 3 to open Jobs, then s to stop it.")
    mailbox_busy = state.folder_mutation_running or state.action_running or active_rule_job(state)
    if mailbox_busy and spec.id in {"mail.folder.create", "mail.folder.rename", "mail.folder.delete", "mail.apply"}:
        return ActionResolution(spec, False, "A mailbox mutation or rule job is already running.")
    if (state.folder_mutation_running or state.action_running) and (
        spec.id in _SESSION_ACTIONS or spec.id == "global.quit"
    ):
        return ActionResolution(spec, False, "A mailbox mutation is still running.")
    if state.config_ledger_mutation_running and (spec.id in _SESSION_ACTIONS or spec.id == "global.quit"):
        return ActionResolution(spec, False, "A Config Ledger mutation is still running.")
    if state.config_ledger_mutation_running and spec.id in {"config.push", "config.pull"}:
        return ActionResolution(spec, False, "A Config Ledger mutation is already running.")
    if state.system_operation_running and spec.id in {
        "mail.folder.create",
        "mail.folder.rename",
        "mail.folder.delete",
        "mail.apply",
        "mail.rule-run",
        "mail.preview-rules",
    }:
        return ActionResolution(spec, False, "A session operation is still running.")
    if spec.id == "folder-form.submit":
        overlay = state.overlay
        if not isinstance(overlay, (FolderCreateOverlay, FolderRenameOverlay)):
            return ActionResolution(spec, False, "Folder form is unavailable.")
        try:
            folder_form_request(overlay)
        except UnsafeMailboxOperation as exc:
            return ActionResolution(spec, False, str(exc))
    if spec.id == "rule-run-form.submit":
        overlay = state.overlay
        if not isinstance(overlay, RuleRunOverlay) or not overlay.draft.folders:
            return ActionResolution(spec, False, "Select at least one source folder before starting the run.")
    if not _job_action_available(spec, state):
        reason = "Selected job is not running." if spec.id == "jobs.stop" else "Action is unavailable in this state."
        return ActionResolution(spec, False, reason)
    if spec.id == "system.connect":
        if state.connection_status == "CONNECTED":
            return ActionResolution(spec, False, "Already connected.")
        if state.connection_status == "CREDENTIAL_MISSING":
            return ActionResolution(spec, False, "Credential missing. Press 5 then k to configure stored credentials.")
        if state.connection_status != "DISCONNECTED" or not getattr(state.system_info, "host", ""):
            return ActionResolution(spec, False, "Connection unavailable. Press 5 then e to configure IMAP.")
        if state.system_operation_running:
            return ActionResolution(spec, False, "A System operation is already running.")
    if spec.id == "system.disconnect" and state.connection_status != "CONNECTED":
        return ActionResolution(spec, False, "Already disconnected.")
    if spec.id == "mail.evaluate" and state.opened_message is None:
        return ActionResolution(spec, False, "Open a message before evaluating rules.")
    if spec.id == "mail.apply":
        from .selectors import apply_unavailable_reason

        reason = apply_unavailable_reason(state)
        if reason:
            return ActionResolution(spec, False, reason)
    if spec.id.startswith("mail.folder.") and state.connection_status != "CONNECTED":
        return ActionResolution(spec, False, "Connect to IMAP before changing folders.")
    return ActionResolution(spec, True)


def resolve_key(key: str, state: WorkbenchState) -> ActionResolution | None:
    spec = action_for_key(key, state)
    return action_availability(spec, state) if spec is not None else None


def action_spec(action_id: str) -> ActionSpec:
    return _ACTION_BY_ID[action_id]


def _state_view(state: WorkbenchState) -> str:
    if state.workspace is Workspace.JOBS:
        return state.jobs_view
    if (
        state.workspace is Workspace.RULES
        and state.rules_view in {"list", "matchers", "recipes", "history"}
        and state.rules_panel == "detail"
    ):
        return "detail-pane"
    return state.rules_view


def action_context(state: WorkbenchState) -> ActionContext:
    return ActionContext(
        workspace=state.workspace,
        mode=state.mode,
        panel=state.mail_panel if state.workspace is Workspace.MAIL else None,
        view=_state_view(state),
    )


def action_matches_context(
    spec: ActionSpec,
    context: ActionContext,
    *,
    mode: UiMode | None = None,
) -> bool:
    active_mode = context.mode if mode is None else mode
    return (
        active_mode in spec.modes
        and spec.workspace in (None, context.workspace)
        and (spec.panels is None or context.panel in spec.panels)
        and (spec.views is None or context.view in spec.views)
    )


def _sequence_action(sequence: tuple[str, ...], context: ActionContext) -> ActionSpec | None:
    candidates = (
        spec for spec in ACTION_SPECS if sequence in spec.key_sequences and action_matches_context(spec, context)
    )
    return min(candidates, key=lambda spec: (spec.workspace is None, spec.panels is None, spec.priority), default=None)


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
        "jobs.follow",
        "jobs.errors",
        "jobs.retry",
        "jobs.reset",
        "jobs.discovery-suggestions",
        "jobs.page.next",
        "jobs.page.previous",
        "jobs.page.first",
        "jobs.page.last",
    }:
        return True
    if spec.id.startswith("jobs.page."):
        if state.selected_progress_run_id is None:
            return False
        offset = state.progress_errors_offset if state.jobs_view == "errors" else state.progress_results_offset
        total = state.progress_errors_total if state.jobs_view == "errors" else state.progress_results_total
        last_offset = max(((total - 1) // PROGRESS_RESULT_PAGE_SIZE) * PROGRESS_RESULT_PAGE_SIZE, 0)
        if spec.id in {"jobs.page.first", "jobs.page.previous"}:
            return offset > 0
        return offset < last_offset
    item = _selected_jobs_item(state)
    if spec.id == "jobs.discovery-suggestions":
        return isinstance(item, JobState) and bool(item.discovery_proposal_ids)
    if spec.id == "jobs.follow":
        return isinstance(item, JobState)
    if spec.id == "jobs.stop":
        return isinstance(item, JobState) and item.status == "running"
    if spec.id == "jobs.errors":
        if isinstance(item, JobState):
            return bool(item.error_count)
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
    context = action_context(state)
    if context.mode is UiMode.FORM:
        return tuple(
            sorted(
                (
                    spec
                    for spec in ACTION_SPECS
                    if UiMode.FORM in spec.modes
                    and any(
                        (resolution := resolve_key(key, state)) is not None
                        and resolution.spec is spec
                        and resolution.enabled
                        for key in spec.keys
                    )
                ),
                key=lambda spec: spec.priority,
            )
        )
    context = replace(context, mode=UiMode.NORMAL)
    return tuple(
        sorted(
            (
                spec
                for spec in ACTION_SPECS
                if action_matches_context(spec, context)
                and any(
                    (resolution := resolve_key(key, replace(state, mode=UiMode.NORMAL))) is not None
                    and resolution.spec is spec
                    and resolution.enabled
                    for key in spec.keys
                )
            ),
            key=lambda spec: spec.priority,
        )
    )
