from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING

from ..routing_models import RuleSet as RoutingRuleSet
from .folder_form import FolderCreateOverlay, FolderRenameOverlay
from .jobs import JobState
from .rule_run_form import RuleRunOverlay

if TYPE_CHECKING:
    from ..image_analysis import ImageAnalysisReport, ImageSkip
    from ..mail_service import MessageDetail
    from ..mailbox import FolderInfo
    from ..message import MailSummary
    from ..routing_models import RoutingPlan


class Workspace(str, Enum):
    MAIL = "mail"
    RULES = "rules"
    JOBS = "jobs"
    CONFIG_LEDGER = "config-ledger"
    SYSTEM = "system"


class MailPanel(str, Enum):
    FOLDERS = "folders"
    MESSAGES = "messages"
    DETAIL = "detail"


class MessageSection(str, Enum):
    BODY = "body"
    DECISION = "decision"
    IMAGES = "images"
    HEADERS = "headers"
    MIME = "mime"


class NoticeLevel(str, Enum):
    INFO = "info"
    SUCCESS = "success"
    WARNING = "warning"
    ERROR = "error"


@dataclass(frozen=True, slots=True)
class Notice:
    message: str
    level: NoticeLevel = NoticeLevel.INFO
    sticky: bool = False


class UiMode(str, Enum):
    NORMAL = "normal"
    SEARCH = "search"
    FORM = "form"
    EDIT = "edit"
    CONFIRM = "confirm"
    MENU = "menu"
    HELP = "help"


@dataclass(frozen=True, slots=True)
class MessageRef:
    account_key: str
    folder: str
    uidvalidity: int
    uid: int


@dataclass(frozen=True, slots=True)
class PageState:
    folder: str | None = None
    uidvalidity: int | None = None
    offset: int = 0
    limit: int = 50
    sort: str = "newest"
    total: int = 0
    has_previous: bool = False
    has_next: bool = False


@dataclass(frozen=True, slots=True)
class RequestToken:
    session_generation: int
    folder_generation: int = 0
    message_generation: int = 0
    evaluation_generation: int = 0
    image_generation: int = 0
    rules_generation: int = 0


@dataclass(frozen=True, slots=True)
class EditorOverlay:
    kind: str
    title: str
    initial_value: str = ""
    target: str | None = None
    multiline: bool = False
    secret: bool = False
    field_label: str | None = None
    read_only: bool = False
    save_key: str | None = None
    cancel_key: str = "Esc"
    validation_error: str | None = None
    dirty: bool = False


@dataclass(frozen=True, slots=True)
class MenuOverlay:
    kind: str
    title: str
    choices: tuple[str, ...]
    selected_index: int = 0


@dataclass(frozen=True, slots=True)
class ConfirmOverlay:
    title: str
    lines: tuple[str, ...]
    confirm_kind: str
    payload: object = field(repr=False)
    destructive: bool = False

    delete_authorized: bool = False


@dataclass(frozen=True, slots=True)
class PaletteOverlay:
    selected_index: int = 0


@dataclass(frozen=True, slots=True)
class WorkbenchState:
    workspace: Workspace = Workspace.MAIL
    mode: UiMode = UiMode.NORMAL
    mail_panel: MailPanel = MailPanel.FOLDERS
    folders: tuple[FolderInfo, ...] = ()  # type: ignore[name-defined]
    folder_index: int = 0
    selected_folder: str | None = None
    page: PageState = field(default_factory=PageState)
    message_index: int = 0
    rows: tuple[MailSummary, ...] = ()  # type: ignore[name-defined]
    message_filter: str = ""
    server_search_query: str = ""
    highlighted_message: MessageRef | None = None
    opened_message: MessageRef | None = None
    opened_detail: MessageDetail | None = None  # type: ignore[name-defined]
    detail_view: MessageSection = MessageSection.BODY
    expanded_detail_sections: frozenset[MessageSection] = frozenset({MessageSection.BODY})
    detail_scroll: int = 0
    evaluation_ref: MessageRef | None = None
    evaluation: RoutingPlan | None = None
    evaluation_origins: tuple[tuple[str, str], ...] = ()
    evaluation_running: bool = False
    action_running: bool = False
    folder_mutation_running: bool = False
    image_report: ImageAnalysisReport | None = None
    remote_image_report: ImageAnalysisReport | None = None
    images_loaded: int | None = None
    remote_image_skips: tuple[ImageSkip, ...] = ()
    image_running: bool = False
    evaluation_read_only: bool = False
    status: str = ""
    notice: Notice | None = None
    pending_key_sequence: tuple[str, ...] = ()
    connection_status: str = "DISCONNECTED"
    account_key: str = ""
    activity: tuple[str, ...] = ()
    overlay: (
        EditorOverlay
        | MenuOverlay
        | ConfirmOverlay
        | PaletteOverlay
        | RuleRunOverlay
        | FolderCreateOverlay
        | FolderRenameOverlay
        | None
    ) = None
    routing_rules: RoutingRuleSet = field(default_factory=RoutingRuleSet)
    rules_error: str | None = None
    rules_view: str = "list"
    rules_panel: str = "list"
    rules_scroll: int = 0
    rule_index: int = 0
    matcher_index: int = 0
    rule_operation_running: bool = False
    rule_test_plan: RoutingPlan | None = None  # type: ignore[name-defined]
    rule_test_running: bool = False
    recipe_query: str = ""
    recipe_category: str = "All"
    learning_preview: object | None = None
    learning_preview_ref: MessageRef | None = None
    learning_history: tuple[object, ...] = ()
    discovery_suggestions: tuple[object, ...] = ()
    discovery_suggestion_rule_filter: str | None = None
    discovery_suggestion_index: int = 0
    discovery_example_index: int = 0
    discovery_suggestion_return_state: WorkbenchState | None = field(default=None, repr=False, compare=False)
    migration_preview: object | None = None
    rules_toml_preview: str = ""
    config_store_folder: str | None = None
    config_ledger_tools: tuple[object, ...] = ()
    config_ledger_versions: tuple[object, ...] = ()
    config_ledger_tool_index: int = 0
    config_ledger_version_index: int = 0
    config_ledger_selected_tool: str | None = None
    config_ledger_selected_version: str | None = None
    config_ledger_view: str = "list"
    config_ledger_loading: bool = False
    config_ledger_mutation_running: bool = False
    config_ledger_text_title: str = ""
    config_ledger_text: str = ""
    config_ledger_scroll: int = 0
    config_ledger_pending_pull: object | None = field(default=None, repr=False)
    system_info: object | None = None
    system_operation_running: bool = False
    system_doctor_loading: bool = False
    system_doctor_rows: tuple[object, ...] = ()
    system_effective_config: str = ""
    rule_service_available: bool = False
    rules_generation: int = 0
    jobs: tuple[JobState, ...] = ()
    progress_runs: tuple[object, ...] = ()
    progress_database_path: str = ""
    job_index: int = 0
    jobs_view: str = "list"
    job_scroll: int = 0
    job_follow_tail: bool = False
    job_new_rows_while_paused: int = 0
    jobs_filter: str = ""
    jobs_notice: str = ""
    selected_progress_run_id: str | None = None
    progress_results: tuple[object, ...] = ()
    progress_results_offset: int = 0
    progress_results_total: int = 0
    progress_errors: tuple[object, ...] = ()
    progress_errors_offset: int = 0
    progress_errors_total: int = 0
    jobs_loading: bool = False
    progress_load_id: str | None = None
    job_detail_loading: bool = False
    rule_run_preflight_running: bool = False
    pending_rule_run: object | None = field(default=None, repr=False)
    pending_rule_run_id: str | None = None
    session_generation: int = 0
    folder_generation: int = 0
    message_generation: int = 0
    evaluation_generation: int = 0
    image_generation: int = 0
    quitting: bool = False


def initial_state(connection_status: str = "DISCONNECTED", *, account_key: str = "") -> WorkbenchState:
    return WorkbenchState(connection_status=connection_status, account_key=account_key)
