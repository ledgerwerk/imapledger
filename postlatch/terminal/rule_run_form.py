from __future__ import annotations

from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Literal, TypeVar

from ..progress_store import MessageCheckSummary

if TYPE_CHECKING:
    from ..application.rule_run import RuleRunRequest


RuleRunMessageSelection = Literal["continue", "pending", "outdated", "errors", "all"]
RULE_RUN_MESSAGE_SELECTIONS: tuple[RuleRunMessageSelection, ...] = (
    "continue",
    "pending",
    "outdated",
    "errors",
    "all",
)


@dataclass(frozen=True, slots=True)
class RuleRunHistoryRequest:
    folders: tuple[str, ...]
    rule_scope: str | None
    current_rules_fingerprint: str


RULE_RUN_FIELDS = ("folders", "mode", "limit", "sort", "rule_scope", "messages", "submit")
RULE_RUN_LIMIT_CHOICES: tuple[int | None, ...] = (10, 50, 100, 500, 1000, 5000, 10000, None)
T = TypeVar("T")


@dataclass(frozen=True, slots=True)
class RuleRunDraft:
    folders: tuple[str, ...] = ()
    apply: bool = False
    limit: int | None = 10
    sort: Literal["oldest", "newest"] = "oldest"
    rule_scope: str | None = None
    message_selection: RuleRunMessageSelection = "continue"
    field_index: int = 0
    folder_index: int = 0
    folder_picker_open: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.apply, bool):
            raise ValueError("apply mode must be a boolean")
        if self.limit is not None and (
            isinstance(self.limit, bool) or not isinstance(self.limit, int) or self.limit not in RULE_RUN_LIMIT_CHOICES
        ):
            raise ValueError("rule-run limit must be one of the available form choices")
        if self.sort not in {"oldest", "newest"}:
            raise ValueError("sort direction must be oldest or newest")
        if self.message_selection not in RULE_RUN_MESSAGE_SELECTIONS:
            raise ValueError("unsupported rule-run message selection")
        if not 0 <= self.field_index < len(RULE_RUN_FIELDS):
            raise ValueError("rule-run field index is out of range")

    def move_field(self, delta: int) -> RuleRunDraft:
        return replace(self, field_index=(self.field_index + delta) % len(RULE_RUN_FIELDS))

    def move_folder(self, delta: int, available_folders: tuple[str, ...]) -> RuleRunDraft:
        if not available_folders:
            return replace(self, folder_index=0)
        return replace(self, folder_index=(self.folder_index + delta) % len(available_folders))

    def toggle_folder_picker(self) -> RuleRunDraft:
        return replace(self, folder_picker_open=not self.folder_picker_open)

    def toggle_folder(self, folder: str) -> RuleRunDraft:
        if folder in self.folders:
            folders = tuple(selected for selected in self.folders if selected != folder)
        else:
            folders = (*self.folders, folder)
        return replace(self, folders=folders)

    def toggle_selected_folder(self, available_folders: tuple[str, ...]) -> RuleRunDraft:
        if not available_folders:
            return self
        folder = available_folders[self.folder_index % len(available_folders)]
        return self.toggle_folder(folder)

    def cycle_value(self, delta: int, *, rule_ids: tuple[str, ...] = ()) -> RuleRunDraft:
        if self.field_index == 1:
            apply = _cycle((False, True), self.apply, delta)
            return replace(self, apply=apply)
        if self.field_index == 2:
            return replace(self, limit=_cycle(RULE_RUN_LIMIT_CHOICES, self.limit, delta))
        if self.field_index == 3:
            return replace(self, sort=_cycle(("oldest", "newest"), self.sort, delta))
        if self.field_index == 4:
            return replace(self, rule_scope=_cycle((None, *rule_ids), self.rule_scope, delta))
        if self.field_index == 5:
            return replace(
                self,
                message_selection=_cycle(RULE_RUN_MESSAGE_SELECTIONS, self.message_selection, delta),
            )
        return self

    def to_request(self) -> RuleRunRequest:
        from ..application.rule_run import RuleRunRequest

        return RuleRunRequest(
            folders=self.folders,
            apply=self.apply,
            limit=self.limit,
            sort=self.sort,
            rule_scope=self.rule_scope,
            message_selection=self.message_selection,
        )


def _cycle(choices: tuple[T, ...], current: T, delta: int) -> T:
    index = choices.index(current) if current in choices else 0
    return choices[(index + delta) % len(choices)]


@dataclass(frozen=True, slots=True)
class RuleRunOverlay:
    draft: RuleRunDraft
    available_folders: tuple[str, ...]
    available_rules: tuple[str, ...]
    history_summary: MessageCheckSummary | None = None
    history_request: RuleRunHistoryRequest | None = None
    history_loading: bool = False
