from __future__ import annotations

from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Literal, TypeVar

if TYPE_CHECKING:
    from ..application.rule_run import RuleRunRequest


RuleRunProgressMode = Literal["resume", "new-run", "retry-errors"]
RULE_RUN_FIELDS = ("folders", "mode", "limit", "sort", "rule_scope", "progress", "submit")
RULE_RUN_LIMIT_CHOICES: tuple[int | None, ...] = (10, 50, 100, 500, 1000, None)
T = TypeVar("T")


@dataclass(frozen=True, slots=True)
class RuleRunDraft:
    folders: tuple[str, ...] = ()
    apply: bool = False
    limit: int | None = 10
    sort: Literal["oldest", "newest"] = "oldest"
    rule_scope: str | None = None
    progress_mode: RuleRunProgressMode = "resume"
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
        if self.progress_mode not in {"resume", "new-run", "retry-errors"}:
            raise ValueError("unsupported rule-run progress mode")
        if self.progress_mode == "retry-errors" and not self.apply:
            raise ValueError("retry errors requires apply mode")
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
            progress_mode = "resume" if not apply and self.progress_mode == "retry-errors" else self.progress_mode
            return replace(self, apply=apply, progress_mode=progress_mode)
        if self.field_index == 2:
            return replace(self, limit=_cycle(RULE_RUN_LIMIT_CHOICES, self.limit, delta))
        if self.field_index == 3:
            return replace(self, sort=_cycle(("oldest", "newest"), self.sort, delta))
        if self.field_index == 4:
            return replace(self, rule_scope=_cycle((None, *rule_ids), self.rule_scope, delta))
        if self.field_index == 5:
            choices: tuple[RuleRunProgressMode, ...] = (
                ("resume", "new-run", "retry-errors") if self.apply else ("resume", "new-run")
            )
            return replace(self, progress_mode=_cycle(choices, self.progress_mode, delta))
        return self

    def to_request(self) -> RuleRunRequest:
        from ..application.rule_run import RuleRunRequest

        return RuleRunRequest(
            folders=self.folders,
            apply=self.apply,
            limit=self.limit,
            sort=self.sort,
            rule_scope=self.rule_scope,
            new_run=self.progress_mode == "new-run",
            retry_errors=self.progress_mode == "retry-errors",
        )


def _cycle(choices: tuple[T, ...], current: T, delta: int) -> T:
    index = choices.index(current) if current in choices else 0
    return choices[(index + delta) % len(choices)]


@dataclass(frozen=True, slots=True)
class RuleRunOverlay:
    draft: RuleRunDraft
    available_folders: tuple[str, ...]
    available_rules: tuple[str, ...]
