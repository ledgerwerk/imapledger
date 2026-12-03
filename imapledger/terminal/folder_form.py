from __future__ import annotations

from dataclasses import dataclass, replace

from prompt_toolkit.formatted_text import StyleAndTextTuples

from ..application.folders import FolderCreateRequest, FolderRenameRequest
from ..mailbox import (
    FolderInfo,
    UnsafeMailboxOperation,
    folder_parent_and_leaf,
    join_folder_name,
    validate_folder_leaf,
)
from .sanitize import terminal_line, truncate_display_width


@dataclass(frozen=True, slots=True)
class FolderParentChoice:
    name: str | None
    label: str
    delimiter: str | None
    supports_children: bool


@dataclass(frozen=True, slots=True)
class FolderCreateDraft:
    parent_index: int = 0
    leaf: str = ""
    field_index: int = 1

    def move_parent(self, delta: int, choices: tuple[FolderParentChoice, ...]) -> FolderCreateDraft:
        return replace(self, parent_index=(self.parent_index + delta) % len(choices))

    def move_field(self, delta: int) -> FolderCreateDraft:
        return replace(self, field_index=(self.field_index + delta) % 2)


@dataclass(frozen=True, slots=True)
class FolderCreateOverlay:
    draft: FolderCreateDraft
    parents: tuple[FolderParentChoice, ...]
    existing_names: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class FolderRenameDraft:
    source: str
    parent: str | None
    delimiter: str | None
    new_leaf: str


@dataclass(frozen=True, slots=True)
class FolderRenameOverlay:
    draft: FolderRenameDraft
    existing_names: tuple[str, ...]
    has_children: bool
    special_use: tuple[str, ...]


FolderFormOverlay = FolderCreateOverlay | FolderRenameOverlay


_SPECIAL_USE_NAMES = {
    b"\\ARCHIVE": "ARCHIVE",
    b"\\DRAFTS": "DRAFTS",
    b"\\JUNK": "JUNK",
    b"\\SENT": "SENT",
    b"\\TRASH": "TRASH",
}


def folder_parent_choices(folders: tuple[FolderInfo, ...]) -> tuple[FolderParentChoice, ...]:
    return (
        FolderParentChoice(None, "Top level", None, True),
        *(
            FolderParentChoice(
                folder.name,
                folder.name,
                folder.delimiter,
                folder.delimiter not in {None, ""},
            )
            for folder in folders
            if folder.selectable
        ),
    )


def create_folder_overlay(
    folders: tuple[FolderInfo, ...], selected_folder: str | None
) -> FolderCreateOverlay:
    parents = folder_parent_choices(folders)
    selected_index = next(
        (
            index
            for index, parent in enumerate(parents)
            if parent.name == selected_folder and parent.supports_children
        ),
        0,
    )
    return FolderCreateOverlay(
        FolderCreateDraft(parent_index=selected_index),
        parents,
        tuple(folder.name for folder in folders),
    )


def rename_folder_overlay(folders: tuple[FolderInfo, ...], folder: FolderInfo) -> FolderRenameOverlay:
    parent, leaf = folder_parent_and_leaf(folder.name, folder.delimiter)
    has_children = bool(
        folder.delimiter
        and any(
            item.name != folder.name and item.name.startswith(f"{folder.name}{folder.delimiter}")
            for item in folders
        )
    )
    special_use = tuple(
        name
        for flag, name in _SPECIAL_USE_NAMES.items()
        if flag in {value.upper() for value in folder.flags}
    )
    return FolderRenameOverlay(
        FolderRenameDraft(folder.name, parent, folder.delimiter, leaf),
        tuple(item.name for item in folders),
        has_children,
        special_use,
    )


def folder_form_request(overlay: FolderFormOverlay) -> FolderCreateRequest | FolderRenameRequest:
    if isinstance(overlay, FolderCreateOverlay):
        if not overlay.parents:
            raise UnsafeMailboxOperation("no folder parent is available")
        parent = overlay.parents[overlay.draft.parent_index]
        if not parent.supports_children:
            raise UnsafeMailboxOperation("selected folder does not support child folders; choose Top level")
        leaf = overlay.draft.leaf.strip()
        validate_folder_leaf(leaf, parent.delimiter)
        name = join_folder_name(parent.name, leaf, parent.delimiter)
        if name in overlay.existing_names:
            raise UnsafeMailboxOperation("folder already exists")
        return FolderCreateRequest(name)

    draft = overlay.draft
    if draft.source.casefold() == "inbox":
        raise UnsafeMailboxOperation("INBOX cannot be renamed")
    if draft.source not in overlay.existing_names:
        raise UnsafeMailboxOperation("source folder no longer exists")
    leaf = draft.new_leaf.strip()
    validate_folder_leaf(leaf, draft.delimiter)
    destination = join_folder_name(draft.parent, leaf, draft.delimiter)
    if destination == draft.source:
        raise UnsafeMailboxOperation("new name is unchanged")
    if destination.casefold() == draft.source.casefold():
        raise UnsafeMailboxOperation("case-only folder rename is not supported")
    if destination in overlay.existing_names:
        raise UnsafeMailboxOperation("destination folder already exists")
    return FolderRenameRequest(draft.source, destination)


def folder_form_prefix(overlay: FolderFormOverlay) -> StyleAndTextTuples:
    fragments: StyleAndTextTuples = []
    if isinstance(overlay, FolderCreateOverlay):
        draft = overlay.draft
        parent = overlay.parents[draft.parent_index]
        parent_label = parent.label
        if not parent.supports_children:
            parent_label += " · child folders unsupported"
        fragments.extend(
            [
                ("class:header", " CREATE FOLDER\n"),
                ("class:header", f" {'>' if draft.field_index == 0 else ' '} Parent  {terminal_line(parent_label)}\n"),
                ("class:header", f" {'>' if draft.field_index == 1 else ' '} Name\n"),
            ]
        )
    else:
        draft = overlay.draft
        fragments.extend(
            [
                ("class:header", " RENAME FOLDER\n"),
                ("", f" Current  {terminal_line(draft.source)}\n"),
                ("", f" Parent   {terminal_line(draft.parent or 'Top level')}\n"),
                ("class:header", " > Name\n"),
            ]
        )
    return fragments


def folder_form_suffix(overlay: FolderFormOverlay, *, width: int) -> StyleAndTextTuples:
    try:
        request = folder_form_request(overlay)
    except UnsafeMailboxOperation as exc:
        result = "Result  unavailable"
        error = str(exc)
    else:
        error = ""
        if isinstance(request, FolderCreateRequest):
            result = f"Result  {request.name}"
        else:
            result = f"Result  {request.source} -> {request.destination}"

    lines = [result]
    if isinstance(overlay, FolderRenameOverlay):
        if overlay.has_children:
            lines.append("Renaming this folder may rename the entire server-side subtree.")
        if overlay.special_use:
            lines.append(f"Special-use folder: {', '.join(overlay.special_use)}")
    if error:
        lines.append(error)
    if isinstance(overlay, FolderCreateOverlay):
        lines.append("Tab fields · h/l change parent · Enter create · Esc cancel")
    else:
        lines.append("Type new name · Enter rename · Esc cancel")
    fragments: StyleAndTextTuples = []
    for index, line in enumerate(lines):
        style = "class:muted" if index == len(lines) - 1 or (error and line == error) else ""
        fragments.append((style, f" {truncate_display_width(terminal_line(line), max(width - 2, 1))}\n"))
    return fragments
