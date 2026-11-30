from __future__ import annotations

from collections.abc import Sequence

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, Input, Label, Select, Static

from ..application.folders import FolderCreateRequest, FolderRenameRequest
from ..mailbox import (
    FolderInfo,
    UnsafeMailboxOperation,
    folder_parent_and_leaf,
    join_folder_name,
    validate_folder_leaf,
)
from .modal import KeyboardModalScreen


class FolderCreateDialog(KeyboardModalScreen[FolderCreateRequest | None]):
    BINDINGS = [Binding("escape", "cancel", "Cancel")]
    CSS = """
    FolderCreateDialog { align: center middle; }
    #folder-create-box { width: 76; height: auto; border: round $accent; padding: 1 2; background: $surface; }
    #folder-create-buttons { height: 3; align-horizontal: right; }
    #folder-create-buttons Button { margin-left: 1; }
    #folder-create-error { color: $error; height: auto; }
    """

    def __init__(self, folders: Sequence[FolderInfo], *, selected_folder: str | None = None) -> None:
        super().__init__()
        self.folders = tuple(folders)
        self._folder_by_name = {folder.name: folder for folder in self.folders if folder.selectable}
        self.selected_folder = selected_folder if selected_folder in self._folder_by_name else None

    def compose(self) -> ComposeResult:
        with Vertical(id="folder-create-box"):
            yield Static("Create IMAP folder", markup=False)
            yield Label("Parent")
            yield Select(
                [("Top level", ""), *((name, name) for name in self._folder_by_name)],
                value=self.selected_folder or "",
                allow_blank=False,
                id="folder-create-parent",
            )
            yield Label("Name")
            yield Input(placeholder="Folder name", id="folder-create-name")
            yield Static("Effective mailbox: enter a folder name", id="folder-create-preview", markup=False)
            yield Static("", id="folder-create-error", markup=False)
            with Horizontal(id="folder-create-buttons"):
                yield Button("Create", id="folder-create-submit", variant="primary", disabled=True)
                yield Button("Cancel", id="folder-create-cancel")

    def on_mount(self) -> None:
        super().on_mount()
        self.query_one("#folder-create-name", Input).focus()
        self._update_preview()

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "folder-create-name":
            self._update_preview()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id == "folder-create-name":
            self._submit()

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id == "folder-create-parent":
            self._update_preview()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "folder-create-cancel":
            self.dismiss(None)
        elif event.button.id == "folder-create-submit":
            self._submit()

    def action_cancel(self) -> None:
        self.dismiss(None)

    def _request(self) -> FolderCreateRequest:
        leaf = self.query_one("#folder-create-name", Input).value
        parent_value = self.query_one("#folder-create-parent", Select).value
        parent = parent_value if isinstance(parent_value, str) and parent_value else None
        delimiter = self._folder_by_name[parent].delimiter if parent is not None else None
        validate_folder_leaf(leaf, delimiter)
        mailbox_name = join_folder_name(parent, leaf, delimiter)
        if mailbox_name in {folder.name for folder in self.folders}:
            raise UnsafeMailboxOperation("folder already exists")
        return FolderCreateRequest(mailbox_name)

    def _update_preview(self) -> None:
        if not self.is_mounted:
            return
        preview = self.query_one("#folder-create-preview", Static)
        error = self.query_one("#folder-create-error", Static)
        button = self.query_one("#folder-create-submit", Button)
        try:
            request = self._request()
        except UnsafeMailboxOperation as exc:
            preview.update("Effective mailbox: unavailable")
            error.update(str(exc))
            button.disabled = True
        else:
            preview.update(f"Effective mailbox: {request.name}")
            error.update("")
            button.disabled = False

    def _submit(self) -> None:
        try:
            request = self._request()
        except UnsafeMailboxOperation as exc:
            self.query_one("#folder-create-error", Static).update(str(exc))
            return
        self.dismiss(request)


class FolderRenameDialog(KeyboardModalScreen[FolderRenameRequest | None]):
    BINDINGS = [Binding("escape", "cancel", "Cancel")]
    CSS = """
    FolderRenameDialog { align: center middle; }
    #folder-rename-box { width: 82; height: auto; border: round $accent; padding: 1 2; background: $surface; }
    #folder-rename-buttons { height: 3; align-horizontal: right; }
    #folder-rename-buttons Button { margin-left: 1; }
    #folder-rename-warning { color: $warning; height: auto; }
    #folder-rename-error { color: $error; height: auto; }
    """

    _SPECIAL_USE_FLAGS = {b"\\TRASH", b"\\SENT", b"\\DRAFTS", b"\\JUNK", b"\\ARCHIVE"}

    def __init__(self, folders: Sequence[FolderInfo], folder: FolderInfo) -> None:
        super().__init__()
        self.folders = tuple(folders)
        self.folder = folder
        self._parent_folder, self.old_leaf = folder_parent_and_leaf(folder.name, folder.delimiter)
        self._source_exists = any(item.name == folder.name for item in self.folders)
        self._has_children = bool(
            folder.delimiter
            and any(
                item.name != folder.name and item.name.startswith(f"{folder.name}{folder.delimiter}")
                for item in self.folders
            )
        )

    def compose(self) -> ComposeResult:
        with Vertical(id="folder-rename-box"):
            yield Static("Rename IMAP folder", markup=False)
            yield Static(f"Current folder: {self.folder.name}", markup=False)
            yield Static(f"Parent: {self._parent_folder or 'top level'}", markup=False)
            yield Label("New name")
            yield Input(value=self.old_leaf, placeholder="Folder name", id="folder-rename-name")
            yield Static("Result: enter a folder name", id="folder-rename-preview", markup=False)
            yield Static(self._warning_text(), id="folder-rename-warning", markup=False)
            yield Static("", id="folder-rename-error", markup=False)
            with Horizontal(id="folder-rename-buttons"):
                yield Button("Rename", id="folder-rename-submit", variant="primary", disabled=True)
                yield Button("Cancel", id="folder-rename-cancel")

    def on_mount(self) -> None:
        super().on_mount()
        self.query_one("#folder-rename-name", Input).focus()
        self._update_preview()

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "folder-rename-name":
            self._update_preview()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id == "folder-rename-name":
            self._submit()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "folder-rename-cancel":
            self.dismiss(None)
        elif event.button.id == "folder-rename-submit":
            self._submit()

    def action_cancel(self) -> None:
        self.dismiss(None)

    def _request(self) -> FolderRenameRequest:
        if self.folder.name.casefold() == "inbox":
            raise UnsafeMailboxOperation("INBOX cannot be renamed")
        if not self._source_exists:
            raise UnsafeMailboxOperation("source folder no longer exists")
        leaf = self.query_one("#folder-rename-name", Input).value
        validate_folder_leaf(leaf, self.folder.delimiter)
        destination = join_folder_name(self._parent_folder, leaf, self.folder.delimiter)
        if destination == self.folder.name:
            raise UnsafeMailboxOperation("new name is unchanged")
        if destination.casefold() == self.folder.name.casefold():
            raise UnsafeMailboxOperation("case-only folder rename is not supported")
        if destination in {item.name for item in self.folders}:
            raise UnsafeMailboxOperation("destination folder already exists")
        return FolderRenameRequest(self.folder.name, destination)

    def _warning_text(self) -> str:
        warnings = []
        if self._has_children:
            warnings.append("This folder has child folders. IMAP RENAME may rename the entire subtree.")
        special_use = self.folder.flags & self._SPECIAL_USE_FLAGS
        if special_use:
            flags = ", ".join(flag.decode("ascii", errors="replace")[1:] for flag in sorted(special_use))
            warnings.append(f"This is a special-use folder ({flags}).")
        return " ".join(warnings)

    def _update_preview(self) -> None:
        if not self.is_mounted:
            return
        preview = self.query_one("#folder-rename-preview", Static)
        error = self.query_one("#folder-rename-error", Static)
        button = self.query_one("#folder-rename-submit", Button)
        try:
            request = self._request()
        except UnsafeMailboxOperation as exc:
            preview.update("Result: unavailable")
            error.update(str(exc))
            button.disabled = True
        else:
            preview.update(f"Result: {request.source} -> {request.destination}")
            error.update("")
            button.disabled = False

    def _submit(self) -> None:
        try:
            request = self._request()
        except UnsafeMailboxOperation as exc:
            self.query_one("#folder-rename-error", Static).update(str(exc))
            return
        self.dismiss(request)


class FolderDeleteDialog(KeyboardModalScreen[bool]):
    BINDINGS = [Binding("escape", "cancel", "Cancel")]
    CSS = """
    FolderDeleteDialog { align: center middle; }
    #folder-delete-box { width: 76; height: auto; border: round $error; padding: 1 2; background: $surface; }
    #folder-delete-buttons { height: 3; align-horizontal: right; }
    #folder-delete-buttons Button { margin-left: 1; }
    """

    def __init__(self, name: str) -> None:
        super().__init__()
        self.folder_name = name

    def compose(self) -> ComposeResult:
        with Vertical(id="folder-delete-box"):
            yield Static(
                f"Delete folder?\n\n{self.folder_name}\n\n"
                "Deletion is allowed only for an empty folder. The server will be re-checked "
                "immediately before deletion.\n"
                "Deletion is refused if the folder contains messages or child folders.\n"
                "IMAP cannot make the empty check and DELETE atomic.",
                markup=False,
            )
            with Horizontal(id="folder-delete-buttons"):
                yield Button("Cancel", id="folder-delete-cancel")
                yield Button("Delete empty folder", id="folder-delete-confirm", variant="error")

    def on_mount(self) -> None:
        super().on_mount()
        self.query_one("#folder-delete-cancel", Button).focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "folder-delete-cancel":
            self.dismiss(False)
        elif event.button.id == "folder-delete-confirm":
            self.dismiss(True)

    def action_cancel(self) -> None:
        self.dismiss(False)
