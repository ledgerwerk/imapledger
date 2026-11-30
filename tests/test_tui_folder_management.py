from __future__ import annotations

import asyncio
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

from textual.app import App, ComposeResult
from textual.widgets import Input, ListView, Static

from imapledger.config import ImapSettings, Settings
from imapledger.mail_service import MessagePage
from imapledger.mailbox import FolderInfo, UnsafeMailboxOperation
from imapledger.tui.app import MailReviewApp


class EmptyApp(App[None]):
    def compose(self) -> ComposeResult:
        yield Static("test")


class FakeMailService:
    def __init__(self, folders):
        self.folders = tuple(folders)
        self.folder_list_calls = []
        self.message_page_calls = []

    def list_folders(self, *, include_counts=True):
        self.folder_list_calls.append(include_counts)
        return self.folders

    def list_messages(self, folder, *, limit, offset, sort):
        self.message_page_calls.append(folder)
        return MessagePage(
            folder=folder,
            uidvalidity=1,
            offset=offset,
            limit=limit,
            sort=sort,
            total=0,
            items=(),
            has_previous=False,
            has_next=False,
        )

    def close(self):
        pass


class FakeFolderManagementOperation:
    def __init__(self, mail_service):
        self.mail_service = mail_service
        self.calls = []
        self.failure = None

    def create(self, request, *, password):
        self.calls.append(("create", request.name, password))
        if self.failure is not None:
            raise self.failure
        self.mail_service.folders += (_folder(request.name),)

    def rename(self, request, *, password):
        self.calls.append(("rename", request.source, request.destination, password))
        if self.failure is not None:
            raise self.failure
        renamed = []
        for folder in self.mail_service.folders:
            if folder.name == request.source:
                renamed.append(replace(folder, name=request.destination))
            elif folder.name.startswith(f"{request.source}{folder.delimiter or ''}"):
                renamed.append(replace(folder, name=f"{request.destination}{folder.name[len(request.source) :]}"))
            else:
                renamed.append(folder)
        self.mail_service.folders = tuple(renamed)

    def delete_empty(self, request, *, password):
        self.calls.append(("delete_empty", request.name, password))
        if self.failure is not None:
            raise self.failure
        self.mail_service.folders = tuple(folder for folder in self.mail_service.folders if folder.name != request.name)


def _folder(name: str, delimiter: str | None = ".") -> FolderInfo:
    return FolderInfo(name=name, delimiter=delimiter, flags=frozenset(), total=None, unread=None)


def _make_app(tmp_path: Path, service: FakeMailService, operation: FakeFolderManagementOperation) -> MailReviewApp:
    settings = Settings(ImapSettings(host="imap.example.org", username="user@example.org"))
    return MailReviewApp(
        tmp_path / "config.toml",
        password="secret",
        mail_service=service,
        settings=settings,
        folder_management_operation_factory=lambda _settings: operation,
    )


async def _wait_for_workers(pilot) -> None:
    for _ in range(6):
        await pilot.pause(0.05)


def test_create_folder_refreshes_catalog_and_preserves_open_message(tmp_path: Path) -> None:
    async def scenario() -> None:
        service = FakeMailService((_folder("INBOX"),))
        operation = FakeFolderManagementOperation(service)
        app = _make_app(tmp_path, service, operation)
        opened_message = SimpleNamespace(folder="INBOX")

        async with app.run_test(size=(110, 40)) as pilot:
            await _wait_for_workers(pilot)
            app._selected_folder = "INBOX"
            app._list_folder = "INBOX"
            app._detail = opened_message
            app.query_one("#folders", ListView).index = 0
            app.action_create_folder()
            await pilot.pause()
            app.screen.query_one("#folder-create-name", Input).value = "Receipts"
            await pilot.press("enter")
            await _wait_for_workers(pilot)

            assert "INBOX.Receipts" in {folder.name for folder in app.folders}
            assert app._detail is opened_message
            assert app._list_folder == "INBOX"
            assert operation.calls == [("create", "INBOX.Receipts", "secret")]
            assert any("Created folder INBOX.Receipts" in line for line in app._activity)

    asyncio.run(scenario())


def test_rename_active_folder_reloads_new_path_without_stale_detail(tmp_path: Path) -> None:
    async def scenario() -> None:
        service = FakeMailService((_folder("INBOX"), _folder("Old")))
        operation = FakeFolderManagementOperation(service)
        app = _make_app(tmp_path, service, operation)

        async with app.run_test(size=(110, 40)) as pilot:
            await _wait_for_workers(pilot)
            app._selected_folder = "Old"
            app._list_folder = "Old"
            app._detail = SimpleNamespace(folder="Old")
            app.query_one("#folders", ListView).index = 1
            app.action_rename_folder()
            await pilot.pause()
            app.screen.query_one("#folder-rename-name", Input).value = "New"
            await pilot.press("enter")
            await _wait_for_workers(pilot)

            assert "New" in {folder.name for folder in app.folders}
            assert "Old" not in {folder.name for folder in app.folders}
            assert app._selected_folder == app._list_folder == "New"
            assert app._detail is None
            assert service.message_page_calls[-1] == "New"
            assert app.query_one("#folders", ListView).highlighted_child.folder_name == "New"
            assert operation.calls == [("rename", "Old", "New", "secret")]

    asyncio.run(scenario())


def test_delete_active_folder_clears_stale_state_and_loads_nearby_folder(tmp_path: Path) -> None:
    async def scenario() -> None:
        service = FakeMailService((_folder("INBOX"), _folder("Old")))
        operation = FakeFolderManagementOperation(service)
        app = _make_app(tmp_path, service, operation)

        async with app.run_test(size=(110, 40)) as pilot:
            await _wait_for_workers(pilot)
            app._selected_folder = "Old"
            app._list_folder = "Old"
            app._detail = SimpleNamespace(folder="Old")
            app._rows = [("Old", object())]
            app.query_one("#folders", ListView).index = 1
            assert (app._selected_folder, app._list_folder, app._highlighted_folder()) == ("Old", "Old", "Old")
            app.action_delete_folder()
            await pilot.pause()
            await pilot.click("#folder-delete-confirm")
            await _wait_for_workers(pilot)

            assert [folder.name for folder in app.folders] == ["INBOX"]
            assert app._selected_folder == app._list_folder == "INBOX"
            assert app._detail is None
            assert app._rows == []
            assert service.message_page_calls[-1] == "INBOX"
            assert operation.calls == [("delete_empty", "Old", "secret")]

    asyncio.run(scenario())


def test_rejected_delete_leaves_folder_catalog_unchanged_and_sanitizes_errors(tmp_path: Path) -> None:
    async def scenario() -> None:
        service = FakeMailService((_folder("INBOX"), _folder("Old")))
        operation = FakeFolderManagementOperation(service)
        app = _make_app(tmp_path, service, operation)

        async with app.run_test(size=(110, 40)) as pilot:
            await _wait_for_workers(pilot)
            app.query_one("#folders", ListView).index = 1
            before_folders = app.folders
            before_list_calls = len(service.folder_list_calls)
            operation.failure = UnsafeMailboxOperation("folder is not empty (1 messages)")
            app.action_delete_folder()
            await pilot.pause()
            await pilot.click("#folder-delete-confirm")
            await _wait_for_workers(pilot)

            assert app.folders is before_folders
            assert len(service.folder_list_calls) == before_list_calls
            assert "folder is not empty" in str(app.query_one("#status", Static).render())

            operation.failure = RuntimeError("password=secret RAW_SERVER_DATA")
            app.action_create_folder()
            await pilot.pause()
            app.screen.query_one("#folder-create-name", Input).value = "Safe"
            await pilot.press("enter")
            await _wait_for_workers(pilot)
            status = str(app.query_one("#status", Static).render())
            assert "RuntimeError" in status
            assert "password=secret" not in status
            assert "RAW_SERVER_DATA" not in status

    asyncio.run(scenario())
