from __future__ import annotations

from dataclasses import FrozenInstanceError

import pytest

from imapledger.application import (
    FolderCreateRequest,
    FolderDeleteRequest,
    FolderManagementOperation,
    FolderMutationResult,
    FolderRenameRequest,
)
from imapledger.config import ImapSettings, Settings


class FakeFolderManager:
    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.calls = []
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        self.closed = True

    def create_folder(self, name):
        self.calls.append(("create", name))

    def rename_folder(self, source, destination):
        self.calls.append(("rename", source, destination))

    def delete_empty_folder(self, name):
        self.calls.append(("delete_empty", name))


def make_operation():
    settings = Settings(ImapSettings(host="imap.example.org", username="agent@example.org", port=1993))
    managers = []

    def manager_factory(**kwargs):
        manager = FakeFolderManager(**kwargs)
        managers.append(manager)
        return manager

    return FolderManagementOperation(settings, manager_factory=manager_factory), managers


def test_folder_management_create_uses_account_settings_and_returns_result():
    operation, managers = make_operation()

    result = operation.create(FolderCreateRequest("INBOX.Receipts"), password="secret")

    assert result == FolderMutationResult("create", None, "INBOX.Receipts")
    assert managers[0].kwargs == {
        "host": "imap.example.org",
        "port": 1993,
        "username": "agent@example.org",
        "password": "secret",
    }
    assert managers[0].calls == [("create", "INBOX.Receipts")]
    assert managers[0].closed


def test_folder_management_rename_and_delete_results():
    operation, managers = make_operation()

    renamed = operation.rename(FolderRenameRequest("Old", "New"), password="secret")
    deleted = operation.delete_empty(FolderDeleteRequest("New"), password="secret")

    assert renamed == FolderMutationResult("rename", "Old", "New")
    assert deleted == FolderMutationResult("delete_empty", "New", None)
    assert managers[0].calls == [("rename", "Old", "New")]
    assert managers[1].calls == [("delete_empty", "New")]
    assert all(manager.closed for manager in managers)


def test_folder_mutation_requests_and_results_are_immutable():
    request = FolderCreateRequest("Receipts")
    result = FolderMutationResult("create", None, "Receipts")

    with pytest.raises(FrozenInstanceError):
        request.name = "Changed"
    with pytest.raises(FrozenInstanceError):
        result.destination = "Changed"
