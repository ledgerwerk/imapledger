from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from ..config import Settings
from ..mailbox import FolderManager


@dataclass(frozen=True, slots=True)
class FolderCreateRequest:
    name: str


@dataclass(frozen=True, slots=True)
class FolderRenameRequest:
    source: str
    destination: str


@dataclass(frozen=True, slots=True)
class FolderDeleteRequest:
    name: str


@dataclass(frozen=True, slots=True)
class FolderMutationResult:
    operation: str
    source: str | None
    destination: str | None


class FolderManagementOperation:
    """Perform account-wide folder mutations through the mailbox boundary."""

    def __init__(
        self,
        settings: Settings,
        *,
        manager_factory: Callable[..., FolderManager] = FolderManager,
    ) -> None:
        self._settings = settings
        self._manager_factory = manager_factory

    def create(self, request: FolderCreateRequest, *, password: str) -> FolderMutationResult:
        with self._manager(password) as manager:
            manager.create_folder(request.name)
        return FolderMutationResult(operation="create", source=None, destination=request.name)

    def rename(self, request: FolderRenameRequest, *, password: str) -> FolderMutationResult:
        with self._manager(password) as manager:
            manager.rename_folder(request.source, request.destination)
        return FolderMutationResult(operation="rename", source=request.source, destination=request.destination)

    def delete_empty(self, request: FolderDeleteRequest, *, password: str) -> FolderMutationResult:
        with self._manager(password) as manager:
            manager.delete_empty_folder(request.name)
        return FolderMutationResult(operation="delete_empty", source=request.name, destination=None)

    def _manager(self, password: str) -> FolderManager:
        return self._manager_factory(
            host=self._settings.imap.host,
            port=self._settings.imap.port,
            username=self._settings.imap.username,
            password=password,
        )
