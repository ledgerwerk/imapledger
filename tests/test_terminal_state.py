from imapledger.mailbox import FolderInfo
from imapledger.terminal.reducer import reduce
from imapledger.terminal.state import UiMode, WorkbenchState, Workspace


def test_workspace_actions_update_state_without_effects() -> None:
    result = reduce(WorkbenchState(), "workspace.rules")

    assert result.state.workspace is Workspace.RULES
    assert result.state.mode is UiMode.NORMAL
    assert result.effects == ()


def test_navigation_updates_selection_without_effects() -> None:
    state = WorkbenchState(
        folders=(
            FolderInfo("INBOX", ".", frozenset(), None, None),
            FolderInfo("Archive", ".", frozenset(), None, None),
        )
    )

    result = reduce(state, "list.next")

    assert result.state.folder_index == 1
    assert result.effects == ()


def test_escape_closes_transient_mode() -> None:
    state = WorkbenchState(mode=UiMode.CONFIRM)

    result = reduce(state, "global.close")

    assert result.state.mode is UiMode.NORMAL
    assert result.state.overlay is None
