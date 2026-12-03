from __future__ import annotations

import asyncio
from dataclasses import replace
from pathlib import Path

from prompt_toolkit.input import create_pipe_input
from prompt_toolkit.output import DummyOutput

from imapledger.application.folders import FolderCreateRequest, FolderRenameRequest
from imapledger.application.session import AppSession
from imapledger.mailbox import FolderInfo
from imapledger.terminal.actions import action_for_key, resolve_key
from imapledger.terminal.app import TerminalRuntime
from imapledger.terminal.folder_form import (
    FolderCreateOverlay,
    FolderRenameOverlay,
    folder_form_prefix,
    folder_form_request,
    folder_form_suffix,
)
from imapledger.terminal.reducer import reduce
from imapledger.terminal.state import UiMode, WorkbenchState


def _folder(
    name: str,
    delimiter: str | None = ".",
    flags: frozenset[bytes] = frozenset(),
) -> FolderInfo:
    return FolderInfo(name, delimiter, flags, None, None)


def test_create_form_uses_selected_supported_parent_and_previews_full_path() -> None:
    state = WorkbenchState(
        connection_status="CONNECTED",
        folder_index=0,
        folders=(_folder("INBOX"), _folder("Archive", None)),
    )

    opened = reduce(state, "mail.folder.create")
    assert opened.state.mode is UiMode.FORM
    assert isinstance(opened.state.overlay, FolderCreateOverlay)
    assert [choice.name for choice in opened.state.overlay.parents] == [None, "INBOX", "Archive"]
    assert opened.state.overlay.draft.parent_index == 1
    assert not opened.state.overlay.parents[2].supports_children

    named = reduce(opened.state, "folder-form.name-changed", "Receipts")
    request = folder_form_request(named.state.overlay)
    assert request == FolderCreateRequest("INBOX.Receipts")
    assert "INBOX.Receipts" in "".join(text for _, text in folder_form_suffix(named.state.overlay, width=80))

    parent_field = reduce(named.state, action_for_key("s-tab", named.state).id)
    assert parent_field.state.overlay.draft.field_index == 0
    changed_parent = reduce(parent_field.state, action_for_key("l", parent_field.state).id)
    assert changed_parent.state.overlay.draft.parent_index == 2
    assert "child folders unsupported" in "".join(
        text for _, text in folder_form_prefix(changed_parent.state.overlay)
    )


def test_create_form_keeps_top_level_available_and_blocks_unsupported_nesting() -> None:
    state = WorkbenchState(
        connection_status="CONNECTED",
        folder_index=0,
        folders=(_folder("Archive", None),),
    )
    opened = reduce(state, "mail.folder.create")
    overlay = replace(
        opened.state.overlay,
        draft=replace(opened.state.overlay.draft, parent_index=1, leaf="Receipts"),
    )
    invalid = replace(opened.state, overlay=overlay)

    resolution = resolve_key("enter", invalid)
    assert resolution is not None and not resolution.enabled
    assert "does not support child folders" in resolution.reason
    assert not reduce(invalid, "folder-form.submit").effects

    top_level = replace(overlay, draft=replace(overlay.draft, parent_index=0))
    assert folder_form_request(top_level) == FolderCreateRequest("Receipts")


def test_rename_form_previews_leaf_and_discloses_subtree_and_special_use() -> None:
    state = WorkbenchState(
        connection_status="CONNECTED",
        folder_index=1,
        folders=(
            _folder("INBOX"),
            _folder("INBOX.Junk", flags=frozenset({b"\\Junk"})),
            _folder("INBOX.Junk.Archive"),
        ),
    )

    opened = reduce(state, "mail.folder.rename")
    assert isinstance(opened.state.overlay, FolderRenameOverlay)
    assert opened.state.overlay.draft.source == "INBOX.Junk"
    assert opened.state.overlay.draft.parent == "INBOX"
    assert opened.state.overlay.draft.new_leaf == "Junk"
    assert opened.state.overlay.has_children
    assert opened.state.overlay.special_use == ("JUNK",)

    named = reduce(opened.state, "folder-form.name-changed", "Bills")
    request = folder_form_request(named.state.overlay)
    assert request == FolderRenameRequest("INBOX.Junk", "INBOX.Bills")
    rendered = "".join(text for _, text in folder_form_suffix(named.state.overlay, width=100))
    assert "server-side subtree" in rendered
    assert "Special-use folder: JUNK" in rendered


def test_folder_form_keys_do_not_capture_text_in_the_name_field() -> None:
    state = WorkbenchState(
        connection_status="CONNECTED",
        folders=(_folder("INBOX"),),
    )
    opened = reduce(state, "mail.folder.create")

    assert action_for_key("l", opened.state) is None
    assert action_for_key("j", opened.state) is None
    assert action_for_key("enter", opened.state).id == "folder-form.submit"
    assert action_for_key("escape", opened.state).id == "folder-form.cancel"



def test_terminal_create_form_types_leaf_and_submits_full_path(tmp_path: Path) -> None:
    session = AppSession(tmp_path / "missing-config.toml")
    session.load_local()
    with create_pipe_input() as pipe_input:
        runtime = TerminalRuntime(session, input=pipe_input, output=DummyOutput())
        runtime.state = replace(
            runtime.state,
            connection_status="CONNECTED",
            folders=(_folder("INBOX"),),
        )
        effects = []
        def record_effects(pending):
            effects.extend(pending)
            runtime.state = replace(runtime.state, folder_mutation_running=False)

        runtime._start_effects = record_effects
        pipe_input.send_text("nBills" + chr(10) + "q")
        asyncio.run(runtime.run_async())
        runtime.close()

    assert effects[0].kind == "mail.create_folder"
    assert effects[0].payload == FolderCreateRequest("INBOX.Bills")
    assert runtime.state.quitting
