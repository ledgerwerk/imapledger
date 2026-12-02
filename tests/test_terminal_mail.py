from imapledger.application.folders import FolderRenameRequest
from imapledger.mail_service import MessageDetail
from imapledger.mailbox import FolderInfo, MailboxItem
from imapledger.message import MailMessage, MailSummary
from imapledger.terminal.effects import EffectEvent
from imapledger.terminal.reducer import reduce, reduce_event
from imapledger.terminal.selectors import visible_messages
from imapledger.terminal.state import MailPanel, MessageRef, PageState, RequestToken, WorkbenchState


def _summary(uid: int) -> MailSummary:
    return MailSummary(uid, "sender@example.org", f"subject {uid}", "date", f"<{uid}>", None, frozenset())


def test_folder_cursor_movement_does_not_load_folder_or_body() -> None:
    state = WorkbenchState(
        connection_status="CONNECTED",
        folders=(
            FolderInfo("INBOX", ".", frozenset(), None, None),
            FolderInfo("Archive", ".", frozenset(), None, None),
        ),
    )

    moved = reduce(state, "list.next")
    opened = reduce(moved.state, "mail.open")

    assert moved.state.folder_index == 1
    assert moved.effects == ()
    assert opened.state.selected_folder == "Archive"
    assert opened.state.mail_panel is MailPanel.MESSAGES
    assert [effect.kind for effect in opened.effects] == ["mail.list_messages"]
    assert opened.effects[0].payload == ("Archive", 50, 0, "newest")


def test_pending_folder_mutation_blocks_conflicts_and_surfaces_stale_read_generation() -> None:
    from imapledger.application.folders import FolderCreateRequest

    state = WorkbenchState(connection_status="CONNECTED", folder_mutation_running=True, folder_generation=2)
    blocked = reduce(state, "mail.folder.create")
    assert not blocked.effects and "already running" in blocked.state.status
    event = EffectEvent("mail.create_folder", FolderCreateRequest("New"), RequestToken(0, folder_generation=1))
    result = reduce_event(state, event)
    assert not result.state.folder_mutation_running
    assert "completed" in result.state.status
    assert result.effects[0].kind == "mail.list_folders"


def test_pending_mutation_disables_folder_shortcut_and_session_change() -> None:
    from imapledger.terminal.actions import resolve_key

    state = WorkbenchState(connection_status="CONNECTED", folder_mutation_running=True)
    resolution = resolve_key("n", state)
    assert resolution is not None and not resolution.enabled
    assert "already running" in resolution.reason
    assert not reduce(state, "system.disconnect").effects
    assert not reduce(state, "global.quit").state.quitting


def test_message_cursor_is_local_and_open_captures_uid_identity() -> None:
    state = WorkbenchState(
        connection_status="CONNECTED",
        account_key="account-hash",
        mail_panel=MailPanel.MESSAGES,
        selected_folder="INBOX",
        page=PageState(folder="INBOX", uidvalidity=42),
        rows=(_summary(17), _summary(18)),
        opened_message=MessageRef("account-hash", "INBOX", 42, 17),
        evaluation_ref=MessageRef("account-hash", "INBOX", 42, 17),
    )

    moved = reduce(state, "list.next")
    opened = reduce(moved.state, "mail.open")

    assert moved.effects == ()
    assert moved.state.message_index == 1
    assert moved.state.opened_message.uid == 17
    assert moved.state.evaluation_ref.uid == 17
    assert opened.effects[0].kind == "mail.get_message"
    assert opened.effects[0].payload == MessageRef("account-hash", "INBOX", 42, 18)


def test_late_message_body_result_is_discarded_by_generation_and_identity() -> None:
    current = MessageRef("account-hash", "INBOX", 42, 18)
    stale = MessageRef("account-hash", "INBOX", 42, 17)
    state = WorkbenchState(opened_message=current, message_generation=2)
    event = EffectEvent(
        "mail.get_message",
        stale,
        RequestToken(session_generation=0, message_generation=1),
        result=object(),
    )

    assert reduce_event(state, event).state is state


def test_folder_delete_confirmation_binds_target_and_defaults_to_cancel() -> None:
    state = WorkbenchState(
        connection_status="CONNECTED",
        folders=(FolderInfo("Archive", ".", frozenset(), None, None),),
    )
    requested = reduce(state, "mail.folder.delete")
    cancelled = reduce(requested.state, "confirm.no")
    requested_again = reduce(state, "mail.folder.delete")
    confirmed = reduce(requested_again.state, "confirm.yes")

    assert requested.effects == ()
    assert cancelled.effects == ()
    assert confirmed.effects[0].kind == "mail.delete_folder"
    assert confirmed.effects[0].payload.name == "Archive"


def test_inbox_cannot_be_renamed_or_deleted() -> None:
    state = WorkbenchState(
        connection_status="CONNECTED",
        folders=(FolderInfo("INBOX", ".", frozenset(), None, None),),
    )

    assert "INBOX cannot be renamed" in reduce(state, "mail.folder.rename").state.status
    assert "INBOX cannot be deleted" in reduce(state, "mail.folder.delete").state.status


def test_local_filter_changes_visible_selection_without_network_effects() -> None:
    state = WorkbenchState(
        connection_status="CONNECTED",
        account_key="account-hash",
        mail_panel=MailPanel.MESSAGES,
        selected_folder="INBOX",
        page=PageState(folder="INBOX", uidvalidity=42),
        rows=(_summary(17), _summary(18)),
    )

    editing = reduce(state, "mail.filter")
    filtered = reduce(editing.state, "editor.submit", "subject 18")
    opened = reduce(filtered.state, "mail.open")

    assert editing.state.mode.value == "edit"
    assert filtered.effects == ()
    assert filtered.state.message_filter == "subject 18"
    assert [row.uid for row in visible_messages(filtered.state)] == [18]
    assert filtered.state.highlighted_message.uid == 18
    assert opened.effects[0].payload.uid == 18


def test_detail_tabs_and_scrolling_are_local_state_only() -> None:
    message = MailMessage(uid=17, subject="subject", sender="sender", recipients=(), date="date", body="line 1\nline 2")
    detail = MessageDetail("INBOX", 42, MailboxItem(17, message))
    state = WorkbenchState(mail_panel=MailPanel.DETAIL, opened_detail=detail)

    tab = reduce(state, "mail.detail.images")
    scrolled = reduce(tab.state, "mail.detail.scroll-down")
    bottom = reduce(scrolled.state, "mail.detail.bottom")

    assert tab.state.detail_view == "images"
    assert tab.effects == scrolled.effects == bottom.effects == ()
    assert scrolled.state.detail_scroll == 1
    assert bottom.state.detail_scroll > scrolled.state.detail_scroll


def test_page_viewport_navigation_does_not_change_server_page() -> None:
    state = WorkbenchState(
        mail_panel=MailPanel.MESSAGES,
        rows=tuple(_summary(uid) for uid in range(20)),
        page=PageState(folder="INBOX", uidvalidity=42, offset=50, limit=50, has_next=True),
    )

    moved = reduce(state, "list.page-down", 7)

    assert moved.state.message_index == 7
    assert moved.state.page.offset == 50
    assert moved.effects == ()


def test_folder_counts_do_not_delay_folder_catalog_or_selected_page() -> None:
    state = WorkbenchState(
        connection_status="CONNECTED",
        selected_folder="INBOX",
        page=PageState(folder="INBOX", limit=25),
        folder_generation=1,
    )
    event = EffectEvent(
        "mail.list_folders",
        None,
        RequestToken(session_generation=0, folder_generation=1),
        result=(FolderInfo("INBOX", ".", frozenset(), None, None),),
    )

    transition = reduce_event(state, event)

    assert transition.state.folders[0].name == "INBOX"
    assert [effect.kind for effect in transition.effects] == ["mail.folder_counts", "mail.list_messages"]
    assert transition.effects[1].payload == ("INBOX", 25, 0, "newest")


def test_renaming_inactive_folder_preserves_open_message_detail() -> None:
    detail = object()
    state = WorkbenchState(
        connection_status="CONNECTED",
        selected_folder="INBOX",
        opened_detail=detail,
        folder_generation=1,
    )
    event = EffectEvent(
        "mail.rename_folder",
        FolderRenameRequest("Archive", "Old Archive"),
        RequestToken(session_generation=0, folder_generation=1),
    )

    transition = reduce_event(state, event)

    assert transition.state.selected_folder == "INBOX"
    assert transition.state.opened_detail is detail
    assert transition.state.folder_generation == 2
