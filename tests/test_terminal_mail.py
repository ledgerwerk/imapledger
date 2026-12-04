from dataclasses import replace

from postlatch.application.folders import FolderCreateRequest, FolderDeleteRequest, FolderRenameRequest
from postlatch.mail_service import MessageDetail, MessagePage
from postlatch.mailbox import FolderInfo, MailboxItem, MessageSort
from postlatch.message import MailMessage, MailSummary
from postlatch.terminal.effects import EffectEvent
from postlatch.terminal.reducer import reduce, reduce_event
from postlatch.terminal.selectors import visible_messages
from postlatch.terminal.state import (
    MailPanel,
    MessageRef,
    MessageSection,
    PageState,
    RequestToken,
    WorkbenchState,
    Workspace,
)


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


def test_server_search_uses_paged_summary_effect_and_preserves_search_for_next_page() -> None:
    state = WorkbenchState(
        connection_status="CONNECTED",
        selected_folder="INBOX",
        page=PageState(folder="INBOX", uidvalidity=42, total=3, has_next=True),
        mail_panel=MailPanel.MESSAGES,
        rows=(_summary(3),),
        message_filter="old filter",
    )

    opened = reduce(state, "mail.search")
    assert opened.state.mode.value == "edit"
    assert opened.state.overlay.kind == "mail.search"
    submitted = reduce(opened.state, "editor.submit", " invoice ")

    assert submitted.effects[0].kind == "mail.list_messages"
    assert submitted.effects[0].payload == ("INBOX", 50, 0, "newest", "invoice")
    assert submitted.state.server_search_query == "invoice"
    assert submitted.state.message_filter == ""
    assert submitted.state.page.total == 0

    loaded_page = replace(
        submitted.state,
        page=PageState(folder="INBOX", uidvalidity=42, total=120, has_next=True),
        rows=(_summary(3),),
    )
    next_page = reduce(loaded_page, "mail.page.next")
    assert next_page.effects[0].payload == ("INBOX", 50, 50, "newest", "invoice")

    filter_editor = reduce(loaded_page, "mail.filter")
    filtered = reduce(filter_editor.state, "editor.submit", "subject 3")
    assert filtered.effects == ()
    assert filtered.state.server_search_query == "invoice"
    assert filtered.state.message_filter == "subject 3"


def test_pending_folder_mutation_blocks_conflicts_and_surfaces_stale_read_generation() -> None:
    from postlatch.application.folders import FolderCreateRequest

    state = WorkbenchState(connection_status="CONNECTED", folder_mutation_running=True, folder_generation=2)
    blocked = reduce(state, "mail.folder.create")
    assert not blocked.effects and "already running" in blocked.state.status
    event = EffectEvent("mail.create_folder", FolderCreateRequest("New"), RequestToken(0, folder_generation=1))
    result = reduce_event(state, event)
    assert not result.state.folder_mutation_running
    assert "completed" in result.state.status
    assert result.effects[0].kind == "mail.list_folders"


def test_pending_mutation_disables_folder_shortcut_and_session_change() -> None:
    from postlatch.terminal.actions import resolve_key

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


def test_detail_sections_expand_progressively_without_side_effects() -> None:
    from postlatch.terminal.components.detail_view import detail_rows

    message = MailMessage(uid=17, subject="subject", sender="sender", recipients=(), date="date", body="line 1\nline 2")
    detail = MessageDetail("INBOX", 42, MailboxItem(17, message))
    state = WorkbenchState(mail_panel=MailPanel.DETAIL, opened_detail=detail)
    initial_text = "".join(text for _, text in detail_rows(state, width=80))

    decision = reduce(state, "mail.detail.decision")
    decision_text = "".join(text for _, text in detail_rows(decision.state, width=80))
    collapsed = reduce(decision.state, "mail.detail.toggle")
    images = reduce(state, "mail.detail.images")
    mime = reduce(state, "mail.detail.mime")

    assert state.expanded_detail_sections == frozenset({MessageSection.BODY})
    assert "▾ Body" in initial_text and "▸ Decision" in initial_text
    assert decision.state.detail_view is MessageSection.DECISION
    assert MessageSection.BODY in decision.state.expanded_detail_sections
    assert MessageSection.DECISION in decision.state.expanded_detail_sections
    assert "No rule evaluation yet. Press c to evaluate explicitly." in decision_text
    assert collapsed.state.expanded_detail_sections == frozenset({MessageSection.BODY})
    assert images.state.detail_view is MessageSection.IMAGES
    assert MessageSection.IMAGES in images.state.expanded_detail_sections
    assert mime.state.detail_view is MessageSection.MIME
    assert decision.effects == collapsed.effects == images.effects == mime.effects == ()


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


def test_create_refreshes_folder_catalog_without_clearing_open_message() -> None:
    ref = MessageRef("account", "INBOX", 9, 17)
    detail = object()
    evaluation = object()
    image_report = object()
    state = WorkbenchState(
        connection_status="CONNECTED",
        selected_folder="INBOX",
        page=PageState(folder="INBOX", uidvalidity=9),
        rows=(_summary(17),),
        opened_message=ref,
        opened_detail=detail,
        evaluation_ref=ref,
        evaluation=evaluation,
        image_report=image_report,
        folder_generation=1,
        folder_mutation_running=True,
    )
    transition = reduce_event(
        state,
        EffectEvent(
            "mail.create_folder",
            FolderCreateRequest("INBOX.Receipts"),
            RequestToken(session_generation=0, folder_generation=1),
            result=object(),
        ),
    )

    assert transition.state.folder_mutation_running is False
    assert transition.state.folder_generation == 2
    assert transition.state.selected_folder == "INBOX"
    assert transition.state.opened_detail is detail
    assert transition.state.evaluation is evaluation
    assert transition.state.image_report is image_report
    assert [effect.kind for effect in transition.effects] == ["mail.list_folders"]

    refreshed = reduce_event(
        transition.state,
        EffectEvent(
            "mail.list_folders",
            None,
            transition.effects[0].token,
            result=(
                FolderInfo("INBOX", ".", frozenset(), None, None),
                FolderInfo("INBOX.Receipts", ".", frozenset(), None, None),
            ),
        ),
    )
    assert refreshed.state.opened_detail is detail
    assert refreshed.effects[-1].kind == "mail.list_messages"
    assert refreshed.effects[-1].payload == ("INBOX", 50, 0, "newest")


def test_active_rename_clears_stale_state_and_loads_new_folder_page_after_refresh() -> None:
    ref = MessageRef("account", "INBOX.Junk", 9, 17)
    state = WorkbenchState(
        connection_status="CONNECTED",
        folders=(
            FolderInfo("INBOX", ".", frozenset(), None, None),
            FolderInfo("INBOX.Junk", ".", frozenset(), None, None),
        ),
        folder_index=1,
        selected_folder="INBOX.Junk",
        page=PageState(
            folder="INBOX.Junk",
            uidvalidity=9,
            offset=50,
            limit=25,
            total=100,
            has_previous=True,
            has_next=True,
        ),
        rows=(_summary(17),),
        highlighted_message=ref,
        opened_message=ref,
        opened_detail=object(),
        detail_view="headers",
        detail_scroll=8,
        evaluation_ref=ref,
        evaluation=object(),
        evaluation_origins=(("rule", "recipe"),),
        evaluation_running=True,
        evaluation_read_only=True,
        image_report=object(),
        remote_image_report=object(),
        images_loaded=2,
        image_running=True,
        folder_generation=3,
        message_generation=4,
        evaluation_generation=5,
        image_generation=6,
        folder_mutation_running=True,
    )
    transition = reduce_event(
        state,
        EffectEvent(
            "mail.rename_folder",
            FolderRenameRequest("INBOX.Junk", "INBOX.Bills"),
            RequestToken(session_generation=0, folder_generation=3),
            result=object(),
        ),
    )

    assert transition.state.selected_folder == "INBOX.Bills"
    assert transition.state.page.folder == "INBOX.Bills"
    assert transition.state.page.offset == 0
    assert transition.state.rows == ()
    assert transition.state.highlighted_message is None
    assert transition.state.opened_message is None
    assert transition.state.opened_detail is None
    assert transition.state.detail_view == "body"
    assert transition.state.detail_scroll == 0
    assert transition.state.evaluation is None
    assert transition.state.evaluation_origins == ()
    assert not transition.state.evaluation_running
    assert not transition.state.evaluation_read_only
    assert transition.state.image_report is None
    assert transition.state.remote_image_report is None
    assert transition.state.images_loaded is None
    assert not transition.state.image_running
    assert transition.state.message_generation == 5
    assert transition.state.evaluation_generation == 6
    assert transition.state.image_generation == 7

    refreshed = reduce_event(
        transition.state,
        EffectEvent(
            "mail.list_folders",
            None,
            transition.effects[0].token,
            result=(
                FolderInfo("INBOX", ".", frozenset(), None, None),
                FolderInfo("INBOX.Bills", ".", frozenset(), None, None),
            ),
        ),
    )
    assert refreshed.state.selected_folder == "INBOX.Bills"
    assert refreshed.effects[-1].kind == "mail.list_messages"
    assert refreshed.effects[-1].payload == ("INBOX.Bills", 25, 0, "newest")


def test_active_delete_selects_nearby_folder_and_clears_stale_state() -> None:
    ref = MessageRef("account", "Archive", 9, 17)
    state = WorkbenchState(
        connection_status="CONNECTED",
        folders=(
            FolderInfo("INBOX", ".", frozenset(), None, None),
            FolderInfo("Archive", ".", frozenset(), None, None),
            FolderInfo("Sent", ".", frozenset(), None, None),
        ),
        folder_index=1,
        selected_folder="Archive",
        page=PageState(folder="Archive", uidvalidity=9, offset=20, limit=10, total=30),
        rows=(_summary(17),),
        highlighted_message=ref,
        opened_message=ref,
        opened_detail=object(),
        evaluation=object(),
        image_report=object(),
        folder_generation=2,
        folder_mutation_running=True,
    )
    transition = reduce_event(
        state,
        EffectEvent(
            "mail.delete_folder",
            FolderDeleteRequest("Archive"),
            RequestToken(session_generation=0, folder_generation=2),
            result=object(),
        ),
    )

    assert transition.state.selected_folder == "INBOX"
    assert transition.state.folder_index == 0
    assert transition.state.page.folder == "INBOX"
    assert transition.state.page.offset == 0
    assert transition.state.rows == ()
    assert transition.state.highlighted_message is None
    assert transition.state.opened_message is None
    assert transition.state.opened_detail is None
    assert transition.state.evaluation is None
    assert transition.state.image_report is None

    refreshed = reduce_event(
        transition.state,
        EffectEvent(
            "mail.list_folders",
            None,
            transition.effects[0].token,
            result=(
                FolderInfo("INBOX", ".", frozenset(), None, None),
                FolderInfo("Sent", ".", frozenset(), None, None),
            ),
        ),
    )
    assert refreshed.state.selected_folder == "INBOX"
    assert refreshed.effects[-1].kind == "mail.list_messages"
    assert refreshed.effects[-1].payload == ("INBOX", 10, 0, "newest")


def test_folder_mutation_errors_keep_catalog_and_hide_backend_payload() -> None:
    folders = (FolderInfo("INBOX", ".", frozenset(), None, None), FolderInfo("Archive", ".", frozenset(), None, None))
    state = WorkbenchState(
        connection_status="CONNECTED",
        folders=folders,
        selected_folder="INBOX",
        folder_generation=3,
        folder_mutation_running=True,
    )
    for error_type in ("UnsafeMailboxOperation", "RuntimeError"):
        failed = reduce_event(
            state,
            EffectEvent(
                "mail.delete_folder",
                FolderDeleteRequest("Archive"),
                RequestToken(session_generation=0, folder_generation=3),
                error_type=error_type,
            ),
        )
        assert failed.state.folders is folders
        assert failed.state.selected_folder == "INBOX"
        assert not failed.state.folder_mutation_running
        assert error_type in failed.state.status
        assert "RAW_SERVER_DATA" not in failed.state.status
        assert failed.effects == ()


def test_message_page_refresh_preserves_status_and_updates_page_in_jobs_workspace() -> None:
    page = MessagePage(
        "INBOX",
        42,
        50,
        25,
        MessageSort.NEWEST,
        101,
        (_summary(22), _summary(23)),
        True,
        True,
    )
    status = "Applied MOVE to INBOX UID 42."
    state = WorkbenchState(
        workspace=Workspace.JOBS,
        connection_status="CONNECTED",
        account_key="account-hash",
        selected_folder="INBOX",
        page=PageState(folder="INBOX", uidvalidity=42, offset=0, limit=25),
        rows=(_summary(17),),
        status=status,
        folder_generation=3,
    )
    event = EffectEvent(
        "mail.refresh_messages",
        ("INBOX", 25, 50, "newest"),
        RequestToken(session_generation=0, folder_generation=3),
        result=page,
    )

    refreshed = reduce_event(state, event)

    assert refreshed.state.page == PageState(
        folder="INBOX",
        uidvalidity=42,
        offset=50,
        limit=25,
        sort="newest",
        total=101,
        has_previous=True,
        has_next=True,
    )
    assert refreshed.state.rows == page.items
    assert refreshed.state.message_index == 0
    assert refreshed.state.highlighted_message == MessageRef("account-hash", "INBOX", 42, 22)
    assert refreshed.state.status == status
    assert refreshed.state.workspace is Workspace.JOBS


def test_list_and_silent_message_refreshes_share_stale_generation_protection() -> None:
    state = WorkbenchState(selected_folder="INBOX", folder_generation=4)
    page = MessagePage("INBOX", 42, 0, 50, MessageSort.NEWEST, 1, (_summary(1),), False, False)

    for kind in ("mail.list_messages", "mail.refresh_messages"):
        event = EffectEvent(
            kind,
            ("INBOX", 50, 0, "newest"),
            RequestToken(session_generation=0, folder_generation=3),
            result=page,
        )
        assert reduce_event(state, event).state is state


def test_normal_message_page_load_still_sets_user_facing_status() -> None:
    page = MessagePage("INBOX", 42, 50, 25, MessageSort.NEWEST, 101, (_summary(22),), True, True)
    state = WorkbenchState(selected_folder="INBOX", folder_generation=3)
    event = EffectEvent(
        "mail.list_messages",
        ("INBOX", 25, 50, "newest"),
        RequestToken(session_generation=0, folder_generation=3),
        result=page,
    )

    loaded = reduce_event(state, event)

    assert loaded.state.status == "INBOX: 1 messages loaded, page 3."
