from __future__ import annotations

from imapledger.mail_service import MessageDetail
from imapledger.mailbox import MailboxItem
from imapledger.message import MailMessage, MailSummary
from imapledger.terminal.reducer import reduce
from imapledger.terminal.state import MailPanel, PageState, WorkbenchState
from imapledger.terminal.viewports import Viewport


def test_viewport_move_page_and_end_navigation() -> None:
    viewport = Viewport(cursor=2, start=0, height=3, total=10)

    assert viewport.move(1) == Viewport(cursor=3, start=1, height=3, total=10)
    assert viewport.page(1) == Viewport(cursor=5, start=3, height=3, total=10)
    assert viewport.page(-1) == Viewport(cursor=0, start=0, height=3, total=10)
    assert viewport.first() == Viewport(cursor=0, start=0, height=3, total=10)
    assert viewport.last() == Viewport(cursor=9, start=7, height=3, total=10)


def test_viewport_ensure_visible_clamps_cursor_and_empty_results() -> None:
    assert Viewport(cursor=8, start=0, height=3, total=10).ensure_visible() == Viewport(
        cursor=8,
        start=6,
        height=3,
        total=10,
    )
    assert Viewport(cursor=1, start=7, height=3, total=10).ensure_visible() == Viewport(
        cursor=1,
        start=1,
        height=3,
        total=10,
    )
    assert Viewport(cursor=5, start=3, height=3, total=0).ensure_visible() == Viewport(
        cursor=0,
        start=0,
        height=3,
        total=0,
    )


def test_mail_local_navigation_and_detail_scroll_use_viewports() -> None:
    rows = tuple(
        MailSummary(uid, "sender", f"subject {uid}", "date", f"<{uid}>", None, frozenset()) for uid in range(1, 6)
    )
    state = WorkbenchState(
        mail_panel=MailPanel.MESSAGES,
        rows=rows,
        page=PageState(folder="INBOX", uidvalidity=42, offset=50, limit=20),
    )

    moved = reduce(state, "list.page-down", 3)
    end = reduce(moved.state, "list.page-down", 20)
    assert moved.state.message_index == 3
    assert end.state.message_index == 4
    assert end.state.page.offset == 50
    assert end.effects == ()

    message = MailMessage(1, "subject", "sender", (), "date", "one\ntwo\nthree")
    detail = MessageDetail("INBOX", 42, MailboxItem(1, message))
    detail_state = WorkbenchState(mail_panel=MailPanel.DETAIL, opened_detail=detail)
    scrolled = reduce(detail_state, "mail.detail.page-down", 3)
    bottom = reduce(scrolled.state, "mail.detail.bottom")
    top = reduce(bottom.state, "mail.detail.top")

    assert scrolled.state.detail_scroll == 3
    assert bottom.state.detail_scroll == len(message.body.splitlines()) + 1
    assert top.state.detail_scroll == 0
