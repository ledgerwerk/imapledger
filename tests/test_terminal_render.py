from types import SimpleNamespace

from prompt_toolkit.utils import get_cwidth

from imapledger.mail_service import MessageDetail
from imapledger.mailbox import FolderInfo, MailboxItem
from imapledger.message import MailMessage, MailSummary
from imapledger.terminal.components.detail_view import detail_rows
from imapledger.terminal.components.footer import footer_fragments
from imapledger.terminal.components.help import help_fragments
from imapledger.terminal.components.list_view import folder_rows, message_rows
from imapledger.terminal.render import workspace_header
from imapledger.terminal.sanitize import terminal_safe, truncate_display_width
from imapledger.terminal.state import MailPanel, WorkbenchState, Workspace


def test_terminal_safe_removes_ansi_strings_and_controls() -> None:
    text = "one\r\ntwo\r\x1b[31mred\x1b[0m\x1b]0;title\x07\x1bPdata\x1b\\\x00\x9b32mgreen"

    assert terminal_safe(text) == "one\ntwo\nredgreen"


def test_unterminated_osc_payload_is_removed() -> None:
    assert terminal_safe("safe\x1b]title and payload") == "safe"


def test_truncation_uses_display_cells() -> None:
    truncated = truncate_display_width("界界界", 4)

    assert truncated == "界…"
    assert sum(max(get_cwidth(char), 0) for char in truncated) <= 4


def test_folder_rendering_sanitizes_untrusted_folder_names() -> None:
    state = WorkbenchState(folders=(FolderInfo("INBOX\x1b[2J", ".", frozenset(), 3, 1),))

    fragments = folder_rows(state, width=30, focused=True)
    rendered = "".join(text for _, text in fragments)

    assert "\x1b" not in rendered
    assert "INBOX" in rendered


def test_single_line_mail_fields_cannot_inject_rows() -> None:
    folder = FolderInfo("INBOX\nINJECTED", ".", frozenset(), 3, 1)
    summary = MailSummary(7, "sender\nforged", "subject\nforged", "date", "<7>", None, frozenset())
    folder_state = WorkbenchState(folders=(folder,))
    message_state = WorkbenchState(mail_panel=MailPanel.MESSAGES, rows=(summary,))

    folder_text = "".join(text for _, text in folder_rows(folder_state, width=30, focused=True))
    message_text = "".join(text for _, text in message_rows(message_state, width=40, focused=True))

    assert "INBOX INJECTED" in folder_text
    assert "sender forged" in message_text
    assert "subject forged" in message_text
    assert "\nINJECTED" not in folder_text
    assert "\nforged" not in message_text


def test_detail_body_is_terminal_safe_and_header_collapses_narrowly() -> None:
    message = MailMessage(
        uid=7,
        subject="unsafe\x1b[2J subject",
        sender="sender",
        recipients=(),
        date="date",
        body="body\x1b]0;title\x07\nsecond line",
    )
    detail = MessageDetail("INBOX", 42, MailboxItem(7, message))
    state = WorkbenchState(opened_detail=detail)

    rendered = "".join(text for _, text in detail_rows(state, width=60))
    header = "".join(text for _, text in workspace_header(state, width=40))

    assert "\x1b" not in rendered
    assert "second line" in rendered
    assert "[2J" not in rendered
    assert "[1 Mail]" not in header
    assert len(header) <= 40


def test_footer_shortcuts_are_derived_from_action_registry() -> None:
    state = WorkbenchState()

    fragments = footer_fragments(state, width=120)
    rendered = "".join(text for _, text in fragments)

    assert "Open or inspect" in rendered
    assert "Help" in rendered
    assert ", h Help" in rendered


def test_help_explains_explicit_analysis_and_destructive_confirmation() -> None:

    rendered = "".join(text for _, text in help_fragments(WorkbenchState()))

    assert "e explains the current result without re-evaluation" in rendered
    assert "DELETE requires d authorization followed by y confirmation" in rendered
    assert "I prompts before fetching remote images" in rendered
    assert "informational only" in rendered


def test_mail_header_keeps_connection_state_visible() -> None:
    disconnected = WorkbenchState(connection_status="NO_CONFIG")
    narrow = "".join(text for _, text in workspace_header(disconnected, width=50))
    wide = "".join(text for _, text in workspace_header(disconnected, width=100))
    vault = WorkbenchState(
        connection_status="DISCONNECTED",
        system_info=SimpleNamespace(auth_source="vault"),
    )
    vault_header = "".join(text for _, text in workspace_header(vault, width=100))

    assert "NO CONFIG" in narrow
    assert "5/e setup" in wide
    assert "vault locked" in vault_header and "s connect" in vault_header


def test_rules_footer_hints_follow_the_focused_panel() -> None:
    state = WorkbenchState(workspace=Workspace.RULES, rules_panel="detail")
    rendered = "".join(text for _, text in footer_fragments(state, width=120))

    assert "Scroll detail down" in rendered
    assert "Next rule item" not in rendered
