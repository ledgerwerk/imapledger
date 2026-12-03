from dataclasses import replace
from types import SimpleNamespace

from prompt_toolkit.utils import get_cwidth

from imapledger.mail_service import MessageDetail
from imapledger.mailbox import FolderInfo, MailboxItem
from imapledger.message import MailMessage, MailSummary
from imapledger.terminal.components.detail_view import detail_rows
from imapledger.terminal.components.footer import footer_fragments
from imapledger.terminal.components.help import help_fragments
from imapledger.terminal.components.jobs_view import _live_row
from imapledger.terminal.components.list_view import folder_rows, message_rows
from imapledger.terminal.components.rule_run_form import rule_run_form_fragments
from imapledger.terminal.render import workspace_header
from imapledger.terminal.rule_run_form import RuleRunDraft, RuleRunOverlay
from imapledger.terminal.sanitize import terminal_safe, truncate_display_width
from imapledger.terminal.state import MailPanel, UiMode, WorkbenchState, Workspace
from imapledger.terminal.theme import build_style, color_enabled_from_environment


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


def test_rule_run_form_renders_multiselect_and_disabled_preview_option() -> None:
    overlay = RuleRunOverlay(
        RuleRunDraft(folders=("INBOX",)),
        ("INBOX", "Archive\nInjected"),
        ("rule-a",),
    )
    rendered = "".join(text for _, text in rule_run_form_fragments(overlay, width=80))
    assert "RULE RUN" in rendered
    assert "1 selected · INBOX" in rendered
    assert "Retry errors disabled in Preview" in rendered
    assert "j/k field" in rendered

    form_footer = "".join(
        text for _, text in footer_fragments(WorkbenchState(mode=UiMode.FORM, overlay=overlay), width=250)
    )
    assert "h, left Previous value" in form_footer
    assert "enter Open source folders" in form_footer
    assert "Help" not in form_footer

    picker = replace(overlay, draft=overlay.draft.toggle_folder_picker())
    picker_rendered = "".join(text for _, text in rule_run_form_fragments(picker, width=80))
    assert "[x] INBOX" in picker_rendered
    assert "Archive Injected" in picker_rendered
    assert "\nInjected" not in picker_rendered
    assert "Space toggle" in picker_rendered

    many_folders = replace(
        picker,
        available_folders=tuple(f"Folder {index}" for index in range(20)),
        draft=replace(picker.draft, folder_index=15),
    )
    sliced_picker = "".join(text for _, text in rule_run_form_fragments(many_folders, width=80, height=10))
    assert "> [ ] Folder 15" in sliced_picker
    assert "folders above" in sliced_picker
    assert "Folder 0" not in sliced_picker

    empty = replace(overlay, draft=replace(overlay.draft, folders=(), field_index=6))
    empty_rendered = "".join(text for _, text in rule_run_form_fragments(empty, width=80))
    assert "Disabled · select source folders" in empty_rendered


def test_theme_has_semantic_color_and_readable_monochrome_styles() -> None:
    color_style = build_style()
    assert color_style.get_attrs_for_style_str("class:connection.connected").color == "ansigreen"
    assert color_style.get_attrs_for_style_str("class:connection.connected").bold

    monochrome = build_style(color=False)
    style_names = {name for name, _ in monochrome.style_rules}
    assert {"header.brand", "workspace.active", "connection.connected", "panel.separator", "footer.key"} <= style_names
    assert monochrome.get_attrs_for_style_str("class:header.brand").underline
    assert monochrome.get_attrs_for_style_str("class:list.selected").reverse
    assert not monochrome.get_attrs_for_style_str("class:header.brand").color
    assert color_enabled_from_environment({})
    assert not color_enabled_from_environment({"NO_COLOR": "1"})
    assert color_enabled_from_environment({"NO_COLOR": ""})

    fragments = (*help_fragments(WorkbenchState()), *footer_fragments(WorkbenchState(), width=120))
    assert all(not monochrome.get_attrs_for_style_str(style).color for style, _ in fragments)
    rendered = "".join(text for _, text in fragments)
    assert "Safety" in rendered
    assert "Open or inspect" in rendered
    assert "DELETE requires d authorization" in rendered


def test_message_job_and_footer_fragments_use_semantic_status_classes() -> None:
    unread = MailSummary(1, "sender", "subject", "date", "<1>", None, frozenset())
    seen = replace(unread, uid=2, flags=frozenset({b"\\Seen"}))
    state = WorkbenchState(mail_panel=MailPanel.MESSAGES, rows=(unread, seen))
    message_styles = [style for style, _ in message_rows(state, width=80, focused=True)]
    assert any("class:list.selected" in style and "class:list.unread" in style for style in message_styles)
    assert any("class:list.read" in style for style in message_styles)

    preview_row = SimpleNamespace(
        source_folder="INBOX",
        uid=3,
        outcome="would_move",
        rule_id="rule",
        method="Matcher",
        provenance="matcher",
        action="MOVE",
        destination="Archive",
        applied=False,
        confirmed=False,
        error_code=None,
    )
    preview_style, _ = _live_row(preview_row, 120)
    assert "class:job.preview" in preview_style
    assert "class:outcome.would-move" in preview_style

    applied_error = SimpleNamespace(
        **(vars(preview_row) | {"outcome": "error", "applied": True, "error_code": "TimeoutError"})
    )
    error_style, _ = _live_row(applied_error, 120)
    assert "class:job.apply" in error_style
    assert "class:outcome.error" in error_style

    footer_styles = {style for style, _ in footer_fragments(WorkbenchState(), width=120)}
    assert {"class:footer.key", "class:footer.label"} <= footer_styles


def test_header_and_panel_titles_use_semantic_focus_and_connection_classes() -> None:
    connected = WorkbenchState(connection_status="CONNECTED")
    header = workspace_header(connected, width=120)
    assert ("class:header.brand", " imapledger") in header
    assert any(style == "class:workspace.active" and "1 Mail" in text for style, text in header)
    assert any(style == "class:connection.connected" and "CONNECTED" in text for style, text in header)

    error_header = workspace_header(WorkbenchState(connection_status="CONFIG_ERROR"), width=120)
    assert any(style == "class:connection.error" for style, _ in error_header)

    assert folder_rows(connected, width=40, focused=True)[0][0] == "class:panel.title.focused"
    assert folder_rows(connected, width=40, focused=False)[0][0] == "class:panel.title"
    messages = replace(connected, mail_panel=MailPanel.MESSAGES)
    assert message_rows(messages, width=40, focused=True)[0][0] == "class:panel.title.focused"
    detail = replace(connected, mail_panel=MailPanel.DETAIL)
    assert detail_rows(detail, width=40)[0][0] == "class:panel.title.focused"
