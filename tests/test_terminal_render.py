from dataclasses import replace
from types import SimpleNamespace

from prompt_toolkit.data_structures import Size
from prompt_toolkit.layout import VSplit
from prompt_toolkit.output import DummyOutput
from prompt_toolkit.utils import get_cwidth

from postlatch.application.session import AppSession
from postlatch.mail_service import MessageDetail
from postlatch.mailbox import FolderInfo, MailboxItem
from postlatch.message import MailMessage, MailSummary, parse_message
from postlatch.progress_store import MessageCheckSummary
from postlatch.terminal.app import TerminalRuntime
from postlatch.terminal.components.detail_view import detail_rows
from postlatch.terminal.components.footer import footer_fragments
from postlatch.terminal.components.help import help_fragments
from postlatch.terminal.components.jobs_view import _live_row
from postlatch.terminal.components.list_view import folder_rows, message_rows
from postlatch.terminal.components.rule_run_form import rule_run_form_fragments
from postlatch.terminal.components.status import notice_line, status_line
from postlatch.terminal.render import workspace_header
from postlatch.terminal.rule_run_form import RuleRunDraft, RuleRunOverlay
from postlatch.terminal.sanitize import terminal_safe, truncate_display_width
from postlatch.terminal.state import (
    MailPanel,
    MessageSection,
    Notice,
    NoticeLevel,
    PageState,
    UiMode,
    WorkbenchState,
    Workspace,
)
from postlatch.terminal.theme import build_style, color_enabled_from_environment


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


def test_detail_body_discloses_plain_and_safe_html_sources() -> None:
    plain = MailMessage(
        uid=1,
        subject="plain",
        sender="sender",
        recipients=(),
        date="date",
        body="Plain text body",
        body_source="plain",
    )
    html = parse_message(
        2,
        b"Content-Type: text/html; charset=utf-8\r\n\r\n<html><body><p>Readable HTML body</p></body></html>",
        max_body_chars=100,
    )

    plain_rows = detail_rows(
        WorkbenchState(opened_detail=MessageDetail("INBOX", 42, MailboxItem(1, plain))),
        width=80,
    )
    html_rows = detail_rows(
        WorkbenchState(opened_detail=MessageDetail("INBOX", 42, MailboxItem(2, html))),
        width=80,
    )
    plain_text = "".join(text for _, text in plain_rows)
    html_text = "".join(text for _, text in html_rows)

    assert "Body · plain text" in plain_text
    assert "Body · HTML → safe text" in html_text
    assert "Readable HTML body" in html_text
    assert "<html>" not in html_text


def test_mime_section_shows_structure_without_raw_source() -> None:
    raw = (
        b"From: sender@example.org\r\n"
        b"Subject: multipart\r\n"
        b"MIME-Version: 1.0\r\n"
        b'Content-Type: multipart/alternative; boundary="boundary"\r\n\r\n'
        b"--boundary\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nPLAIN BODY SECRET\r\n"
        b"--boundary\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<html>HTML BODY SECRET</html>\r\n"
        b"--boundary--\r\n"
    )
    message = parse_message(3, raw, max_body_chars=200)
    state = WorkbenchState(
        mail_panel=MailPanel.DETAIL,
        opened_detail=MessageDetail("INBOX", 42, MailboxItem(3, message)),
        detail_view=MessageSection.MIME,
        expanded_detail_sections=frozenset({MessageSection.MIME}),
    )
    rendered = "".join(text for _, text in detail_rows(state, width=80))

    assert message.mime_structure == ("multipart/alternative", "  text/plain", "  text/html")
    assert "multipart/alternative" in rendered
    assert "text/plain" in rendered and "text/html" in rendered
    assert "PLAIN BODY SECRET" not in rendered and "HTML BODY SECRET" not in rendered
    assert "Content-Type" not in rendered
    assert "Raw message source is not displayed." in rendered


def test_status_keeps_workspace_context_separate_from_transient_notices() -> None:
    message = MailSummary(44063, "Anne C.", "Invoice", "date", "<44063>", None, frozenset())
    state = WorkbenchState(
        selected_folder="INBOX.Junk",
        page=PageState(folder="INBOX.Junk", uidvalidity=1, total=24964),
        rows=(message,),
        connection_status="CONNECTED",
        rule_service_available=True,
        notice=Notice("Folder created: INBOX.Receipts", NoticeLevel.SUCCESS),
    )

    persistent = "".join(text for _, text in status_line(state, width=160))
    notice = notice_line(state, width=160)
    notice_text = "".join(text for _, text in notice)

    assert "INBOX.Junk · 1/24964 · UID 44063 · unread" in persistent
    assert "CONNECTED · JEV ready · 0 jobs" in persistent
    assert "Folder created" not in persistent
    assert notice_text == "Folder created: INBOX.Receipts"
    assert notice[0][0] == "class:notice.success"


def test_status_context_summarizes_rules_and_running_jobs() -> None:
    rules = SimpleNamespace(rules=tuple(SimpleNamespace(id="advertisement", enabled=True) for _ in range(4)))
    rules_status = "".join(
        text
        for _, text in status_line(
            WorkbenchState(workspace=Workspace.RULES, routing_rules=rules),
            width=160,
        )
    )
    job = SimpleNamespace(
        status="running",
        processed_count=37,
        matched_count=12,
        error_count=0,
    )
    jobs_status = "".join(
        text
        for _, text in status_line(
            WorkbenchState(workspace=Workspace.JOBS, jobs=(job,), connection_status="CONNECTED"),
            width=160,
        )
    )

    assert "4 rules · advertisement · enabled" in rules_status
    assert "RUNNING · 37 processed · 12 matched · 0 errors" in jobs_status
    assert "CONNECTED · JEV unavailable · 1 job" in jobs_status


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


def test_rule_run_form_renders_message_queues_and_local_history() -> None:
    overlay = RuleRunOverlay(
        RuleRunDraft(folders=("INBOX",), message_selection="outdated"),
        ("INBOX", "Archive\nInjected"),
        ("rule-a",),
        history_summary=MessageCheckSummary(checked=3, pending=2, errors=1, outdated=4),
    )
    rendered = "".join(text for _, text in rule_run_form_fragments(overlay, width=80))
    assert "RULE RUN" in rendered
    assert "1 selected · INBOX" in rendered
    assert "10 per folder" in rendered
    assert "Next 10 outdated messages" in rendered

    multi_folder = replace(
        overlay,
        draft=replace(overlay.draft, folders=("INBOX", "Archive"), limit=1000, message_selection="continue"),
    )
    multi_rendered = "".join(text for _, text in rule_run_form_fragments(multi_folder, width=100))
    assert "1000 per folder" in multi_rendered
    assert "Up to 1000 unchecked messages per selected folder" in multi_rendered

    unlimited = replace(multi_folder, draft=replace(multi_folder.draft, limit=None))
    unlimited_rendered = "".join(text for _, text in rule_run_form_fragments(unlimited, width=100))
    assert "Unlimited per folder" in unlimited_rendered
    assert "All remaining unchecked messages per selected folder" in unlimited_rendered
    assert "Messages" in rendered
    assert "Recheck outdated" in rendered
    assert "Local history" in rendered
    assert "Checked" in rendered and "3" in rendered
    assert "Outdated" in rendered and "4" in rendered
    assert "All message queues are available in Preview and Apply" in rendered
    for selection, label in (
        ("continue", "Continue"),
        ("pending", "Pending actions"),
        ("outdated", "Recheck outdated"),
        ("errors", "Retry errors"),
        ("all", "Recheck all"),
    ):
        selected_overlay = replace(overlay, draft=replace(overlay.draft, message_selection=selection))
        selected_render = "".join(text for _, text in rule_run_form_fragments(selected_overlay, width=80))
        assert label in selected_render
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
    flagged = replace(unread, uid=3, flags=frozenset({b"\\Flagged"}))
    state = WorkbenchState(mail_panel=MailPanel.MESSAGES, rows=(unread, seen, flagged))
    message_styles = [style for style, _ in message_rows(state, width=80, focused=True)]
    assert any("class:list.selected" in style and "class:list.unread" in style for style in message_styles)
    assert any("class:list.read" in style for style in message_styles)
    message_text = "".join(text for _, text in message_rows(state, width=80, focused=True))
    assert "★" in message_text
    assert any("class:message.flagged" in style for style in message_styles)
    flagged_style = build_style(color=False).get_attrs_for_style_str("class:message.flagged")
    assert flagged_style.bold and flagged_style.underline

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
    assert ("class:header.brand", " Postlatch") in header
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


def test_mail_layout_uses_compact_standard_and_weighted_wide_panes(tmp_path) -> None:
    session = AppSession(tmp_path / "missing.toml")
    session.load_local()
    runtime = TerminalRuntime(session, output=DummyOutput())
    detail = object()
    state = replace(
        runtime.state,
        mail_panel=MailPanel.DETAIL,
        folder_index=2,
        message_index=4,
        opened_message=object(),
        opened_detail=detail,
        detail_view="headers",
        detail_scroll=7,
    )
    runtime.state = state
    preserved = (
        state.folder_index,
        state.message_index,
        state.opened_message,
        state.opened_detail,
        state.detail_view,
        state.detail_scroll,
    )

    try:
        for width, height in ((80, 24), (100, 30), (140, 40), (180, 50)):
            runtime.application.output.get_size = lambda width=width, height=height: Size(rows=height, columns=width)
            container = runtime._workspace_container(runtime._terminal_width())
            assert runtime._terminal_width() == width
            assert runtime._terminal_height() == height
            assert runtime.state is state
            assert (
                runtime.state.folder_index,
                runtime.state.message_index,
                runtime.state.opened_message,
                runtime.state.opened_detail,
                runtime.state.detail_view,
                runtime.state.detail_scroll,
            ) == preserved

            if width < 90:
                assert container is runtime._detail_window
            elif width < 140:
                assert isinstance(container, VSplit)
                assert len(container.children) == 2
                assert container.children[0].children == [runtime._folder_window]
                assert container.children[1].children == [runtime._detail_window]
            else:
                assert isinstance(container, VSplit)
                assert len(container.children) == 3
                assert container.children[0].children == [runtime._folder_window]
                assert container.children[1].children == [runtime._message_window]
                assert container.children[2].children == [runtime._detail_window]
                assert container.children[0].width.preferred == 26
                assert container.children[0].width.min == 22
                assert container.children[0].width.max == 28
                assert container.children[1].width.weight == 45
                assert container.children[2].width.weight == 55

        runtime.state = replace(state, mail_panel=MailPanel.MESSAGES)
        runtime.application.output.get_size = lambda: Size(rows=30, columns=100)
        standard = runtime._workspace_container(runtime._terminal_width())
        assert isinstance(standard, VSplit)
        assert standard.children[1].children == [runtime._message_window]
    finally:
        runtime.close()
