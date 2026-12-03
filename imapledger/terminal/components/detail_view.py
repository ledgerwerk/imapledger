from __future__ import annotations

from typing import TYPE_CHECKING

from prompt_toolkit.formatted_text import StyleAndTextTuples

from ...routing_models import RoutingPlan
from ..sanitize import terminal_line, terminal_safe, truncate_display_width
from ..state import MailPanel, MessageSection, WorkbenchState

if TYPE_CHECKING:
    from ...image_analysis import ImageAnalysisReport
    from ...message import MailMessage


def detail_rows(state: WorkbenchState, *, width: int) -> StyleAndTextTuples:
    title_style = "class:panel.title.focused" if state.mail_panel is MailPanel.DETAIL else "class:panel.title"
    fragments: StyleAndTextTuples = [(title_style, " MESSAGE DETAIL\n")]
    detail = state.opened_detail
    if detail is None:
        fragments.append(("class:muted", " Open a message with Enter. Browsing does not mark mail read.\n"))
        return fragments
    message = detail.item.message
    if message is None:
        fragments.append(("class:warning", " Message body is unavailable.\n"))
        return fragments

    header_fields = (("From", message.sender), ("Date", message.date), ("Subject", message.subject))
    for name, value in header_fields:
        if value:
            value_width = max(width - len(name) - 3, 1)
            fragments.append(
                ("class:status", f" {name}: {truncate_display_width(terminal_line(value), value_width)}\n")
            )
    fragments.append(("", "\n"))

    focused_section = MessageSection(state.detail_view)
    for section in MessageSection:
        expanded = section in state.expanded_detail_sections
        if section is focused_section:
            style = "class:detail.section.focused"
        elif expanded:
            style = "class:header"
        else:
            style = "class:muted"
        marker = "▾" if expanded else "▸"
        fragments.append((style, f" {marker} {_section_title(section, message)}\n"))
        if not expanded:
            continue
        if section is MessageSection.BODY:
            fragments.extend(_body_rows(message))
        elif section is MessageSection.DECISION:
            fragments.extend(_decision_rows(state))
        elif section is MessageSection.IMAGES:
            fragments.extend(_image_rows(state, message))
        elif section is MessageSection.HEADERS:
            fragments.extend(_header_rows(message))
        else:
            fragments.extend(_mime_rows(message))
    return fragments


def detail_cursor_row(state: WorkbenchState, *, width: int) -> int:
    line = 0
    for style, text in detail_rows(state, width=width):
        if style == "class:detail.section.focused":
            return line + state.detail_scroll
        line += text.count("\n")
    return 0


def _section_title(section: MessageSection, message: MailMessage) -> str:
    if section is MessageSection.BODY:
        source_label = {
            "plain": "plain text",
            "html": "HTML → safe text",
        }.get(message.body_source, "unavailable")
        return f"Body · {source_label}"
    if section is MessageSection.IMAGES:
        return f"Images ({len(message.images)} embedded, {len(message.remote_images)} remote)"
    return section.value.title()


def _body_rows(message: MailMessage) -> StyleAndTextTuples:
    fragments: StyleAndTextTuples = [("", terminal_safe(message.body) + "\n")]
    if message.body_truncated:
        fragments.append(("class:muted", " [Body truncated by the configured message limit.]\n"))
    return fragments


def _header_rows(message: MailMessage) -> StyleAndTextTuples:
    headers = (
        ("From", message.sender_header or message.sender),
        ("Reply-To", message.reply_to),
        ("Sender", message.sender_header),
        ("Return-Path", message.return_path),
        ("To", ", ".join(message.recipients)),
        ("Date", message.date),
        ("Subject", message.subject),
        ("Message-ID", message.message_id),
        ("List-ID", message.list_id),
        ("List-Unsubscribe", ", ".join(message.list_unsubscribe)),
        ("Precedence", message.precedence),
        ("Auto-Submitted", message.auto_submitted),
        ("Authentication-Results", "; ".join(message.authentication_results_raw)),
        ("Received-SPF", "; ".join(message.received_spf_raw)),
        ("DKIM-Signature", "; ".join(message.dkim_signatures)),
        ("X-Spam-Flag", message.x_spam_flag),
        ("X-Spam-Status", message.x_spam_status),
        ("X-Spam-Score", message.x_spam_score),
    )
    return [("", f" {name}: {terminal_line(value)}\n") for name, value in headers if value]


def _mime_rows(message: MailMessage) -> StyleAndTextTuples:
    if not message.mime_structure:
        return [("class:muted", " MIME structure unavailable.\n")]
    fragments: StyleAndTextTuples = [("", f" {terminal_line(part)}\n") for part in message.mime_structure]
    fragments.append(("class:muted", " Raw message source is not displayed.\n"))
    return fragments


def _decision_rows(state: WorkbenchState) -> StyleAndTextTuples:
    if state.evaluation_running:
        return [("class:status", "\n Evaluating the opened message.\n")]
    if state.evaluation_ref != state.opened_message or not isinstance(state.evaluation, RoutingPlan):
        return [("class:muted", "\n No rule evaluation yet. Press c to evaluate explicitly.\n")]

    plan = state.evaluation
    configured_action = plan.configured_action.value if plan.configured_action else "none"
    origins = dict(state.evaluation_origins)
    fragments: StyleAndTextTuples = [
        ("class:header", f"\n Evaluation · {plan.folder} UID {plan.uid}\n"),
        ("", f" Classification: {terminal_line(plan.classification_method.value)}\n"),
        ("", f" Winner: {terminal_line(plan.winner_rule_id or 'none')}\n"),
        ("", f" Action: {terminal_line(plan.action.value)}\n"),
        (
            "",
            f" Configured action: {terminal_line(configured_action)}\n",
        ),
        ("", f" Destination: {terminal_line(plan.destination or 'none')}\n"),
    ]
    if plan.winner_matcher_id is not None:
        origin = origins.get(plan.winner_matcher_id, "unknown")
        fragments.append(("", f" Winning Matcher: {terminal_line(plan.winner_matcher_id)} · {terminal_line(origin)}\n"))
    if plan.model is not None:
        fragments.append(("", f" Model: {terminal_line(plan.model)}\n"))
    if plan.request_id is not None:
        fragments.append(("", f" Request: {terminal_line(plan.request_id)}\n"))
    fragments.append(("class:header", "\n Rule results\n"))
    if not plan.rule_results:
        fragments.append(("class:muted", " No rules were evaluated.\n"))
    for result in plan.rule_results:
        confidence = "" if result.confidence is None else f" · {result.confidence:.0%} confidence"
        fragments.append(
            ("class:status", f" {terminal_line(result.rule_id)} · {terminal_line(result.state.value)}{confidence}\n")
        )
        if result.matcher_ids:
            matcher_text = ", ".join(
                f"{matcher_id} ({origins.get(matcher_id, 'unknown')})" for matcher_id in result.matcher_ids
            )
            fragments.append(("class:muted", f"   Matchers: {terminal_line(matcher_text)}\n"))
        if result.detail:
            fragments.append(("class:muted", f"   {terminal_line(result.detail)}\n"))
    return fragments


def _image_rows(state: WorkbenchState, message: MailMessage) -> StyleAndTextTuples:
    classifiable = sum(image.classifiable for image in message.images)
    fragments: StyleAndTextTuples = [
        (
            "class:muted",
            f"\n Images: {len(message.images)} embedded ({classifiable} classifiable), "
            f"{len(message.remote_images)} remote. Remote images are not fetched automatically.\n",
        )
    ]
    for image in message.images:
        text = f" Embedded · {image.content_type} · {image.filename or '(unnamed)'} · {image.size_bytes} bytes"
        fragments.append(("", terminal_line(text) + "\n"))
    for image in message.remote_images:
        text = f" Remote · {image.host} · {image.alt or '(no alt text)'} · not fetched"
        fragments.append(("class:warning", terminal_line(text) + "\n"))
    if not message.images and not message.remote_images:
        fragments.append(("class:muted", " No images in this message.\n"))
    if state.image_running:
        fragments.append(("class:status", "\n Image analysis is running…\n"))
    if state.image_report is not None:
        fragments.extend(_report_rows("Embedded image analysis", state.image_report))
    if state.remote_image_report is not None:
        fragments.extend(_report_rows("Remote image analysis", state.remote_image_report))
        fragments.append(("", f" Remote images fetched: {state.images_loaded or 0}\n"))
        for skipped in state.remote_image_skips:
            fragments.append(
                (
                    "class:warning",
                    f" Fetch skipped · {skipped.index} · {terminal_line(skipped.content_type)} · "
                    f"{skipped.size_bytes} bytes · {terminal_line(skipped.reason)}\n",
                )
            )
    fragments.append(("class:muted", "\n Image assessments are informational only and never apply mail actions.\n"))
    return fragments


def _report_rows(title: str, report: ImageAnalysisReport) -> StyleAndTextTuples:
    remote = title.startswith("Remote")
    prefix = "Remote image" if remote else "Image"
    total = report.remote_total if remote else report.embedded_total
    fragments: StyleAndTextTuples = [
        ("class:header", f"\n {title}: {report.analyzed} analyzed, {report.skipped} skipped\n")
    ]
    for assessment in report.assessments:
        recommendation = getattr(assessment.recommendation, "value", assessment.recommendation)
        fragments.append(
            (
                "class:status",
                f" {prefix} {assessment.index}/{total} · {terminal_line(recommendation)} · "
                f"{terminal_line(assessment.role)} confidence {assessment.role_confidence:.0%}\n",
            )
        )
        fragments.append(
            (
                "class:muted",
                f"   Importance {assessment.importance_score:.1f}/3 "
                f"(confidence {assessment.importance_confidence:.0%}) · "
                f"text insufficient {assessment.text_insufficient_probability:.0%} · "
                f"actionable {assessment.actionable_information_probability:.0%} · "
                f"interest-dependent {assessment.interest_dependent_probability:.0%}\n",
            )
        )
        if assessment.model is not None:
            fragments.append(("class:muted", f"   Model: {terminal_line(assessment.model)}\n"))
        if assessment.request_id is not None:
            fragments.append(("class:muted", f"   Request: {terminal_line(assessment.request_id)}\n"))
    for skipped in report.skipped_images:
        fragments.append(
            (
                "class:warning",
                f" {prefix} {skipped.index} skipped · {terminal_line(skipped.content_type)} · "
                f"{skipped.size_bytes} bytes · {terminal_line(skipped.reason)}\n",
            )
        )
    return fragments
