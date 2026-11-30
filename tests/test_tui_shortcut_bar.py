from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace

from textual.app import App, ComposeResult
from textual.widgets import Static

from imapledger.config import ImapSettings, Settings
from imapledger.mailbox import FolderInfo, MessageSort
from imapledger.routing_actions import RuleAction
from imapledger.routing_models import RoutingAction, RoutingRule, RuleSet, RuleType
from imapledger.tui.app import HelpScreen, MailReviewApp
from imapledger.tui.shortcut_bar import ContextShortcutBar, ShortcutHint


class FakeMailService:
    def list_folders(self, *, include_counts: bool = True) -> tuple[FolderInfo, ...]:
        return (
            FolderInfo("INBOX", "/", frozenset(), 0, 0),
            FolderInfo("Projects", "/", frozenset(), 0, 0),
        )

    def list_messages(self, folder: str, *, limit: int, offset: int, sort: MessageSort):
        raise AssertionError("message loading is not part of shortcut rendering")

    def close(self) -> None:
        pass


class ShortcutBarHost(App[None]):
    def compose(self) -> ComposeResult:
        yield ContextShortcutBar(id="bar")


def _app(tmp_path: Path) -> MailReviewApp:
    return MailReviewApp(
        tmp_path / "config.toml",
        password="secret",
        mail_service=FakeMailService(),
        settings=Settings(ImapSettings(host="imap.example.org", username="user@example.org")),
    )


def _bar_text(app: MailReviewApp) -> str:
    return str(app.query_one("#shortcut-bar", ContextShortcutBar).render())


def test_shortcut_bar_tracks_pane_focus_and_message_state(tmp_path: Path) -> None:
    async def scenario() -> None:
        app = _app(tmp_path)
        spam = RoutingRule(
            "spam",
            True,
            RuleType.RECIPE,
            action=RuleAction.MOVE,
            destination="INBOX.Junk",
            recipe="spam",
            source_folders=("INBOX",),
        )
        app.routing_rules = RuleSet((spam,))
        app.routing_rule_service = object()
        app.image_analysis_service = object()
        app.remote_image_loader = object()

        async with app.run_test(size=(180, 36)) as pilot:
            await pilot.pause()
            folders = app.query_one("#folders")
            folders.focus()
            await pilot.pause()
            text = _bar_text(app)
            assert "n New folder" in text
            assert "F2 Rename" not in text
            assert "D Delete empty" not in text
            assert all(
                shortcut not in text
                for shortcut in ("c Evaluate", "e Explain", "a Apply", "i Images", "I Remote images")
            )

            folders.index = 1
            await pilot.pause()
            text = _bar_text(app)
            assert "F2 Rename" in text
            assert "D Delete empty" in text

            app._selected_folder = "INBOX"
            app._set_status("Selected INBOX.")
            messages = app.query_one("#messages")
            messages.focus()
            await pilot.pause()
            text = _bar_text(app)
            assert "Enter Open message" in text
            assert "x Preview 10" in text
            assert "c Evaluate" not in text

            detail_pane = app.query_one("#message-detail")
            detail_pane.focus()
            await pilot.pause()
            text = _bar_text(app)
            assert "j/k Scroll" in text
            assert "c Evaluate" not in text

            app._detail = SimpleNamespace(
                folder="INBOX",
                item=SimpleNamespace(message=SimpleNamespace(images=(object(),), remote_images=(object(),))),
            )
            app._set_status("Opened a message.")
            messages.focus()
            await pilot.pause()
            text = _bar_text(app)
            assert all(shortcut in text for shortcut in ("c Evaluate", "l Learn", "i Images", "I Remote images"))
            assert "e Explain" not in text
            assert "a Apply" not in text

            app._analysis = SimpleNamespace(action=RoutingAction.MOVE, destination="Archive")
            app.action_service = object()
            app._set_status("Evaluation complete.")
            text = _bar_text(app)
            assert "e Explain" in text
            assert "a Apply" in text

            app._analysis_read_only = True
            app._set_status("Read-only evaluation.")
            assert "a Apply" not in _bar_text(app)

            folders.focus()
            await pilot.pause()
            text = _bar_text(app)
            assert "c Evaluate" not in text
            assert "e Explain" not in text
            assert "a Apply" not in text
            assert "i Images" not in text
            assert "I Remote images" not in text

    asyncio.run(scenario())


def test_shortcut_bar_clips_to_one_row_and_prioritizes_help_and_quit() -> None:
    async def scenario() -> None:
        app = ShortcutBarHost()
        async with app.run_test(size=(36, 8)) as pilot:
            bar = app.query_one("#bar", ContextShortcutBar)
            bar.update_hints(
                tuple(ShortcutHint(str(index), "A long shortcut label") for index in range(5))
                + (ShortcutHint("h", "Help"), ShortcutHint("q", "Quit"))
            )
            await pilot.pause()
            text = str(bar.render())
            assert len(text) <= bar.size.width
            assert "h Help" in text
            assert "q Quit" in text

    asyncio.run(scenario())


def test_evaluate_action_requires_an_open_message(tmp_path: Path) -> None:
    async def scenario() -> None:
        app = _app(tmp_path)
        async with app.run_test(size=(110, 30)) as pilot:
            await pilot.pause()
            worker_calls = []
            app.run_worker = lambda *args, **kwargs: worker_calls.append((args, kwargs))

            app.action_evaluate_rules()

            assert worker_calls == []
            assert "Select a message first." in str(app.query_one("#status").render())

    asyncio.run(scenario())


def test_help_screen_documents_shortcut_context_and_folder_safety(tmp_path: Path) -> None:
    async def scenario() -> None:
        app = _app(tmp_path)
        async with app.run_test(size=(110, 30)) as pilot:
            await pilot.pause()
            app.push_screen(HelpScreen())
            await pilot.pause()
            content = str(app.screen.query_one("#help-scroll").query_one(Static).render())
            assert "Folder management" in content
            assert "F2" in content
            assert "lowercase d remains Doctor" in content
            assert "Cancel is the safe default" in content
            assert "focused pane and current message state" in content

    asyncio.run(scenario())
