from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

import imapledger.terminal.app as terminal_app
import imapledger.tui.app as tui_app
from imapledger import cli


def test_ui_defaults_to_prompt_toolkit(monkeypatch, tmp_path: Path) -> None:
    config = tmp_path / "custom.toml"
    terminal_paths: list[Path] = []
    textual_paths: list[Path] = []
    monkeypatch.setattr(terminal_app, "run", terminal_paths.append)
    monkeypatch.setattr(tui_app, "run", textual_paths.append)

    result = CliRunner().invoke(
        cli.app,
        ["ui", "--config", str(config)],
    )

    assert result.exit_code == 0, result.output
    assert terminal_paths == [config]
    assert textual_paths == []


def test_ui_textual_flag_keeps_legacy_frontend(monkeypatch, tmp_path: Path) -> None:
    config = tmp_path / "custom.toml"
    terminal_paths: list[Path] = []
    textual_paths: list[Path] = []
    monkeypatch.setattr(terminal_app, "run", terminal_paths.append)
    monkeypatch.setattr(tui_app, "run", textual_paths.append)

    result = CliRunner().invoke(cli.app, ["ui", "--config", str(config), "--textual"])

    assert result.exit_code == 0, result.output
    assert terminal_paths == []
    assert textual_paths == [config]
