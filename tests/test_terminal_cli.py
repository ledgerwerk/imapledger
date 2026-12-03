from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

import imapledger.terminal.app as terminal_app
from imapledger import cli


def test_ui_uses_prompt_toolkit_by_default(monkeypatch, tmp_path: Path) -> None:
    config = tmp_path / "custom.toml"
    terminal_paths: list[Path] = []
    monkeypatch.setattr(terminal_app, "run", terminal_paths.append)

    result = CliRunner().invoke(cli.app, ["ui", "--config", str(config)])

    assert result.exit_code == 0, result.output
    assert terminal_paths == [config]
