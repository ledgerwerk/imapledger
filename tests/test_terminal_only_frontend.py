from __future__ import annotations

import ast
import tomllib
from pathlib import Path

from typer.testing import CliRunner

from imapledger import cli

ROOT = Path(__file__).resolve().parents[1]


def _legacy_imports(path: Path) -> list[tuple[int, str]]:
    legacy_package = "text" + "ual"
    legacy_module = "imapledger." + "tui"
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    imports: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            targets = tuple(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            targets = (module, *(f"{module}.{alias.name}" for alias in node.names))
            if node.level and any(alias.name == "tui" for alias in node.names):
                imports.append((node.lineno, "relative tui import"))
        else:
            continue
        for target in targets:
            if (
                target == legacy_package
                or target.startswith(f"{legacy_package}.")
                or target == legacy_module
                or target.startswith(f"{legacy_module}.")
            ):
                imports.append((node.lineno, target))
    return imports


def test_project_does_not_package_the_retired_frontend_or_depend_on_its_framework() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    legacy_package = "text" + "ual"
    dependencies = project["project"]["dependencies"]

    assert not any(legacy_package in dependency.lower() for dependency in dependencies)
    assert not (ROOT / "imapledger" / "tui").exists()


def test_production_and_test_sources_do_not_import_the_retired_frontend() -> None:
    python_files = tuple((ROOT / "imapledger").rglob("*.py")) + tuple((ROOT / "tests").rglob("*.py"))
    violations = {
        f"{path.relative_to(ROOT)}:{line}: {module}"
        for path in python_files
        for line, module in _legacy_imports(path)
    }

    assert not violations


def test_ui_cli_has_no_retired_frontend_option() -> None:
    legacy_option = "--" + "text" + "ual"
    help_result = CliRunner().invoke(cli.app, ["ui", "--help"])
    assert help_result.exit_code == 0, help_result.output
    assert legacy_option not in help_result.output

    rejected = CliRunner().invoke(cli.app, ["ui", legacy_option])
    assert rejected.exit_code == 2
