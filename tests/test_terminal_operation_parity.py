import ast
from pathlib import Path

from postlatch.application.operation_registry import OPERATION_BY_ID, OPERATION_SPECS, OperationMutability
from postlatch.terminal.actions import _SESSION_ACTIONS, ACTION_SPECS

ROOT = Path(__file__).resolve().parents[1]


def test_every_registered_application_operation_has_a_terminal_partner() -> None:
    linked = {action.operation_id for action in ACTION_SPECS if action.operation_id is not None}
    required = {operation.id for operation in OPERATION_SPECS if operation.id != "ui"}
    assert required <= linked
    assert linked <= OPERATION_BY_ID.keys()


def _command_name(call: ast.Call, function_name: str) -> str:
    if call.args and isinstance(call.args[0], ast.Constant) and isinstance(call.args[0].value, str):
        return call.args[0].value
    return function_name


def _cli_group_prefixes(tree: ast.Module) -> dict[str, tuple[str, ...]]:
    prefixes = {"app": ()}
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute) or node.func.attr != "add_typer":
            continue
        if not isinstance(node.func.value, ast.Name) or node.func.value.id != "app" or not node.args:
            continue
        group = node.args[0]
        name = next(
            (
                keyword.value.value
                for keyword in node.keywords
                if keyword.arg == "name"
                and isinstance(keyword.value, ast.Constant)
                and isinstance(keyword.value.value, str)
            ),
            None,
        )
        if isinstance(group, ast.Name) and name is not None:
            prefixes[group.id] = (name,)
    return prefixes


def _decorated_cli_paths(tree: ast.Module) -> set[tuple[str, ...]]:
    prefixes = _cli_group_prefixes(tree)
    paths: set[tuple[str, ...]] = set()
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for decorator in node.decorator_list:
            if not isinstance(decorator, ast.Call) or not isinstance(decorator.func, ast.Attribute):
                continue
            if decorator.func.attr != "command" or not isinstance(decorator.func.value, ast.Name):
                continue
            prefix = prefixes.get(decorator.func.value.id)
            if prefix is not None:
                paths.add(prefix + (_command_name(decorator, node.name),))
    return paths


def _config_store_paths(tree: ast.Module) -> set[tuple[str, ...]]:
    paths: set[tuple[str, ...]] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Call):
            continue
        command_call = node.func
        if not isinstance(command_call.func, ast.Attribute) or command_call.func.attr != "command":
            continue
        if not isinstance(command_call.func.value, ast.Name) or command_call.func.value.id != "app":
            continue
        if not command_call.args or not isinstance(command_call.args[0], ast.Constant):
            continue
        command = command_call.args[0].value
        if isinstance(command, str):
            paths.add(("config", command))
    return paths


def test_cli_operations_are_registered_for_terminal_parity() -> None:
    cli_tree = ast.parse((ROOT / "postlatch/cli.py").read_text(encoding="utf-8"))
    store_tree = ast.parse((ROOT / "postlatch/config_store_cli.py").read_text(encoding="utf-8"))
    cli_paths = _decorated_cli_paths(cli_tree) | _config_store_paths(store_tree)
    cli_paths.discard(("clean",))
    cli_paths.discard(("mail", "classify"))
    cli_paths.discard(("migrate", "from-imapledger"))

    registered_paths = {operation.cli_path for operation in OPERATION_SPECS}
    assert cli_paths <= registered_paths


def test_mutating_operations_link_to_mutation_actions() -> None:
    by_operation = {action.operation_id: action for action in ACTION_SPECS if action.operation_id is not None}
    for operation in OPERATION_SPECS:
        action = by_operation.get(operation.id)
        if action is None:
            continue
        if operation.mutability is OperationMutability.CREDENTIAL:
            assert action.id in _SESSION_ACTIONS or operation.id == "auth.status"
        if operation.mutability is OperationMutability.MAILBOX:
            assert action.id in {"mail.rule-run"}
        if operation.mutability is OperationMutability.REMOTE_CONFIG_LEDGER:
            assert action.id == "config.push"
