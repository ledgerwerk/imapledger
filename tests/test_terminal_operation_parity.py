from imapledger.application.operation_registry import OPERATION_BY_ID, OPERATION_SPECS, OperationMutability
from imapledger.terminal.actions import _SESSION_ACTIONS, ACTION_SPECS


def test_every_registered_application_operation_has_a_terminal_partner() -> None:
    linked = {action.operation_id for action in ACTION_SPECS if action.operation_id is not None}
    required = {operation.id for operation in OPERATION_SPECS if operation.id != "ui"}
    assert required <= linked
    assert linked <= OPERATION_BY_ID.keys()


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
