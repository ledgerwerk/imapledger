from __future__ import annotations

from importlib import import_module

_EXPORTS = {
    "CleanOperation": ".clean",
    "CleanPreflight": ".clean",
    "CleanRequest": ".clean",
    "CleanResult": ".clean",
    "DoctorOperation": ".doctor",
    "DoctorRequest": ".doctor",
    "FolderCreateRequest": ".folders",
    "FolderDeleteRequest": ".folders",
    "FolderManagementOperation": ".folders",
    "FolderMutationResult": ".folders",
    "FolderRenameRequest": ".folders",
    "ErrorPresentation": ".models",
    "OperationEvent": ".models",
    "OperationEventKind": ".models",
    "OPERATION_BY_ID": ".operation_registry",
    "OPERATION_SPECS": ".operation_registry",
    "ContextRequirement": ".operation_registry",
    "OperationContext": ".operation_registry",
    "OperationMutability": ".operation_registry",
    "OperationSpec": ".operation_registry",
    "ProgressOperation": ".progress",
    "RuleApplyMessageOperation": ".rule_run",
    "RuleEvaluationOperation": ".rule_run",
    "RuleRunOperation": ".rule_run",
    "RuleRunPreflight": ".rule_run",
    "RuleRunRequest": ".rule_run",
    "RuleRunResult": ".rule_run",
    "RuleLearningOperation": ".rules",
    "RuleLearningPreview": ".rules",
    "RuleMigrationOperation": ".rules",
    "RuleMigrationPreview": ".rules",
}

__all__ = list(_EXPORTS)


def __getattr__(name: str):
    try:
        module_name = _EXPORTS[name]
    except KeyError:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}") from None
    module = import_module(module_name, __name__)
    return getattr(module, name)


def __dir__() -> list[str]:
    return sorted((*globals(), *__all__))
