from __future__ import annotations

from importlib import import_module

from postlatch.application.operation_registry import OPERATION_SPECS


def test_retired_category_modules_have_no_runtime_exports() -> None:
    modules = (
        "postlatch.action_service",
        "postlatch.analysis_service",
        "postlatch.application.browsing",
        "postlatch.application.legacy_clean",
        "postlatch.application.state",
        "postlatch.classification_state",
        "postlatch.classifier",
        "postlatch.cleaner",
        "postlatch.policy",
        "postlatch.rule_service",
        "postlatch.rule_test_service",
        "postlatch.settings_service",
    )

    for module_name in modules:
        module = import_module(module_name)
        assert not [name for name in vars(module) if not name.startswith("_")], module_name


def test_operation_registry_has_no_category_classification_commands() -> None:
    paths = {spec.cli_path for spec in OPERATION_SPECS}

    assert (
        not {
            ("state", "status"),
            ("state", "reset"),
            ("review", "list"),
            ("mail", "classify"),
        }
        & paths
    )
