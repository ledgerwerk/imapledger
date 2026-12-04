"""Temporary command-line compatibility entry point."""

import sys

from .identity import CLI_NAME, LEGACY_CLI_NAME


def legacy_main() -> None:
    print(
        f"warning: '{LEGACY_CLI_NAME}' was renamed to '{CLI_NAME}'; use '{CLI_NAME}' instead.",
        file=sys.stderr,
    )
    from .cli import app

    app()
