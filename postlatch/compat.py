"""Temporary command-line compatibility entry point."""

import sys


def legacy_main() -> None:
    print("warning: 'imapledger' was renamed to 'postlatch'; use 'postlatch' instead.", file=sys.stderr)
    from .cli import app

    app()
