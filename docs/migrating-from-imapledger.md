# Migrating from imapledger

Postlatch is the renamed application. New configuration, credentials, progress, and learning data use the `postlatch` namespace. Startup does not silently copy old data. When an old default configuration is detected, Postlatch shows the old and new paths and the preview command.

## Preview and apply

Review the proposed migration before applying it:

```bash
postlatch migrate from-imapledger --preview
postlatch migrate from-imapledger --apply
```

Preview performs no writes. Apply requires a vault passphrase when an encrypted credential vault is found. Migration is local-only: it does not connect to IMAP or change mailbox contents or server-side folder names.

The migration copies `config.toml` and `rules.toml`, and uses SQLite's backup API for progress and learning databases. Missing optional files are accepted. Legacy data is retained for rollback. Existing Postlatch destinations are never overwritten: equivalent data is reported as already migrated and differing data is a conflict that must be resolved explicitly.

Keyring migration copies the configured account credential to the new service, reads it back to verify it, and retains the old entry. Encrypted-vault migration copies the configured secret into the new namespace and verifies it without exposing the secret. An explicitly configured custom vault path is retained. The legacy vault and secret remain in place.

## Compatibility

The temporary `imapledger` executable calls the Postlatch CLI, emits a warning to stderr, and uses Postlatch defaults. It is scheduled for removal in Postlatch 1.0.0. Do not use the legacy command in scripts intended to outlive the transition.

The Python package rename is a breaking API change. Change imports from `imapledger.*` to `postlatch.*`; no Python compatibility package is provided.

Config Ledger readers accept both `X-Imapledger-*` and `X-Postlatch-*` snapshot headers. Contradictory values in a message are rejected. New snapshots use only `X-Postlatch-*`. Historical messages and their version IDs and parent links are not rewritten.

A configured mailbox such as `INBOX.imapledger.Config` is server-side user data and remains unchanged. The product rename does not rename remote folders, rules, messages, or legacy credentials automatically.
