# Migrating from imapledger

Postlatch is the renamed application. This guide describes the explicit local migration from the `imapledger` identity to the `postlatch` namespace.

## What changes in the rename

Postlatch uses its own default configuration, data, and state paths. The old configuration and local state are not copied at startup. Run the migration command explicitly. Python imports also changed from `imapledger.*` to `postlatch.*`; the package rename is intentionally breaking.

## What is preserved

Migration is local and copy-first. It does not connect to IMAP, rename remote folders, change messages, or delete legacy files or credentials. It copies `config.toml` and `rules.toml`, and uses SQLite's backup API for progress and learning databases. The copied rules are not converted to a new schema.

Apply copies the configured credential into the Postlatch namespace and verifies it. The legacy credential is not renamed or deleted. Only the credential backend and account selected by the legacy configuration are considered. Other entries in a shared keyring or vault are untouched.

## Preview

Preview performs no writes and makes no IMAP connection. Review every source, destination, status, and conflict before applying:

```bash
postlatch migrate from-imapledger --preview
```

Statuses distinguish work to copy, data already migrated, a recognized interrupted configuration copy, and conflicts. A destination with unrelated or differing data is not overwritten. Resolve every reported conflict explicitly before apply.

## Apply

Apply only after reviewing the preview:

```bash
postlatch migrate from-imapledger --apply
```

The command copies credentials before publishing configuration that depends on them. A vault passphrase is requested only when the configured vault source exists and requires migration or verification. Keyring operations do not request a vault passphrase. Legacy files and credentials remain in place after success.

## Credential migration matrix

| Configured source | Migration behavior                                                                                                                          | Passphrase                |
| ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------- |
| `prompt`          | Copies configuration only. It does not search for a vault or keyring credential.                                                            | None                      |
| `keyring`         | Copies only the configured account from the legacy service to the Postlatch service, reads it back to verify it, and retains the old entry. | None                      |
| `vault`           | Copies only the configured account secret into the Postlatch namespace, reads it back to verify it, and retains the legacy secret.          | Existing vault passphrase |

A missing configured credential, unavailable keyring, or different credential already present in the Postlatch namespace blocks migration rather than silently selecting another source.

## Default and custom vault paths

When the legacy default vault is used, it maps to the Postlatch default at `$XDG_DATA_HOME/postlatch/credentials.enc`, or `~/.local/share/postlatch/credentials.enc` when `XDG_DATA_HOME` is unset. The migrated configuration uses the Postlatch default rather than retaining the old default path.

An explicitly configured custom `vault_path` remains custom. Migration adds the Postlatch-namespaced account secret to that vault and leaves the legacy secret there. It does not create an additional default vault for a custom path.

## Existing passphrase policy

Migration preserves the passphrase that unlocks an existing legacy vault, including a passphrase shorter than the current `vault_min_passphrase_length`. The configured minimum is not lowered. It continues to govern new vault creation and future `auth change-passphrase` operations during normal Postlatch use. Unlocking an existing vault does not enforce the new-passphrase minimum.

The vault passphrase is entered through a hidden prompt, never printed, stored in TOML, or exposed in migration output. Keep a safe backup of the legacy vault and do not lose its passphrase.

## Interrupted migration and reruns

The same preview/apply sequence can be rerun after an interruption. Exact copies are recognized as already migrated. If the configuration destination is the exact legacy copy and only the planned default vault-path rewrite remains, migration recognizes and resumes that state after verifying that neither copy changed. Other differing destinations are conflicts, not overwrite targets.

Vault and keyring migration is idempotent when the Postlatch credential matches the configured legacy credential. A different value is reported as a conflict. The old credential is retained in either case.

## Rule migration is a separate second step

Identity migration copies `rules.toml` without schema conversion and does not remove legacy `[spam]` configuration. If the copied config contains `[spam]` or the rules file uses schema 1 through 4, run the explicit rule migration afterward:

```bash
postlatch rule migrate --preview
postlatch rule migrate --apply
```

Review warnings and the proposed changes before applying. Do not combine rule migration with identity migration or assume the copied configuration is ready for normal runtime until any required schema conversion is complete. Verify local loading with `postlatch config show` and `postlatch rule list`.

If the preview proposes a Delete rule, applying the rule migration also requires `--allow-delete`. This authorizes writing that rule configuration; it does not delete mail.

## Legacy CLI compatibility

The temporary `imapledger` executable forwards to the Postlatch CLI, emits a deprecation warning, and uses Postlatch defaults. It is scheduled for removal in Postlatch 1.0.0. Use `postlatch` in new scripts.

## Python import break

The Python package rename is intentionally breaking. Change imports from `imapledger.*` to `postlatch.*`. Postlatch does not install an `imapledger` Python compatibility package.

## Config Ledger compatibility

Config Ledger readers accept both `X-Imapledger-*` and `X-Postlatch-*` snapshot headers. Contradictory values in one message are rejected. New snapshots use only `X-Postlatch-*`. Historical messages, version IDs, and parent links are not rewritten.

A configured remote folder such as `INBOX.imapledger.Config` is user data and remains unchanged. Product migration does not rename remote folders, rules, or messages.

## Rollback and removal notes

Migration keeps the legacy configuration, state, vault, and keyring entry as a recovery copy. It does not keep the two installations synchronized after migration, and it provides no automatic reverse migration. Verify Postlatch settings, rules, credentials, and local data before deciding whether to remove any legacy copy. Removal is an explicit operator action, not part of migration.
