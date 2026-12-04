# Postlatch

Postlatch is a security-scoped terminal mail triage and routing tool. It also provides an append-only ledger for small configuration files. The semantic model receives message evidence only; ordered rules and configured actions control every mail side effect.

## Quick start

```bash
postlatch folders --host imap.example.org --username me@example.org
postlatch init --host imap.example.org --username me@example.org
postlatch config show
postlatch rule recipe list
postlatch rule recipe add spam --id spam --destination INBOX.Junk
postlatch rule preview INBOX
postlatch rule apply INBOX
postlatch ui  # press R for the Rules workbench
postlatch progress list
```

`init` writes connection and authentication settings only. It creates no folders and adds no rules. Rules use schema 5 and are stored in `rules.toml` beside `config.toml`. No rules means no automatic mail actions. See the [configuration guide](configuration.md) and [rules guide](rules.md).

Credential resolution defaults to hidden prompt authentication, and no password is stored in configuration. Use `postlatch auth set` to opt into OS keyring or encrypted-vault storage; see the [configuration guide](configuration.md) for setup and credential handling.

## Semantic execution architecture

postlatch uses PyJEV `DecisionEngine` as its semantic-execution boundary. The current provider is explicitly TypeSafe because embedded image analysis requires image-capable execution. Dynamic routing, result interpretation, classification thresholds, and learning policy remain owned by postlatch.

## Guides

See [Migrating from imapledger](migrating-from-imapledger.md) for the explicit preview/apply process, compatibility behavior, and preservation guarantees.
The configuration ledger stores readable snapshots in a dedicated existing IMAP folder. It is not a secret store. See the [configuration ledger guide](config-store.md) for bootstrap requirements and command workflows.

```{toctree}
:maxdepth: 2

migrating-from-imapledger
configuration
config-store
cleaning
state
rules
ui
```

## Safety invariant

**Models judge content; deterministic code owns permissions and side effects.** Each IMAP session is bound to one source folder. Configured destinations are allow-listed and checked before actions. UIDs and UIDVALIDITY are checked before mutations. Delete requires explicit authorization. Separate source folders do not form a cross-folder transaction.
