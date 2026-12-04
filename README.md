# Postlatch

Postlatch is a security-scoped terminal mail triage and routing tool.

Schema-5 ordered Rules with first-class deterministic Matchers and JEV fallback are the only mail automation model. Rules own Matchers and actions (`move`, `keep`, or `delete`). No rules means no automatic mail actions.

## Safety model

- Rules run in file order. The first enabled matching rule wins. If no rule matches, mail stays in its current folder.
- `rule preview` and exact-message evaluation do not mutate mailbox messages; Preview persists local message-check history. `rule apply` uses exact source-folder UIDs after read-only preflight.
- Delete rules require explicit `--allow-delete` on apply, in addition to the normal apply confirmation. `--yes` only skips the confirmation prompt.
- Mailbox sessions are bound to one source folder. Actions are checked against UIDVALIDITY, the current rules fingerprint, the exact UID, and the configured action. Preflight is best-effort, not transactional.
- Destinations must already exist. Moves require IMAP MOVE support. postlatch does not create folders or fall back to COPY and EXPUNGE.
- The semantic model receives message evidence only. Deterministic code controls rule order, permissions, destinations, and IMAP operations.

A process with arbitrary code execution and the IMAP password could still create an unrestricted connection. Use a dedicated IMAP account and server-side ACLs when stronger isolation is needed.

## Install for development

```bash
git clone https://github.com/ledgerwerk/postlatch
cd postlatch
python -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[dev]'
```

`setuptools_scm` derives the version from Git tags. There is intentionally no `src/` directory.

## Runtime compatibility

Python 3.11+ and PyJEV 0.2.x are required. postlatch uses PyJEV `DecisionEngine` for semantic execution and explicitly selects TypeSafe, which is currently required for embedded-image analysis.

## Configure

Discover exact server-side folder names before using them as rule sources or move destinations:

```bash
postlatch folders --host imap.example.org --username me@example.org
```

Create connection settings only. `init` does not create folders or rules:

```bash
postlatch init --host imap.example.org --username me@example.org
postlatch config show
```

The default configuration path is `$XDG_CONFIG_HOME/postlatch/config.toml`, or `~/.config/postlatch/config.toml` when `XDG_CONFIG_HOME` is unset. `rules.toml` is stored beside the selected config file. `init` never stores a password. The minimal configuration is:

```toml
[imap]
host = "imap.example.org"
port = 993
username = "me@example.org"

[imap.auth]
source = "prompt"
```

Optional generic message limits belong in `[mail]`, not in a Spam section:

```toml
[mail]
max_message_bytes = 2000000
max_body_chars = 20000
```

See [configuration](docs/configuration.md) for credential sources, vault recovery limits, generic settings, and explicit migration of old configuration.

### Credentials

Credential resolution defaults to hidden prompt authentication. The IMAP password is never stored in TOML or accepted as a command-line argument. Stored credentials are opt-in:

```bash
python -m pip install 'postlatch[keyring]'  # optional OS keyring support
postlatch auth set
postlatch auth set --storage vault
postlatch auth status --verbose
postlatch auth change-passphrase
postlatch auth delete
```

`auth set` defaults to `--storage auto`, which uses an approved native OS keyring when available and otherwise fails with explicit options. It does not silently choose a file vault or prompt mode. The encrypted file vault uses a separate master passphrase and protects credentials at rest, not against malware running as the same user.

## Ordered rules and recipes

Rules are global unless `source_folders` narrows their scope. The rule ID is an ordinary identifier with no special meaning. A rule named `spam` is editable and removable like any other rule. No Spam rule is created during initialization or startup.

The shared recipe catalog is available from the CLI and the TUI:

```bash
postlatch rule recipe list --search spam
postlatch rule recipe show spam
postlatch rule recipe add spam --id spam --destination INBOX.Junk --source-folder INBOX
postlatch rule list
postlatch rule show spam
```

The Spam / scam recipe is an ordinary recipe rule. It preserves a conservative multi-signal detector using signals for unsolicited bulk, phishing or scams, identity deception, legitimate or expected mail, and safe automation. Strong legitimate evidence vetoes a match, and uncertain evidence is a non-match that allows later rules to run. Trusted authentication and provider evidence are used only when explicitly configured. The recipe has editable threshold options. Provider Spam markers alone are not sufficient to match.

Example `rules.toml`:

```toml
[rules]
schema = 5
default_match_at = 0.90

[[rules.rule]]
id = "spam"
enabled = true
type = "recipe"
recipe = "spam"
action = "move"
destination = "INBOX.Junk"
source_folders = ["INBOX"]

[rules.rule.options]
legitimate_veto_at = 0.80
phishing_match_at = 0.90

[[rules.rule]]
id = "delivery-status"
enabled = true
type = "header"
action = "move"
destination = "INBOX.System"
[[rules.rule.matcher]]
id = "daemon"
enabled = true
origin = "manual"
from_address = "mailer-daemon@example.org"
```

All enabled applicable Matchers are checked before JEV. The first matching Rule in file order wins, and JEV is constructed only when no Matcher matches. Fields in one Matcher condition are AND; enabled Matchers on a Rule are OR. Matchers carry stable IDs and `manual`, `learned`, or `migrated` provenance. A Rule may use JEV fallback, deterministic Matchers only, or a recipe. A matching `keep` action is terminal, just like `move` and `delete`.

Trusted evidence is configured in the rules file only after verifying the exact receiver or provider:

```toml
[rules.evidence]
trusted_authserv_ids = ["mx.example.org"]
trusted_provider_headers = ["X-Verified-Junk"]
```

See [unified rules](docs/rules.md) for the complete schema, matching, recipe options, learning, and migration behavior.

Manage deterministic conditions with `postlatch rule matcher list/add/edit/enable/disable/remove/revalidate`. Learning mode is per Rule (`off`, `review`, or `auto`, with `review` as the default). `postlatch rule learning` inspects local decisions and clears a candidate suppression. The learning store is separate from the rules file and defaults under `$XDG_STATE_HOME/postlatch/learning.sqlite3`.

## Preview and apply

```bash
postlatch rule preview INBOX --limit 10 --messages continue
postlatch rule preview --all-folders --limit 10
postlatch rule evaluate --folder INBOX --uid 43724
postlatch rule apply INBOX --limit 10 --messages pending
postlatch rule preview INBOX --messages outdated
postlatch progress list
postlatch doctor
```

Preview does not mutate mailbox messages, but it does persist per-message check history. Apply asks for confirmation by default, checks destinations, and applies the current rule plan to exact UIDs. Use `--rule ID` to evaluate one enabled rule. `--all-folders` skips non-selectable folders and Config Ledger. `--allow-delete` is required only when applying a configured Delete action. `clean FOLDER` remains a deprecated alias for preview or apply on one folder.

The local SQLite progress database stores both resumable run state and separate per-message check history. By default it is `$XDG_STATE_HOME/postlatch/progress.sqlite3`, or `~/.local/state/postlatch/progress.sqlite3` when `XDG_STATE_HOME` is unset. `--messages` selects `continue` (the default), `pending`, `outdated`, `errors`, or `all`. `--retry-errors` remains a compatibility alias for `--messages errors`; `--new-run` does not erase check history. The schema-3 to schema-4 upgrade imports useful existing Apply outcomes, but pre-upgrade Preview-only checks cannot be recovered and may require one final pass.

`postlatch progress reset FOLDER` requires confirmation and erases saved runs, their results, and check history for that folder and account. It does not change mailbox messages. See [rule runs](docs/cleaning.md) and [state and progress](docs/state.md).

## Migrate older configuration

Normal runtime configuration no longer accepts `[spam]`. Run explicit migration to inspect older schema-1 through schema-4 rule files and legacy Spam configuration:

```bash
postlatch rule migrate --preview
postlatch rule migrate --apply
```

Migration previews do not write files. Review every warning before applying. Legacy `not_spam` and `review` category actions are not recreated automatically. Legacy source folders and Spam policy/evidence settings are converted where applicable. If the preview proposes a Delete rule, applying that migration also requires `--allow-delete`; this authorizes creation of the rule and does not delete mail. Any later mailbox deletion still needs `rule apply --allow-delete`.

## Migrating from imapledger

Postlatch uses new `postlatch` configuration, data, and state directories. Startup never copies old data implicitly. Preview the local migration, review its path and credential statuses, then apply it:

```bash
postlatch migrate from-imapledger --preview
postlatch migrate from-imapledger --apply
```

The operation is copy-first and resumable. It retains legacy files and credentials, uses SQLite's backup API for progress and learning databases, and refuses to overwrite conflicting Postlatch data. It makes no IMAP connection and does not rename remote folders, messages, or rules. If interrupted, rerun preview and apply. Exact migrated data is recognized, while unrelated or differing destinations remain conflicts.

Only the configured authentication source and account are considered. Prompt mode does not search for stored credentials. Keyring migration copies and verifies the configured account in the Postlatch service while retaining the legacy entry. Vault migration copies and verifies the configured secret while retaining its legacy name and requires the existing vault passphrase. The existing passphrase is preserved even if it is shorter than the configured minimum. That minimum remains in effect for future vault creation and passphrase changes.

The legacy default vault maps to the Postlatch default path. An explicitly configured custom path remains custom; migration adds the Postlatch-namespaced secret there without deleting the legacy secret. See the [complete migration guide](docs/migrating-from-imapledger.md) for credential, rerun, and rollback details.

Identity migration copies rules without converting their schema. If the copied config contains `[spam]` or `rules.toml` uses schema 1 through 4, run the separate rule migration and review its preview before applying:

```bash
postlatch rule migrate --preview
postlatch rule migrate --apply
```

Existing Config Ledger messages with `X-Imapledger-*` headers remain readable; new snapshots use only `X-Postlatch-*`. The temporary `imapledger` executable calls the Postlatch CLI with a deprecation warning and is scheduled for removal in Postlatch 1.0.0. Python imports from `imapledger.*` are a breaking change. Postlatch does not ship an `imapledger` Python compatibility package.

## Configuration ledger and interactive console

The optional Config Ledger stores readable snapshots of small configuration files in an existing IMAP folder. Snapshots are not encrypted and are not a secret store. See [configuration ledger](docs/config-store.md).

Launch `postlatch ui` for mailbox browsing, rule evaluation, batch preview/apply, progress, diagnostics, and the Rules workbench. Press `R` to manage Rules, browse the searchable recipe catalog, and open each Rule's Matcher center for provenance, stale state, manual Matcher edits, lifecycle actions, and learning history. The workbench supports learning modes, scope, actions, recipe options, TOML preview, ordering, tests, and migration. System setup edits connection and credential settings only. See [interactive console](docs/ui.md).

## Troubleshooting and privacy

Start with the read-only protocol probe:

```bash
postlatch doctor --verbose
```

Diagnostics do not include passwords, raw authentication payloads, exception messages, raw server responses, or message bytes. Message-check history stores routing metadata and safe error codes, never message content. Verbose output and reports can still reveal folder names, account identifiers, UIDs, senders, and subjects, so redact them before sharing. Remote images are not fetched automatically by the TUI.

The offline cases in `eval/spam_cases.jsonl` are synthetic. Unit tests use fake IMAP and JEV collaborators and do not require a real mailbox.
