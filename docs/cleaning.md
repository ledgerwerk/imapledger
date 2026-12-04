# Rule preview, apply, and progress

The schema-5 rule runner checks all enabled applicable Matchers before JEV fallback, then previews or applies ordered Rules to selected mail folders. Preview does not mutate mailbox messages, but it does persist local check history. Apply is explicit, confirmation-gated by default, and uses exact UIDs after preflight. No-match and `keep` leave mail in place; a destination equal to the source is reported as already there without MOVE. Run telemetry reports Matcher and JEV classifications and avoided JEV calls.

## Select a folder scope

```bash
postlatch rule preview INBOX.Junk --limit 10
postlatch rule preview INBOX.Junk --rule newsletters --sort newest
postlatch rule preview --all-folders --limit 10

postlatch rule apply INBOX.Junk --limit 10
postlatch rule apply INBOX.Junk --rule newsletters --yes
postlatch rule apply --all-folders --limit 10
```

Use exactly one folder or `--all-folders`. All-folder runs skip non-selectable folders and Config Ledger. `--limit` bounds work per folder, and `--sort` chooses oldest-first or newest-first mailbox-local UID order. `--rule ID` evaluates only the selected enabled rule. Apply asks for confirmation unless `--yes` is supplied. The deprecated `clean FOLDER` command is an alias for a one-folder preview or apply.

Delete is an ordinary rule action but has a separate safety gate. An apply that may execute a Delete action must include `--allow-delete`. `--yes` skips only the confirmation prompt and does not authorize deletion. The TUI also requires explicit delete authorization.

## Message selection and check history

Every message queue uses persistent local history keyed by account, source folder, UIDVALIDITY, and rule scope. Sort order is independent of this history. The `--limit` value counts eligible messages processed. Previously checked UIDs are filtered before body fetch, do not consume the limit, and do not trigger classification.
CLI run summaries distinguish eligible messages processed from UIDs discovered and skipped from history. Skipped UIDs do not count as processed.

Use `--messages` with `rule preview`, `rule apply`, or the deprecated `clean` compatibility command:

| Queue      | Meaning                                                                       |
| ---------- | ----------------------------------------------------------------------------- |
| `continue` | Process messages with no history row. This is the default.                    |
| `pending`  | Re-evaluate messages whose Preview found an action that has not been applied. |
| `outdated` | Re-evaluate successful checks made under a different rules fingerprint.       |
| `errors`   | Retry messages whose latest check ended in an error.                          |
| `all`      | Deliberately re-evaluate every message in the selected mailbox range.         |

`Continue` skips checked, pending, error, and outdated history. Changed rules do not send every previously checked message back into the normal queue. Select `outdated` explicitly to inspect those messages.

```bash
postlatch rule preview INBOX --limit 1000 --messages continue
postlatch rule apply INBOX --limit 100 --messages pending
postlatch rule preview INBOX --messages outdated
postlatch rule preview INBOX --messages all
```

Preview does not change mailbox messages, but it does persist per-message check history. It never writes fake Apply results. Pending Apply fetches and evaluates a message again under current rules, then validates and performs the current action. Preview decisions are not cached as executable plans.

`--retry-errors` remains as a compatibility alias for `--messages errors`. The flag requires Apply and cannot be combined with a different `--messages` queue. `--new-run` starts a fresh execution record but does not erase check history. Use `--messages all` to intentionally re-evaluate previously checked mail.

## Run progress and migration

The local SQLite progress database defaults to `$XDG_STATE_HOME/postlatch/progress.sqlite3`, or `~/.local/state/postlatch/progress.sqlite3` when `XDG_STATE_HOME` is unset. Override it with `--progress-db PATH`. Account identity is hashed. The database stores run bookkeeping and routing metadata, not credentials or message content.

```bash
postlatch progress list
postlatch progress show INBOX.Junk
postlatch progress errors INBOX.Junk
postlatch progress reset INBOX.Junk
postlatch rule apply INBOX.Junk --retry-errors
postlatch rule preview INBOX.Junk --new-run --messages all
```

Run progress and message check history serve different purposes. Runs and `message_results` track execution identity, Apply outcomes, counters, and cursor state. `message_checks` tracks whether each message was checked and which explicit queue it belongs to. Both records are scoped by account, folder, and UIDVALIDITY. Single-rule check history is separate from all-rules history.

The progress database's schema-3 to schema-4 upgrade imports trustworthy existing Apply outcomes such as `no_match`, `kept`, and `already_there`. It does not import moved or deleted outcomes or attempt to reconstruct every historical error. Preview-only results from before this upgrade were never stored and cannot be recovered. After upgrading, old Preview-only mail may require one final pass; subsequent Preview runs persist check history.

Apply continues to checkpoint safe outcomes as processing proceeds. New UIDs arriving after a run starts do not extend its fixed high-watermark. UIDVALIDITY changes isolate the old history from the new mailbox identity. Ordinary per-UID errors are recorded and scanning can continue. An unconfirmed or ambiguous MOVE stops for reconciliation. Confirmed earlier actions are not rolled back. Separate folders are not one cross-folder transaction.

## Reset saved progress

`progress reset FOLDER` requires confirmation and deletes that folder's saved runs, their `message_results`, and all checked-message history for the current account and folder. It does not connect to IMAP or change messages, flags, or keywords. The reset cannot be undone. Use `--progress-db PATH` to target a non-default database.

## Mutation safety

Apply checks the source and configured MOVE destinations read-only before processing. Destinations must already exist, cannot be the source or Config Ledger, and must support IMAP MOVE. Each mailbox session is bound to one source folder. Before mutation, postlatch validates the current rules fingerprint, UIDVALIDITY, live UID membership, and exact configured action. It never creates folders or falls back to COPY and EXPUNGE. Delete uses the exact-message deletion path and requires explicit authorization.

Preflight is best-effort, not a transaction. Server capabilities or mailbox state can change afterward. Ambiguous moves stop instead of guessing whether mail moved. Use `--verbose` for safe IMAP operation progress. `--debug` prints local traceback frames and exception class names without exception payloads.

See [Unified routing rules](rules.md) for schema, migration, matching, and no-match behavior, and [Routing state and progress](state.md) for the local progress database.
