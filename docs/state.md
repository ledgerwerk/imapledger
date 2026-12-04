# Routing state and progress

The unified rules workflow stores both resumable run progress and persistent per-message check history in a local SQLite database. These are separate records with separate purposes. It does not use IMAP keywords for Spam, not-Spam, or review state. The former classification-state, review-queue, and per-message `explain` workflows have been removed. Existing mailbox keywords are not used or removed by rule migration.

## Progress database

The default database is `$XDG_STATE_HOME/postlatch/progress.sqlite3`, or `~/.local/state/postlatch/progress.sqlite3` when `XDG_STATE_HOME` is unset. Set `--progress-db PATH` on rule-run and progress commands to use another file.

```bash
postlatch progress list
postlatch progress show INBOX
postlatch progress errors INBOX
postlatch progress reset INBOX
postlatch rule apply INBOX --retry-errors
postlatch rule preview INBOX --new-run --messages all
```

The `runs` and `message_results` tables track execution identity, fixed UID bounds, cursor state, Apply outcomes, counters, and safe error codes. A run can resume only when its account, folder, UIDVALIDITY, rules fingerprint, mode, rule scope, and sort direction match. Changing a rule or scope cannot silently reuse an incompatible cursor. `--new-run` starts a fresh execution record but does not erase message-check history. `--retry-errors` is a compatibility alias for `--messages errors`; it requires Apply.

## Persistent message-check history

Progress database schema 4 adds the `message_checks` table. It records that a message was checked and supports explicit work queues without confusing a check with a mailbox mutation. `Preview` writes check history but does not change mail or add fake `message_results`. Apply continues to write its existing run results and also updates check history.

History is keyed by hashed account identity, source folder, UIDVALIDITY, UID, and rule scope. All-rules checks and single-rule checks are isolated. Sort order is not part of the key. The rules fingerprint identifies successful checks made under older rules as outdated without making them part of the default Continue queue.

| Queue      | Eligible message history                                            |
| ---------- | ------------------------------------------------------------------- |
| `continue` | No history row. This is the default.                                |
| `pending`  | The latest Preview found an action that has not been applied.       |
| `outdated` | A successful check has a different rules fingerprint.               |
| `errors`   | The latest check ended in an error.                                 |
| `all`      | Every message in the selected mailbox range, regardless of history. |

Previously known UIDs are filtered before body fetch and do not consume `--limit`. The limit counts eligible messages processed. `pending` Apply always fetches and evaluates again under current rules. No serialized Preview plan is reused.

The history table stores routing metadata and safe error codes only. It does not store message bodies, subjects, sender addresses, model prompts, or response text. Counts shown by the TUI come from the local database and are not guaranteed counts of messages still present on the server.

## Migration

Progress database schema 3 upgrades automatically to schema 4. The migration imports trustworthy existing Apply outcomes such as `no_match`, `kept`, and `already_there`. It does not import moved or deleted outcomes or attempt to reconstruct every historical error. Existing run and error data remains available through `message_results`.

Preview-only checks from before the upgrade were never persisted and cannot be recovered. After upgrading, old Preview-only mail may require one final pass. Subsequent Preview runs persist message-check history. The migration is additive and idempotent.

## Reset saved progress

`progress reset FOLDER` requires confirmation and deletes saved runs for that source folder, their `message_results` through the foreign-key cascade, and message-check history for the current account and folder. It does not connect to IMAP or change messages, flags, or keywords. The reset cannot be undone. Use `--progress-db PATH` to target a non-default database.

There is no `state reset` command for classification keywords. If legacy classification keywords remain in a mailbox, they are inert application data for the current rule runner. Configuration migration does not edit or delete them.

## Failure and privacy behavior

Ordinary per-UID failures are recorded and scanning may continue. An unconfirmed or ambiguous MOVE stops the run for reconciliation. Confirmed earlier actions are not rolled back. Processing across folders is not one transaction. Progress output contains operational metadata and safe error codes; it can still reveal folder names, UIDs, and account context, so review it before sharing.

See [Rule preview, apply, and progress](cleaning.md) for run limits, exact-message safeguards, and apply behavior.
