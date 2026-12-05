# Interactive mail and rule workbench

Start the prompt_toolkit interface with:

```bash
postlatch ui
```

postlatch has one interactive frontend: the keyboard-first `prompt_toolkit` workbench launched by `postlatch ui`. The interface shares application services and does not require a mouse.

## Workspaces and navigation

| Key | Workspace     |
| --- | ------------- |
| `1` | Mail          |
| `2` | Rules         |
| `3` | Jobs          |
| `4` | Config Ledger |
| `5` | System        |

Use `j` and `k` or the arrow keys to navigate lists. In Mail, Tab and Shift-Tab (or Left and Right) change panels. Use `g` and `G` for first and last items where available, and PageUp and PageDown to move through longer Mail views. `?` opens help; `:` opens the command palette. In the palette, type to filter and use Up and Down to select. Escape closes an overlay. `q` quits when no rule job is running.

The footer shows available actions for the current context. Keys can have different meanings in different workspaces. In Jobs, `s` requests a cooperative stop. In a Rules learning preview, `s` saves the proposal.

## Connection

From Mail, press `s` to connect. With prompt authentication, enter the IMAP password. With vault authentication, enter the vault passphrase to unlock the stored IMAP credential. With keyring authentication, the application connects without a secret prompt. Secret entry is masked. If configuration or credentials are missing, use System (`5`) to set them up.

System also provides explicit disconnect, local configuration reload, Doctor diagnostics, and credential management. Session-changing actions and quitting are blocked while a rule job is running or stopping. Open Jobs (`3`) and request a stop with `s`; wait for the job to finish before changing the session.

## Mail and safety

Opening a message is read-only and uses IMAP `BODY.PEEK`. Cursor movement does not run JEV or evaluate rules. Opening mail does not automatically fetch remote images. Use `c` on an opened message to evaluate rules, `e` to explain an existing evaluation, and `a` to review an applicable action. Mutating actions require appropriate confirmation and backend safety checks.

In the folder panel, `n` creates a folder, `F2` renames a folder, and `D` deletes an empty folder after confirmation. INBOX cannot be renamed or deleted. Server-side races are still possible when deleting a folder.

Use `x` to preview rules on the selected folder and `X` to configure a multi-folder rule run. Jobs tracks execution runs and supports cooperative stopping. Use `i` for eligible embedded-image analysis and `I` to review remote-image loading. Remote requests can reveal your network address to external hosts and are not made automatically.

## Rule-run message queues

The `X` form asks which messages to process, not whether to resume an internal run. The default is `Continue`.
Use `j` and `k` to move through fields and `h` and `l` to change the selected queue. All queues are available in Preview and Apply.

| Form label         | Work queue                                                           |
| ------------------ | -------------------------------------------------------------------- |
| `Continue`         | Messages with no prior check history.                                |
| `Pending actions`  | Re-evaluate messages whose Preview found an unapplied action.        |
| `Recheck outdated` | Re-evaluate successful checks made under older rules.                |
| `Retry errors`     | Re-evaluate messages whose latest check failed.                      |
| `Recheck all`      | Deliberately re-evaluate all messages in the selected mailbox range. |

The form shows local `Checked`, `Outdated`, `Pending`, and `Errors` counts when available. They are read from the progress database without scanning the mailbox and may include UIDs no longer present on the server. Preview does not mutate mail, but it does update per-message check history. A new execution record does not erase that history.

## Rules and Config Ledger

Rules (`2`) provides rule, Matcher, recipe, learning, migration, and testing workflows. Config Ledger (`4`) provides snapshot browsing, diffs, pushes, and pull previews. Pulls can overwrite local files and require confirmation. Applying a pull to the active configuration reloads the session and disconnects it.

Matcher discovery is available from the `X` rule-run form. It scans read-only, writes pending suggestions only to the local learning database, and never modifies `rules.toml`, even for `learning = "auto"`. In Jobs, press `S` to jump from a discovery run with proposals to the review queue. In Rules, `S` opens all pending suggestions and `s` filters to the selected Rule. Enter opens a proposal; `h`/`l` browse its examples, `e` opens the selected message read-only, `a` explicitly accepts the deterministic Matcher, and `x` rejects and suppresses it.

The command palette and contextual help expose actions for the current workspace. Consult the CLI help for noninteractive operations and their options.
