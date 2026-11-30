# Interactive mail and rule workbench

Launch the terminal interface with:

```bash
imapledger ui
```

The TUI is the interactive frontend for mailbox browsing, unified rules, progress, diagnostics, credentials, configuration, and Config Ledger. It shares application operations with the CLI and does not shell out to CLI subprocesses. Startup is disconnected and does not resolve credentials. Opening a message uses read-only `BODY.PEEK`; it does not mark mail seen, fetch remote images, render HTML, or open attachments.

## Keyboard shortcuts

| Key                    | Action                                                                |
| ---------------------- | --------------------------------------------------------------------- |
| Left / `H`             | Focus the previous pane                                               |
| Right / `L`            | Focus the next pane                                                   |
| Tab / Shift+Tab        | Cycle focus through panes                                             |
| Enter                  | Open the highlighted folder or message                                |
| `n`                    | Create a folder in the folder pane                                    |
| `F2`                   | Rename the highlighted non-INBOX folder                               |
| `D`                    | Delete the highlighted empty folder after confirmation                |
| Up / Down or `k` / `j` | Move through folders or messages; scroll detail                       |
| Home / End             | Move to the first or last item or top or bottom of detail             |
| PageUp / PageDown      | Page through the focused pane                                         |
| `x`                    | Preview rules on 10 messages in the selected folder                   |
| `X`                    | Open multi-folder rule preview/apply options                          |
| `c`                    | Evaluate rules for an opened message                                  |
| `e`                    | Explain the current evaluation without rerunning it                   |
| `l`                    | Learn a Matcher for a semantic or JEV-backed recipe Rule              |
| `a`                    | Apply an actionable MOVE or authorized DELETE plan after confirmation |
| `R`                    | Open the unified Rules workbench                                      |
| `p`                    | Inspect routing progress                                              |
| `d`                    | Open system diagnostics (Doctor)                                      |
| `s`                    | Open System for setup, connection, credentials, and config            |
| `:`                    | Open Command Center and search available operations                   |
| `G`                    | Open Config Ledger                                                    |
| `i` / `I`              | Analyze embedded images / review remote images when present           |
| `r`                    | Refresh                                                               |
| `h` / `?`              | Open keyboard help                                                    |
| `q`                    | Quit                                                                  |

The bottom shortcut bar reflects the focused folder, message-list, or message-detail pane and current message state. It hides actions that are not applicable, such as evaluation before a message is opened or Apply when there is no actionable plan. Press `h` or `?` for the complete list.

Folder pane: Open, create, rename, delete empty, preview, rules, and refresh actions appear when applicable. Message list: evaluation and image actions appear only after opening a message, and only when their state is available. Message detail: scroll actions replace message-list navigation, while evaluation and image actions remain context-dependent.

The focused pane has a highlighted border. Pane navigation follows the widget currently holding focus, including focus reached with the mouse.

## Folder management

The folder pane shows `n` when connected, `F2` for a highlighted folder that can be renamed, and capital `D` for a highlighted folder that can be deleted. Lowercase `d` remains Doctor. INBOX cannot be renamed or deleted. Folder-management actions run against the server, not cached message counts.

`n` creates a folder using the server's hierarchy delimiter; creation does not subscribe to it automatically. `F2` renames a leaf within its current parent. A server may rename known descendants with the folder, so the confirmation dialog warns when the folder has children.

`D` only deletes empty folders. The operation checks live message status and child folders immediately before deletion, then verifies the server result. IMAP cannot make this check and delete atomic, so another client could add a message between the final check and deletion. The confirmation dialog focuses Cancel first; Enter cancels, and deletion requires moving focus to the explicit confirmation button. A rejected mutation leaves the displayed folder catalog unchanged.

## Popup keyboard navigation

Popups show a keyboard hint. Use Tab and Shift+Tab to move through visible, enabled controls. Lists and tables support arrow-key selection, and Enter activates the focused control. Escape cancels or closes the popup when supported. Secret entry fields are cleared when their dialog is cancelled.

Confirmation screens focus Cancel or Close first. Enter activates only the focused control, so it does not confirm a destructive or committing action by default. Move focus to the explicit action before confirming. While a popup is open, its keyboard navigation takes precedence over main-pane shortcuts; outside popups, `H` and `L` still move between panes.

## Rule preview and apply

`x` previews the next 10 messages in the selected real folder. Preview is read-only. `X` opens rule-run options for selecting one or more folders or all selectable folders, setting a limit and choosing oldest or newest order (oldest by default), and choosing preview or apply. Config Ledger and non-selectable folders are excluded. Apply performs read-only preflight before explicit confirmation and shows whether Delete actions are authorized. The job screen streams safe results and supports cooperative cancellation.

Batch work uses the same rule-run operation as the CLI. Apply rechecks source and MOVE destinations, current rules, UIDVALIDITY, exact UIDs, and progress identity before executing actions. No-match and KEEP leave messages in place. A message already in its destination is reported as already there without MOVE.

## Evaluate and explain one message

Press `c` with an opened message to evaluate the ordered rules. The analysis panel shows Rule results, semantic confidence where available, whether classification came from a deterministic Matcher or JEV, Matcher provenance, skipped semantic evaluations, the first matching Rule, action, and destination when applicable, plus whether outcome is MOVE, KEEP IN PLACE, DELETE, or ALREADY THERE. Evaluation is read-only.

Press `e` to explain the existing evaluation. It does not send a second model request or reevaluate. If no evaluation exists yet, the screen tells you to press `c`. Press `a` to confirm the current MOVE or authorized Delete plan. The confirmation names the source folder, exact UID, winning rule, and action, and is bound to the plan shown when it opened. Stale rules, UIDVALIDITY, or message identity fail closed.

## Rules workbench and learning

Press `R` to open the schema-5 Rules workbench. Rules are global by default, and an empty workbench clearly states that no automatic actions are configured. Browse the shared recipe catalog with search and category filters, then edit the Rule ID, scope, action, destination, definition, learning mode, and advanced recipe options. DELETE Rules force learning off, disable the selector, and explain that learning is unavailable; leaving DELETE selects review rather than restoring auto. Open a Rule's Matcher center to browse provenance and stale status, add or edit manual Matchers, enable/disable, remove, and revalidate learned Matchers. Preview the resulting TOML before saving. The workbench also supports priority changes, read-only tests, full-pipeline evaluation, explicit migration of older rule files, learning history/suppression controls, and confirmed Rule removal. The global Matcher tier runs before JEV fallback; otherwise mail stays in place. Spam is an ordinary recipe, never an automatic or reserved Rule.

Press `l` with a message selected to choose an existing semantic or JEV-backed recipe Rule, including Spam, and preview a deterministic Matcher proposal. The screen names the target classifier and source scope, warns when the example is outside that scope, and shows competing-Rule exclusivity based on overlapping future scopes. Learning failures show safe actionable messages without exposing raw model payloads or secrets. Saving changes only the rules file after fit, safety, duplicate, conflict, and stale-fingerprint checks; the example message is not routed, moved, or deleted. A review proposal has an explicit `Save reviewed Matcher` action, while Close is the safe default focus. Header-only and DELETE Rules cannot be learned. Config Ledger cannot be a learning source.

`clean FOLDER` is a deprecated CLI adapter, not a separate TUI workflow. The TUI has no Legacy Clean screen or binding.

## System, operations, and privacy

`s` opens System for connection setup, effective-config inspection, explicit connect/disconnect, and credential workflows. Setup edits IMAP connection and authentication settings only; it has no mail automation or Spam controls. Secrets are not shown in forms or operation output. `:` opens Command Center, which searches the operation inventory and explains unavailable requirements. `G` opens Config Ledger for snapshots, diffs, pulls, and pushes. Pull previews bind the target and snapshot hashes; overwrites require explicit confirmation.

The visual-content panel counts embedded images and remote HTML image references locally. `i` explicitly analyzes eligible embedded images; results are informational and do not affect routing. Remote images are never fetched automatically. `I` opens a cancel-default confirmation; loading can reveal the user's network address to external hosts. Requests use strict HTTPS, DNS/IP, redirect, timeout, and response-size checks. URLs and downloaded bytes are not persisted.
