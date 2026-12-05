# Unified routing rules

`rules.toml` uses schema 5 for batch runs, exact-message evaluation, deterministic Matchers, and learning. It is the only user-facing mail automation configuration. Rules run in file order, and the first enabled matching Rule wins. If no Rule matches, mail remains in its current folder. Schema-4 files require explicit migration with `postlatch rule migrate`.

Rules apply to all selectable source folders by default. Set `source_folders` to restrict one rule. Config Ledger is excluded from routing sources and destinations. Rule IDs are ordinary identifiers: `id = "spam"` has no reserved behavior and can be edited, reordered, disabled, or removed. An absent or empty rules file creates no rule and performs no automatic action.

## Rule types and actions

| Type       | Behavior                                                                                                                                  |
| ---------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| `semantic` | Run the global deterministic Matcher tier first, then use the semantic evaluator and optional `match_at` threshold if no Matcher matches. |
| `header`   | Match deterministic message-header fields without a model call. At least one matcher is required.                                         |
| `recipe`   | Use a named evaluator from the shared recipe catalog, optionally with recipe-specific options.                                            |

A rule action is one of:

- `move` requires an existing `destination` mailbox.
- `keep` terminates evaluation and leaves the message in its current folder.
- `delete` permanently removes the message only after explicit apply-time authorization.

No action or destination is inferred from the rule ID. The model can provide evidence for matching, but cannot choose an action or destination or perform an IMAP operation.

A Rule owns stable, independently manageable Matchers. Each Matcher has an ID, enabled state, provenance (`manual`, `learned`, or `migrated`), and one condition. Fields inside a condition are AND; enabled Matchers attached to one Rule are OR. Supported fields include `from_address`, `from_domain`, `return_path`, `return_path_domain`, `list_id`, `auto_submitted`, `subject`, and `subject_prefix`. Values are normalized where appropriate, and subject comparisons are case-insensitive. There are no regular expressions or message-authored actions.

All enabled applicable Matchers are checked globally before semantic JEV evaluation. The first matching Rule in file order wins, and JEV is not constructed when a Matcher resolves the message. If no Matcher matches, semantic and recipe Rules use one bundled JEV fallback. Stale learned Matchers remain visible but are excluded from evaluation; revalidation updates their learned-for fingerprint after you review the changed classifier. Semantic identity uses its definition and effective threshold. Recipe identity uses the recipe ID, runtime revision, and effective validated options. Action and destination changes do not invalidate classification identity.

## Recipe catalog and Spam / scam

The same searchable, category-filtered recipe catalog is used by the CLI and TUI:

```bash
postlatch rule recipe list
postlatch rule recipe list --category Safety
postlatch rule recipe list --search spam
postlatch rule recipe show spam
postlatch rule recipe add spam --id spam --destination INBOX.Junk
```

Recipes materialize ordinary ordered rules. The recipe ID (`spam`) identifies the evaluator; the rule ID is a user-selected identifier with no special meaning. No Spam rule is created automatically. The Spam / scam recipe is a conservative multi-signal detector, not a single semantic question. It combines unsolicited-bulk, phishing/scam, identity-deception, legitimate/expected, and safe-automation signals with trusted authentication and provider evidence. Strong legitimate evidence vetoes a match. Phishing can match at high confidence; identity deception, bulk mail, and provider evidence need corroboration. Uncertain evidence is a non-match, so later rules can run. Provider or subject markers alone do not match.

The recipe exposes threshold options including `legitimate_veto_at`, `phishing_match_at`, `identity_deception_at`, `unsolicited_bulk_at`, `action_safe_at`, and `provider_junk_support_at`. Defaults are conservative. Use `rule recipe show spam` to inspect the option descriptions and defaults. A recipe match uses the configured rule action, like any other match.

## Schema-5 example

The default rules file is `$XDG_CONFIG_HOME/postlatch/rules.toml`, or `~/.config/postlatch/rules.toml` when `XDG_CONFIG_HOME` is unset. A custom `--config PATH` uses the sibling `rules.toml`.

```toml
[rules]
schema = 5
default_match_at = 0.90


[rules.learning]
default_mode = "review"
min_semantic_confidence = 0.95
min_candidate_confidence = 0.90
min_safe_probability = 0.95
min_exclusive_probability = 0.95
max_learning_calls_per_run = 20

discovery_min_support = 2
max_discovery_checks_per_run = 20
[rules.evidence]
trusted_authserv_ids = ["mx.example.org"]
trusted_provider_headers = ["X-Verified-Junk"]

[[rules.rule]]
id = "spam"
enabled = true
type = "recipe"
recipe = "spam"
action = "move"
destination = "INBOX.Junk"
source_folders = ["INBOX"]
learning = "off"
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

[[rules.rule]]
id = "receipts"
enabled = true
type = "semantic"
action = "keep"
definition = "Purchase receipts and order confirmations"
match_at = 0.93
learning = "auto"
```

Only add trusted evidence identifiers after verifying that the named receiver or provider inserts them. Authentication results and headers are otherwise untrusted message evidence. Source and destination mailbox names are exact and server-specific. postlatch does not create folders. MOVE requires server support; no COPY and EXPUNGE fallback is used.

## Manage and evaluate rules

```bash
postlatch rule list
postlatch rule show spam
postlatch rule add receipts --type semantic --action move \
  --destination INBOX.Receipts --description "Purchase receipts and order confirmations"
postlatch rule edit receipts --learning auto
postlatch rule matcher list receipts
postlatch rule matcher add receipts --id shop-receipts --from-domain shop.example.org
postlatch rule matcher disable receipts shop-receipts
postlatch rule matcher revalidate receipts learned-1234
postlatch rule evaluate --folder INBOX --uid 43724
postlatch rule learn spam --folder INBOX.Junk --uid 43724 --preview
postlatch rule learn spam --folder INBOX.Junk --uid 43724
postlatch rule learning receipts
postlatch rule matcher remove receipts learned-1234 --suppress
postlatch rule learning receipts --clear-suppression sha256:<candidate-fingerprint>
postlatch rule remove receipts
```

`rule add` creates a global Rule unless `--source-folder` is supplied. A Rule's enabled Matchers are checked globally before JEV fallback. Conditions within one Matcher are AND; Matchers attached to a Rule are OR. `rule evaluate` reports the classifier, Matcher provenance, skipped semantic evaluations, and JEV details for one exact folder and UID without applying actions. Matcher `add` creates a manual Matcher locally and does not call JEV. Learned Matchers record their Rule-definition fingerprint; they remain active but show stale status after relevant Rule changes until you explicitly revalidate them.

Learning modes (`off`, `review`, `auto`) control configured background learning during batch processing. A semantic Rule with no per-Rule setting uses `rules.learning.default_mode` (default `review`). A recipe Rule with no `learning` key defaults to `off`, even when the global default is `review`, preserving existing recipe behavior. Set `learning = "review"` or `"auto"` on a recipe Rule to opt into background learning. The global `min_semantic_confidence` threshold applies to semantic and recipe classifiers.

During a rule run, `review` records candidate proposals for inspection. `auto` merges a Matcher only when candidate confidence, generalization safety, and competing-Rule exclusivity meet the configured thresholds and the batch apply completes successfully. Exclusivity considers enabled JEV-backed Rules whose source scopes overlap the target Rule's future scope. DELETE Rules must have `learning = "off"`; explicit review or auto modes are rejected, and DELETE Rules are not eligible for learning. Preview-only runs do not persist automatic Matchers.

Manual learning with the TUI `l` workflow or `rule learn` is separate from background learning and remains available when a Rule's learning mode is `off`. It can target semantic or JEV-backed recipe Rules, including Spam. Manual proposals use the configured candidate-confidence, generalization-safety, and exclusivity thresholds. Competitors are enabled JEV-backed Rules with source scopes overlapping the target Rule's future scope, even when they do not apply to the example folder. CLI and TUI previews show competing-Rule exclusivity. The CLI asks before saving unless `--preview` is used (which does not save) or `--yes` is supplied. The example message can be outside the target Rule's source scope. Learning only updates the Rule's deterministic Matcher configuration; it does not move or delete the example. Review proposals require explicit human acceptance, and header-only and DELETE Rules are not learnable.
The local learning cache and history database defaults to `$XDG_STATE_HOME/postlatch/learning.sqlite3`, or `~/.local/state/postlatch/learning.sqlite3`. Removing a learned Matcher with `--suppress` prevents that candidate from being proposed again. Use `rule learning` to inspect history and `--clear-suppression` to reverse that choice.

## Discover deterministic Matchers

In the Rules workbench, start `X` and choose **Discover Matchers**. Discovery uses the ordinary JEV classification path, groups repeated classifications, and checks a bounded number of deterministic candidate groups. The default minimum support is two messages, and `max_discovery_checks_per_run` defaults to 20 group-level JEV checks. The run form offers bounded per-folder message limits of 5,000 and 10,000.

Discovery is read-only with respect to mailbox actions and `rules.toml`. It never adds a Matcher automatically, including when a Rule uses `learning = "auto"`. It records the run's progress checks and pending proposals in the local learning database at `$XDG_STATE_HOME/postlatch/learning.sqlite3` (or `~/.local/state/postlatch/learning.sqlite3`). Stored examples contain folder/UID references, sender, subject, and bounded classification metadata, never message bodies.

Review pending proposals from Jobs with `S`, from the Rules workbench with `S` for all Rules, or with `s` for the selected Rule. Use `j`/`k` to select a proposal and Enter to inspect its deterministic condition, confidence, support, and metadata-only examples. Use `h`/`l` to choose an example and `e` to open that message read-only. Press `a` to accept or `x` to reject and suppress the identical candidate. Opening an example does not route it.

Acceptance revalidates the current Rule fingerprint and action, Matcher eligibility, priority conflicts, and duplicates before adding a learned Matcher to `rules.toml`. Rejection suppresses the same candidate from future learning and discovery. An accepted Matcher is checked before JEV and can avoid later semantic calls; it becomes stale if the classification definition changes. Background `review`/`auto` learning remains a separate processing behavior. Only explicit acceptance of a persisted discovery suggestion writes its Matcher to the rules file.

## Preview, apply, and deletion safety

```bash
postlatch rule preview INBOX --limit 10 --sort oldest --messages continue
postlatch rule preview INBOX --messages pending
postlatch rule preview INBOX --messages outdated
postlatch rule apply INBOX --limit 100 --messages pending
postlatch rule preview INBOX --messages all
postlatch rule apply --all-folders --limit 10
# Only when you intentionally configured a matching Delete action:
postlatch rule apply INBOX --allow-delete
```

Preview does not mutate mailbox messages, but it does persist per-message check history. Apply performs source and destination preflight and asks for confirmation unless `--yes` is supplied. A Delete action has a separate authorization gate: explicitly pass `--allow-delete`. `--yes` skips only the confirmation prompt and does not authorize deletion. Apply executes the plan for exact UIDs after checking the rules fingerprint, UIDVALIDITY, source membership, and configured action. A destination equal to the source is recorded as already there without a MOVE. Preflight is best-effort rather than transactional. Confirmed earlier actions are not rolled back if a later message fails; ambiguous MOVE results stop for reconciliation.

`--rule ID` limits evaluation to one enabled rule. `--messages continue` is the default and processes only messages without check history. `pending` re-evaluates Preview actions, `outdated` rechecks successful checks made under older rules, `errors` retries failed checks, and `all` deliberately re-evaluates the selected mailbox range. Each queue is scoped by account, folder, UIDVALIDITY, and all-rules or single-rule scope. Previously checked UIDs are skipped before body fetch and do not consume `--limit`.

A changed rules fingerprint makes prior successful checks available under `outdated`; it does not send them back through `continue`. `--new-run` starts a fresh execution record but does not erase check history. `--retry-errors` remains a compatibility alias for `--messages errors`, requires Apply, and cannot be combined with a different message queue. `clean FOLDER` remains a deprecated alias for preview/apply on one folder. See [rule-run processing and history](cleaning.md) and [routing state and progress](state.md) for queue details and migration behavior.

## Explicit migration

Schema-1, schema-2, schema-3, and schema-4 rules files require explicit conversion:

```bash
postlatch rule migrate --preview
postlatch rule migrate --apply
```

The preview reports the source schema, converted rules, and warnings without writing. Schema-2 fallback destinations are dropped because unmatched mail now stays in place. Older Spam rule types become ordinary recipe rules. If migration would create any Delete rule, `--apply` also requires `--allow-delete`. Schema-4 `match_any` conditions become identified `migrated` Matchers, and existing Rule behavior is preserved. Applying a rules-only migration writes schema 5 to `rules.toml`.

Legacy `[spam]` configuration is also migration-only. Normal configuration loading rejects it with guidance to run `rule migrate`. When an old Spam action is configured, migration can transfer its destination, source folders, thresholds, and trusted evidence to a regular Spam recipe rule. It does not create a Spam rule if no old Spam action was configured. Legacy `not_spam` and `review` actions are not migrated automatically; create separate rules if that behavior is still wanted. Review preview warnings carefully. If the migration includes a Delete action, the configuration migration also requires `--allow-delete` to apply. See [configuration](configuration.md) for details.

## TUI workbench

Run `postlatch ui` and press `R` to open the Rules workbench. An empty ruleset explains that no automatic actions are configured. The workbench supports recipe discovery, Rule editing and ordering, learning modes, Matcher provenance and stale state, manual Matcher lifecycle operations, learned Matcher revalidation, learning history/suppression, TOML preview, read-only tests, full-pipeline evaluation, explicit migration, and confirmed removal. Delete actions remain subject to separate authorization when applying. See [Interactive console](ui.md).
