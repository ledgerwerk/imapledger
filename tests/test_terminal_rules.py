from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace

from imapledger.routing_actions import RuleAction
from imapledger.routing_models import (
    MatcherOrigin,
    RoutingPlan,
    RoutingRule,
    RuleMatcher,
    RuleSet,
    RuleType,
)
from imapledger.rules import RuleMatch
from imapledger.terminal.actions import action_for_key
from imapledger.terminal.app import TerminalRuntime
from imapledger.terminal.components.confirm import confirm_fragments
from imapledger.terminal.effects import EffectEvent
from imapledger.terminal.events import (
    RuleLearningOutcome,
    RuleLearningRequest,
    RuleMigrationApplyRequest,
    RuleMutationOutcome,
    RuleMutationRequest,
    RuleTestOutcome,
    RuleTestRequest,
)
from imapledger.terminal.reducer import reduce, reduce_event
from imapledger.terminal.state import (
    ConfirmOverlay,
    EditorOverlay,
    MailPanel,
    MenuOverlay,
    MessageRef,
    UiMode,
    WorkbenchState,
    Workspace,
)


def _rule(rule_id: str = "primary", *, matchers: tuple[RuleMatcher, ...] = ()) -> RoutingRule:
    return RoutingRule(
        id=rule_id,
        enabled=True,
        type=RuleType.SEMANTIC,
        action=RuleAction.KEEP,
        definition="Classify this message.",
        matchers=matchers,
    )


def _mail_state(*, rules: RuleSet | None = None) -> WorkbenchState:
    ref = MessageRef("account-hash", "INBOX", 42, 17)
    detail = SimpleNamespace(
        folder=ref.folder,
        uidvalidity=ref.uidvalidity,
        item=SimpleNamespace(uid=ref.uid, message=object()),
    )
    return WorkbenchState(
        workspace=Workspace.MAIL,
        mail_panel=MailPanel.DETAIL,
        opened_message=ref,
        opened_detail=detail,
        routing_rules=rules or RuleSet((_rule(),)),
        rule_service_available=True,
    )


def _rules_state(*, rules: RuleSet | None = None, view: str = "list") -> WorkbenchState:
    return WorkbenchState(
        workspace=Workspace.RULES,
        routing_rules=rules or RuleSet((_rule(),)),
        rule_service_available=True,
        rules_view=view,
    )


class _RulesReceiver:
    def __init__(self) -> None:
        self.rules = None

    def set_rules(self, rules: RuleSet) -> None:
        self.rules = rules


def test_saved_rules_are_synchronized_with_live_mail_services() -> None:
    rules = RuleSet((_rule(),))
    analysis = _RulesReceiver()
    actions = _RulesReceiver()
    runtime = TerminalRuntime.__new__(TerminalRuntime)
    runtime.session = SimpleNamespace(
        routing_rules=None,
        analysis_service=analysis,
        action_service=actions,
    )

    runtime._sync_rules(rules)

    assert runtime.session.routing_rules is rules
    assert analysis.rules is rules
    assert actions.rules is rules


def test_rule_editor_validates_toml_and_emits_only_a_rules_effect() -> None:
    opened = reduce(_rules_state(), "rules.new")
    assert opened.state.mode is UiMode.MENU
    assert isinstance(opened.state.overlay, MenuOverlay)

    editor = reduce(opened.state, "overlay.select")
    assert editor.state.mode is UiMode.EDIT
    assert isinstance(editor.state.overlay, EditorOverlay)
    assert editor.state.overlay.multiline
    assert action_for_key("enter", editor.state) is None
    assert action_for_key("c-s", editor.state).id == "editor.submit"

    invalid = reduce(editor.state, "editor.submit", 'id = "bad id"')
    assert invalid.effects == ()
    assert invalid.state.mode is UiMode.EDIT
    assert "Rule editor:" in invalid.state.status
    assert invalid.state.overlay.validation_error

    valid_text = '''type = "semantic"
id = "new-rule"
enabled = true
action = "keep"
source_folders = []
learning = "review"
definition = """Classify this message."""
match_at = 0.90
'''
    saved = reduce(editor.state, "editor.submit", valid_text)
    request = saved.effects[0].payload
    assert saved.effects[0].kind == "rules.mutate"
    assert isinstance(request, RuleMutationRequest)
    assert request.operation == "rule.add"
    assert request.replacement.id == "new-rule"
    assert saved.state.rule_operation_running


def test_rule_mutation_result_refreshes_rules_and_invalidates_old_evaluation() -> None:
    old_rules = RuleSet((_rule(),))
    state = replace(
        _rules_state(rules=old_rules),
        evaluation=object(),
        evaluation_ref=MessageRef("account-hash", "INBOX", 42, 17),
        evaluation_generation=4,
        rules_scroll=5,
    )
    started = reduce(state, "rules.toggle")
    request = started.effects[0].payload
    changed_rule = replace(old_rules.rules[0], enabled=False)
    updated_rules = RuleSet((changed_rule,))
    event = EffectEvent(
        "rules.mutate",
        request,
        started.effects[0].token,
        RuleMutationOutcome(updated_rules, changed_rule.id, "Rule primary disabled."),
    )

    completed = reduce_event(started.state, event)
    assert completed.state.routing_rules is updated_rules
    assert completed.state.rules_generation == state.rules_generation + 1
    assert completed.state.evaluation is None
    assert completed.state.evaluation_ref is None
    assert not completed.state.rule_operation_running
    assert completed.state.rules_scroll == 0
    assert completed.state.status == "Rule primary disabled."


def test_recipe_catalog_opens_a_multiline_rule_editor() -> None:
    state = _rules_state()
    catalog = reduce(state, "rules.recipes")
    assert catalog.state.rules_view == "recipes"

    editor = reduce(catalog.state, "rules.select")
    assert editor.state.mode is UiMode.EDIT
    assert isinstance(editor.state.overlay, EditorOverlay)
    assert editor.state.overlay.kind == "rules.rule-editor"
    assert 'recipe = "' in editor.state.overlay.initial_value


def test_matcher_editor_creates_manual_matcher_without_running_mail_actions() -> None:
    state = _rules_state(view="matchers")
    opened = reduce(state, "rules.matchers.new")
    saved = reduce(
        opened.state,
        "editor.submit",
        'id = "sender-match"\nenabled = true\nfrom_address = "alice@example.org"\n',
    )

    request = saved.effects[0].payload
    assert saved.effects[0].kind == "rules.mutate"
    assert request.operation == "matcher.add"
    assert request.replacement.origin is MatcherOrigin.MANUAL
    assert request.replacement.match.from_address == "alice@example.org"
    assert not saved.state.action_running


def test_rule_test_is_read_only_and_rejects_a_message_changed_while_running() -> None:
    state = _rules_state()
    mail_state = replace(
        state,
        workspace=Workspace.RULES,
        opened_message=_mail_state().opened_message,
        opened_detail=_mail_state().opened_detail,
    )
    started = reduce(mail_state, "rules.test")
    request = started.effects[0].payload
    assert isinstance(request, RuleTestRequest)
    assert request.rule_id == "primary"
    assert started.effects[0].kind == "rules.test"

    plan = RoutingPlan(
        folder="INBOX",
        uid=17,
        rule_results=(),
        winner_rule_id=None,
        destination=None,
        mode="single-rule",
        rules_fingerprint="fingerprint",
    )
    event = EffectEvent(
        "rules.test",
        request,
        started.effects[0].token,
        RuleTestOutcome(request.ref, plan),
    )
    complete = reduce_event(started.state, event)
    assert complete.state.rule_test_plan is plan
    assert not complete.state.rule_test_running
    assert "No action was applied" in complete.state.status

    changed = replace(started.state, message_generation=started.state.message_generation + 1)
    stale = reduce_event(changed, event)
    assert stale.state.rule_test_plan is None
    assert not stale.state.rule_test_running
    assert "target changed" in stale.state.status


def test_migration_with_delete_requires_d_authorization_and_y_confirmation() -> None:
    delete_rule = RoutingRule(
        id="delete-old",
        enabled=True,
        type=RuleType.HEADER,
        action=RuleAction.DELETE,
        matchers=(RuleMatcher("old-match", True, MatcherOrigin.MIGRATED, RuleMatch(from_address="x@example.org")),),
    )
    preview = SimpleNamespace(
        source_digest="source-digest",
        result=SimpleNamespace(rules=RuleSet((delete_rule,)), source_schema=1, warnings=()),
    )
    state = replace(_rules_state(view="migration"), migration_preview=preview)

    confirmation = reduce(state, "rules.migration.apply")
    assert isinstance(confirmation.state.overlay, ConfirmOverlay)
    assert action_for_key("d", confirmation.state).id == "confirm.authorize-delete"
    rendered = "".join(text for _, text in confirm_fragments(confirmation.state.overlay))
    assert "d toggle DELETE authorization" in rendered

    denied = reduce(confirmation.state, "confirm.yes")
    assert denied.effects == ()
    assert denied.state.mode is UiMode.CONFIRM
    assert "Authorize DELETE" in denied.state.status

    authorized = reduce(denied.state, "confirm.authorize-delete")
    applied = reduce(authorized.state, "confirm.yes")
    request = applied.effects[0].payload
    assert applied.effects[0].kind == "rules.migration.apply"
    assert isinstance(request, RuleMigrationApplyRequest)
    assert request.allow_delete
    assert applied.state.rule_operation_running


def test_learning_rejects_config_ledger_as_training_source() -> None:
    state = replace(_mail_state(), config_store_folder="INBOX")
    rejected = reduce(state, "mail.learn")
    assert rejected.effects == ()
    assert rejected.state.overlay is None
    assert "Config Ledger" in rejected.state.status


def test_learning_starts_from_opened_message_and_saving_is_explicit() -> None:
    state = _mail_state()
    menu = reduce(state, "mail.learn")
    assert isinstance(menu.state.overlay, MenuOverlay)
    assert menu.state.workspace is Workspace.RULES

    proposal = reduce(menu.state, "overlay.select")
    request = proposal.effects[0].payload
    assert proposal.effects[0].kind == "rules.learn.propose"
    assert isinstance(request, RuleLearningRequest)
    assert request.ref == state.opened_message

    preview = SimpleNamespace(
        status="auto",
        proposed_matcher=RuleMatch(from_address="sender@example.org"),
        conflict_rule_id=None,
    )
    event = EffectEvent(
        "rules.learn.propose",
        request,
        proposal.effects[0].token,
        RuleLearningOutcome(request.ref, preview),
    )
    ready = reduce_event(proposal.state, event)
    assert ready.state.rules_view == "learning-preview"
    assert ready.state.learning_preview is preview
    assert not ready.effects

    saved = reduce(ready.state, "rules.learning.save")
    assert saved.effects[0].kind == "rules.learn.save"
    assert not saved.state.action_running

    changed_message = replace(ready.state, opened_message=MessageRef("account-hash", "INBOX", 42, 18))
    stale_save = reduce(changed_message, "rules.learning.save")
    assert stale_save.effects == ()
    assert "example message changed" in stale_save.state.status


def test_rules_detail_panel_scrolls_without_changing_list_selection() -> None:
    from imapledger.terminal.components.rules_view import rules_detail_rows

    definition = "\n".join(f"definition line {index}" for index in range(30))
    rules = RuleSet((replace(_rule(), description=definition, definition=definition),))
    state = _rules_state(rules=rules, view="list")
    focused = reduce(state, "rules.panel.next").state
    assert action_for_key("j", focused).id == "rules.detail.down"
    moved = reduce(focused, "rules.detail.down").state
    assert moved.rule_index == focused.rule_index and moved.rules_scroll == 1
    first_page = rules_detail_rows(focused, width=80, visible_lines=5)
    second_page = rules_detail_rows(moved, width=80, visible_lines=5)
    assert first_page != second_page
    assert action_for_key("G", moved).id == "rules.detail.bottom"
    bottom = reduce(moved, "rules.detail.bottom").state
    all_rows = rules_detail_rows(replace(moved, rules_scroll=0), width=80, visible_lines=100)
    assert rules_detail_rows(bottom, width=80, visible_lines=5) == all_rows[-5:]
    reset = reduce(moved, "rules.select").state
    assert reset.rules_scroll == 0


def test_rules_list_navigation_remains_selection_and_tab_focuses_detail() -> None:
    rules = RuleSet((_rule("one"), _rule("two")))
    state = replace(_rules_state(rules=rules), rules_scroll=4)
    assert action_for_key("j", state).id == "rules.next"
    moved = reduce(state, "rules.next").state
    assert moved.rule_index == 1
    assert moved.rules_scroll == 0
    focused = reduce(moved, "rules.panel.next").state
    assert action_for_key("j", focused).id == "rules.detail.down"
    returned = reduce(focused, "rules.panel.previous").state
    assert action_for_key("j", returned).id == "rules.next"


def test_matcher_selection_stays_visible_and_detail_focus_scrolls() -> None:
    from imapledger.terminal.components.rules_view import rules_detail_rows

    matchers = tuple(
        RuleMatcher(
            f"matcher-{index}",
            True,
            MatcherOrigin.MANUAL,
            RuleMatch(from_address=f"sender-{index}@example.org"),
        )
        for index in range(30)
    )
    rules = RuleSet((_rule(matchers=matchers),))
    state = replace(_rules_state(rules=rules, view="matchers"), matcher_index=29)
    rendered = "".join(text for _, text in rules_detail_rows(state, width=80, visible_lines=5))

    assert "matcher-29" in rendered
    focused = reduce(state, "rules.panel.next").state
    assert action_for_key("j", focused).id == "rules.detail.down"



def test_empty_rules_view_offers_recipes_without_assuming_a_rule_exists() -> None:
    from imapledger.terminal.components.rules_view import rule_list_rows, rules_detail_rows

    state = _rules_state(rules=RuleSet())
    rendered = "".join(text for _, text in rule_list_rows(state, width=80, focused=True))
    assert "No rules" in rendered
    assert action_for_key("r", state).id == "rules.recipes"

    catalog = reduce(state, "rules.recipes")
    assert catalog.state.rules_view == "recipes"
    recipe_rows = "".join(text for _, text in rules_detail_rows(catalog.state, width=80))
    assert "Recipe catalog" in recipe_rows
    assert "spam" in recipe_rows.lower()


def test_rule_removal_confirmation_only_removes_definition() -> None:
    state = _rules_state(rules=RuleSet((_rule("spam"),)))
    review = reduce(state, "rules.remove")

    assert isinstance(review.state.overlay, ConfirmOverlay)
    assert review.state.overlay.destructive
    assert "Only the rule definition is removed. No mail action is performed." in review.state.overlay.lines
    assert review.effects == ()

    cancelled = reduce(review.state, "confirm.no")
    assert cancelled.effects == ()
    confirmed = reduce(review.state, "confirm.yes")
    request = confirmed.effects[0].payload
    assert confirmed.effects[0].kind == "rules.mutate"
    assert isinstance(request, RuleMutationRequest)
    assert request.operation == "rule.remove"
    assert not confirmed.state.action_running
