import pytest

from imapledger.mailbox import FolderInfo
from imapledger.terminal.components.editor import editor_prompt
from imapledger.terminal.reducer import reduce
from imapledger.terminal.rule_run_form import RULE_RUN_LIMIT_CHOICES, RuleRunDraft
from imapledger.terminal.state import ConfirmOverlay, EditorOverlay, UiMode, WorkbenchState, Workspace


def test_workspace_actions_update_state_without_effects() -> None:
    result = reduce(WorkbenchState(), "workspace.rules")

    assert result.state.workspace is Workspace.RULES
    assert result.state.mode is UiMode.NORMAL
    assert result.effects == ()


def test_navigation_updates_selection_without_effects() -> None:
    state = WorkbenchState(
        folders=(
            FolderInfo("INBOX", ".", frozenset(), None, None),
            FolderInfo("Archive", ".", frozenset(), None, None),
        )
    )

    result = reduce(state, "list.next")

    assert result.state.folder_index == 1
    assert result.effects == ()


def test_escape_closes_transient_mode() -> None:
    state = WorkbenchState(mode=UiMode.CONFIRM)

    result = reduce(state, "global.close")

    assert result.state.mode is UiMode.NORMAL
    assert result.state.overlay is None


def test_rule_run_draft_cycles_constrained_values_and_builds_domain_request() -> None:
    draft = RuleRunDraft(folders=("INBOX",))
    assert draft.limit == 10
    assert draft.sort == "oldest"
    assert draft.progress_mode == "resume"
    assert draft.to_request().folders == ("INBOX",)

    limit_draft = draft.move_field(2).cycle_value(1)
    assert limit_draft.limit == 50
    assert draft.move_field(2).cycle_value(-1).limit is None
    assert RULE_RUN_LIMIT_CHOICES == (10, 50, 100, 500, 1000, None)

    sort_draft = draft.move_field(3).cycle_value(1)
    assert sort_draft.sort == "newest"
    scope_draft = draft.move_field(4).cycle_value(1, rule_ids=("invoice", "receipt"))
    assert scope_draft.rule_scope == "invoice"

    preview_progress = draft.move_field(5).cycle_value(1).cycle_value(1)
    assert preview_progress.progress_mode == "resume"
    apply_mode = draft.move_field(1).cycle_value(1)
    retry_mode = apply_mode.move_field(4).cycle_value(2)
    request = retry_mode.to_request()
    assert request.apply
    assert request.retry_errors
    assert not request.new_run

    preview_mode = retry_mode.move_field(-4).cycle_value(1)
    assert not preview_mode.apply
    assert preview_mode.progress_mode == "resume"
    assert not preview_mode.to_request().retry_errors


def test_rule_run_draft_folder_picker_and_retry_constraints() -> None:
    draft = RuleRunDraft(folders=("INBOX",), field_index=0).toggle_folder_picker()
    assert draft.folder_picker_open
    draft = draft.move_folder(1, ("INBOX", "Archive"))
    selected = draft.toggle_selected_folder(("INBOX", "Archive"))
    assert selected.folders == ("INBOX", "Archive")
    assert selected.move_field(-1).field_index == 6

    with pytest.raises(ValueError, match="retry errors requires apply mode"):
        RuleRunDraft(progress_mode="retry-errors")
    with pytest.raises(ValueError, match="form choices"):
        RuleRunDraft(limit=10.0)



def test_multiline_editor_discard_confirmation_can_cancel_or_discard() -> None:
    editor = EditorOverlay("rules.rule-editor", "Edit rule", "original", multiline=True, dirty=True)
    state = WorkbenchState(mode=UiMode.EDIT, overlay=editor)

    confirmation = reduce(state, "global.close")
    assert confirmation.state.mode is UiMode.CONFIRM
    assert isinstance(confirmation.state.overlay, ConfirmOverlay)
    assert confirmation.state.overlay.confirm_kind == "editor.discard"

    resumed = reduce(confirmation.state, "confirm.no")
    assert resumed.state.mode is UiMode.EDIT
    assert resumed.state.overlay == editor

    discarded = reduce(confirmation.state, "confirm.yes")
    assert discarded.state.mode is UiMode.NORMAL
    assert discarded.state.overlay is None
    assert discarded.state.status == "Editor changes discarded."
    assert discarded.effects == ()


def test_single_line_editor_cancels_without_discard_confirmation() -> None:
    editor = EditorOverlay("mail.filter", "Filter", "before", dirty=True)
    result = reduce(WorkbenchState(mode=UiMode.EDIT, overlay=editor), "global.close")

    assert result.state.mode is UiMode.NORMAL
    assert result.state.overlay is None


def test_editor_prompt_uses_metadata_and_shows_validation_and_dirty_state() -> None:
    editor = EditorOverlay(
        "rules.rule-editor",
        "Edit rule",
        multiline=True,
        dirty=True,
        save_key="F2",
        cancel_key="Esc",
        validation_error="invalid TOML",
    )

    rendered = "".join(text for _, text in editor_prompt(editor))

    assert "Edit rule · modified" in rendered
    assert "F2 save · Enter newline · Esc cancel" in rendered
    assert "invalid TOML" in rendered

    read_only = "".join(
        text
        for _, text in editor_prompt(EditorOverlay("preview", "Preview", read_only=True))
    )
    assert "Read-only · Esc close" in read_only
