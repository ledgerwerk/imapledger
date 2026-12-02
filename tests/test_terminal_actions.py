from imapledger.terminal.actions import action_for_key, visible_actions
from imapledger.terminal.state import MailPanel, WorkbenchState, Workspace


def test_global_workspace_keys_resolve_without_focus_traversal() -> None:
    state = WorkbenchState()

    assert action_for_key("4", state).id == "workspace.config-ledger"
    assert action_for_key("5", state).id == "workspace.system"


def test_action_registry_exposes_current_global_and_workspace_actions() -> None:
    state = WorkbenchState(workspace=Workspace.MAIL)
    action_ids = {spec.id for spec in visible_actions(state)}

    assert "global.help" in action_ids
    assert "list.next" in action_ids
    assert "workspace.config-ledger" in action_ids


def test_mail_action_resolution_respects_active_panel() -> None:
    folders = WorkbenchState()
    messages = WorkbenchState(mail_panel=MailPanel.MESSAGES)
    detail = WorkbenchState(mail_panel=MailPanel.DETAIL)

    assert action_for_key("/", folders) is None
    assert action_for_key("/", messages).id == "mail.filter"
    assert action_for_key("j", detail).id == "mail.detail.scroll-down"
    assert action_for_key("g", detail).id == "mail.detail.top"
    assert action_for_key("i", detail).id == "mail.images.embedded"
    assert action_for_key("M", detail).id == "mail.detail.images"
    assert action_for_key("I", detail).id == "mail.images.remote"
    assert action_for_key("R", folders).id == "workspace.rules.jump"
    assert action_for_key("pagedown", messages).id == "list.page-down"
    assert action_for_key("pageup", detail).id == "mail.detail.page-up"
    assert action_for_key("r", messages).id == "global.refresh"
