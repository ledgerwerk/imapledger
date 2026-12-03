from imapledger.terminal.actions import action_context, action_for_key, visible_actions
from imapledger.terminal.state import EditorOverlay, MailPanel, UiMode, WorkbenchState, Workspace


def test_global_workspace_keys_resolve_without_focus_traversal() -> None:
    state = WorkbenchState()

    assert action_for_key("4", state).id == "workspace.config-ledger"
    assert action_for_key("5", state).id == "workspace.system"



def test_action_context_and_multi_key_resolution() -> None:
    state = WorkbenchState(workspace=Workspace.MAIL, mail_panel=MailPanel.DETAIL)
    context = action_context(state)

    assert context.workspace is Workspace.MAIL
    assert context.mode is state.mode
    assert context.panel is MailPanel.DETAIL
    assert context.view == state.rules_view
    assert action_for_key("gg", state).id == "mail.detail.top"
    assert action_for_key("g g", state).id == "mail.detail.top"
    assert action_for_key("g m", state).id == "workspace.mail"
    assert action_for_key("g r", state).id == "workspace.rules"
    assert action_for_key("g", state) is None



def test_sequence_aliases_are_visible_and_palette_actions_follow_context() -> None:
    from imapledger.terminal.components.command_palette import matching_actions
    from imapledger.terminal.components.footer import footer_fragments
    from imapledger.terminal.components.help import help_fragments

    detail = WorkbenchState(workspace=Workspace.MAIL, mail_panel=MailPanel.DETAIL)
    help_state = WorkbenchState(workspace=Workspace.MAIL, mail_panel=MailPanel.DETAIL, mode=UiMode.HELP)
    help_text = "".join(text for _, text in help_fragments(help_state))
    footer_text = "".join(text for _, text in footer_fragments(detail, width=2000))

    assert "gg" in help_text and "g m" in help_text
    assert "gg" in footer_text and "g m" in footer_text
    assert any(action.spec.id == "mail.detail.top" for action in matching_actions("gg", detail))

    folders = WorkbenchState(workspace=Workspace.MAIL, mail_panel=MailPanel.FOLDERS)
    assert not matching_actions("top of detail", folders)

def test_action_registry_exposes_current_global_and_workspace_actions() -> None:
    state = WorkbenchState(workspace=Workspace.MAIL)
    action_ids = {spec.id for spec in visible_actions(state)}

    assert "global.help" in action_ids
    assert "list.next" in action_ids
    assert "workspace.config-ledger" in action_ids


def test_read_only_editor_only_allows_cancel() -> None:
    state = WorkbenchState(mode=UiMode.EDIT, overlay=EditorOverlay("preview", "Preview", read_only=True))

    assert action_for_key("enter", state) is None
    assert action_for_key("c-s", state) is None
    assert action_for_key("escape", state).id == "global.close"


def test_mail_action_resolution_respects_active_panel() -> None:
    folders = WorkbenchState()
    messages = WorkbenchState(mail_panel=MailPanel.MESSAGES)
    detail = WorkbenchState(mail_panel=MailPanel.DETAIL)

    assert action_for_key("/", folders) is None
    assert action_for_key("/", messages).id == "mail.filter"
    assert action_for_key("j", detail).id == "mail.detail.scroll-down"
    assert action_for_key("gg", detail).id == "mail.detail.top"
    assert action_for_key("g /", detail).id == "mail.search"
    assert action_for_key("m", detail).id == "mail.detail.mime"
    assert action_for_key("enter", detail).id == "mail.detail.toggle"
    assert action_for_key("J", detail).id == "mail.detail.section.next"
    assert action_for_key("K", detail).id == "mail.detail.section.previous"
    assert action_for_key("i", detail).id == "mail.images.embedded"
    assert action_for_key("M", detail).id == "mail.detail.images"
    assert action_for_key("I", detail).id == "mail.images.remote"
    assert action_for_key("R", folders).id == "workspace.rules.jump"
    assert action_for_key("pagedown", messages).id == "list.page-down"
    assert action_for_key("pageup", detail).id == "mail.detail.page-up"
    assert action_for_key("r", messages).id == "global.refresh"


def test_connect_resolution_reserves_disabled_contextual_key() -> None:
    from types import SimpleNamespace

    from imapledger.terminal.actions import resolve_key

    mail = WorkbenchState(system_info=SimpleNamespace(host="imap.example.org", auth_source="vault"))
    connect = resolve_key("s", mail)
    assert connect is not None and connect.spec.id == "system.connect" and connect.enabled
    jobs = resolve_key("s", WorkbenchState(workspace=Workspace.JOBS))
    assert jobs is not None and jobs.spec.id == "jobs.stop" and not jobs.enabled
    learning = resolve_key("s", WorkbenchState(workspace=Workspace.RULES, rules_view="learning-preview"))
    assert learning is not None and learning.spec.id == "rules.learning.save"
    connected = resolve_key("s", WorkbenchState(connection_status="CONNECTED"))
    assert connected is not None and not connected.enabled and connected.reason == "Already connected."


def test_keyring_connect_is_immediate_and_missing_configuration_is_disabled() -> None:
    from types import SimpleNamespace

    from imapledger.terminal.actions import resolve_key
    from imapledger.terminal.reducer import reduce

    keyring = WorkbenchState(system_info=SimpleNamespace(host="imap.example.org", auth_source="keyring"))
    transition = reduce(keyring, "system.connect")
    assert transition.effects[0].kind == "system.connect"
    assert transition.effects[0].payload is None
    missing = resolve_key("s", WorkbenchState(connection_status="NO_CONFIG"))
    assert missing is not None and not missing.enabled
    assert "configure IMAP" in missing.reason


def test_connect_editor_from_mail_validates_secret() -> None:
    from types import SimpleNamespace

    from imapledger.terminal.reducer import reduce
    from imapledger.terminal.state import EditorOverlay, UiMode

    state = WorkbenchState(system_info=SimpleNamespace(host="imap.example.org", auth_source="vault"))
    opened = reduce(state, "system.connect").state
    assert opened.mode is UiMode.EDIT
    assert isinstance(opened.overlay, EditorOverlay)
    assert opened.overlay.secret and opened.overlay.field_label == "Vault passphrase"
    invalid = reduce(opened, "editor.submit", "")
    assert invalid.state.mode is UiMode.EDIT and not invalid.effects
    assert "must not be empty" in invalid.state.status
    submitted = reduce(opened, "editor.submit", "passphrase")
    assert submitted.effects[0].kind == "system.connect"
    assert submitted.state.workspace is Workspace.MAIL


def test_connect_is_disabled_with_missing_credential() -> None:
    from types import SimpleNamespace

    from imapledger.terminal.actions import resolve_key

    state = WorkbenchState(
        connection_status="CREDENTIAL_MISSING",
        system_info=SimpleNamespace(host="imap.example.org", auth_source="vault"),
    )
    result = resolve_key("s", state)
    assert result is not None and not result.enabled
    assert "Credential missing" in result.reason


def test_palette_includes_unavailable_actions_with_reason() -> None:
    from types import SimpleNamespace

    from imapledger.terminal.components.command_palette import matching_actions

    state = WorkbenchState(
        connection_status="CONNECTED",
        system_info=SimpleNamespace(host="imap.example.org", auth_source="keyring"),
    )
    matches = matching_actions("connect", state)
    connect = next(item for item in matches if item.spec.id == "system.connect")
    assert not connect.enabled and connect.reason == "Already connected."


def test_panel_navigation_is_scoped_to_workspace_panels() -> None:
    assert action_for_key("tab", WorkbenchState(workspace=Workspace.MAIL)).id == "panel.next"
    assert action_for_key("tab", WorkbenchState(workspace=Workspace.RULES)).id == "rules.panel.next"
    for workspace in (Workspace.JOBS, Workspace.SYSTEM, Workspace.CONFIG_LEDGER):
        assert action_for_key("tab", WorkbenchState(workspace=workspace)) is None
