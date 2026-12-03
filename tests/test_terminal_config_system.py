from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from threading import RLock
from types import SimpleNamespace

from imapledger.application.doctor import DoctorRequest
from imapledger.application.session import SessionState
from imapledger.config import ImapSettings, Settings
from imapledger.config_ledger import ConfigPullPreview, ConfigPullResult
from imapledger.mailbox import FolderInfo
from imapledger.terminal.app import TerminalRuntime
from imapledger.terminal.config_ledger import (
    ConfigLedgerMutationOutcome,
    ConfigPullApplyRequest,
    ConfigPullToken,
    ConfigPushRequest,
    config_pull_token,
    redact_config_diff,
    redact_config_text,
)
from imapledger.terminal.effects import Effect
from imapledger.terminal.reducer import reduce
from imapledger.terminal.state import (
    ConfirmOverlay,
    EditorOverlay,
    UiMode,
    Workspace,
    initial_state,
)
from imapledger.terminal.system import ConnectRequest, CredentialSetRequest, SystemInfo


def test_config_pull_requires_matching_preview_and_increments_active_session_generation(tmp_path: Path) -> None:
    target = tmp_path / "imapledger.toml"
    token = ConfigPullToken("imapledger", "v1", target, "content", True, "target", False)
    info = SystemInfo(str(target), "CONNECTED")
    overlay = ConfirmOverlay("Pull", ("Overwrite?",), "config.pull.apply", token, destructive=True)
    state = replace(
        initial_state("CONNECTED"),
        workspace=Workspace.CONFIG_LEDGER,
        mode=UiMode.CONFIRM,
        overlay=overlay,
        config_ledger_pending_pull=token,
        system_info=info,
    )

    confirmed = reduce(state, "confirm.yes")

    assert confirmed.state.session_generation == state.session_generation + 1
    assert confirmed.state.config_ledger_pending_pull is None
    assert confirmed.effects[0].kind == "config.ledger.pull.apply"
    assert confirmed.effects[0].payload == ConfigPullApplyRequest(token)

    stale = reduce(replace(state, config_ledger_pending_pull=None), "confirm.yes")
    assert not stale.effects
    assert "preview changed" in stale.state.status


def test_system_reload_event_adopts_session_snapshot(tmp_path: Path) -> None:
    from imapledger.application.session import AppSession
    from imapledger.config import write_settings
    from imapledger.terminal.effects import EffectEvent
    from imapledger.terminal.reducer import reduce_event
    from imapledger.terminal.state import RequestToken
    from imapledger.terminal.system import SystemOutcome, system_info

    path = tmp_path / "imapledger.toml"
    write_settings(Settings(imap=ImapSettings(host="new.example", username="reader")), path)
    session = AppSession(path)
    session.load_local()
    snapshot = session.snapshot()
    state = replace(initial_state(), account_key="old", rules_error="old error")
    outcome = SystemOutcome("reload", True, system_info(session), "reloaded", snapshot=snapshot)
    result = reduce_event(state, EffectEvent("system.reload", token=RequestToken(0), result=outcome))
    assert result.state.account_key == snapshot.account_key != "old"
    assert result.state.rule_service_available
    assert result.state.rules_error is None


def test_system_setup_is_reviewed_before_write(tmp_path: Path) -> None:
    config_path = tmp_path / "imapledger.toml"
    state = replace(
        initial_state(),
        workspace=Workspace.SYSTEM,
        system_info=SystemInfo(str(config_path), "DISCONNECTED"),
    )

    editor = reduce(state, "system.setup")
    assert isinstance(editor.state.overlay, EditorOverlay)

    submitted = reduce(
        editor.state,
        "editor.submit",
        f'config_path = "{config_path}"\nhost = "imap.example"\nport = 993\nusername = "reader"\noverwrite = false\n',
    )
    assert isinstance(submitted.state.overlay, ConfirmOverlay)
    assert submitted.state.overlay.confirm_kind == "system.setup.save"

    confirmed = reduce(submitted.state, "confirm.yes")
    assert confirmed.effects[0].kind == "system.setup.save"
    assert confirmed.effects[0].payload.config_path == config_path
    assert "password" not in repr(confirmed.effects[0].payload).lower()


def test_doctor_only_targets_selectable_source_folders() -> None:
    state = replace(
        initial_state("CONNECTED"),
        workspace=Workspace.SYSTEM,
        config_store_folder="Config Ledger",
        folders=(
            FolderInfo("INBOX", "/", frozenset(), 4, 1),
            FolderInfo("Config Ledger", "/", frozenset(), 2, 0),
        ),
        system_info=SystemInfo("imapledger.toml", "CONNECTED"),
    )

    transition = reduce(state, "system.doctor")

    assert transition.effects[0].kind == "system.doctor"
    assert transition.effects[0].payload == (DoctorRequest("INBOX", deep_probe=True),)
    assert transition.state.system_doctor_loading


def test_credential_editor_starts_with_storage_menu_and_labeled_password() -> None:
    state = replace(
        initial_state(),
        workspace=Workspace.SYSTEM,
        system_info=SystemInfo(
            "imapledger.toml",
            "DISCONNECTED",
            host="imap.example",
            port=993,
            username="reader",
            auth_source="prompt",
            vault_min_passphrase_length=8,
        ),
    )
    confirmation = reduce(state, "system.credentials.set")
    menu = reduce(confirmation.state, "confirm.yes")
    assert menu.state.overlay.kind == "system.credentials.storage"
    editor = reduce(menu.state, "overlay.select")
    assert isinstance(editor.state.overlay, EditorOverlay)
    assert editor.state.overlay.secret
    assert editor.state.overlay.field_label == "IMAP password"
    assert editor.state.overlay.target == "password:auto"


def test_system_credential_effect_clears_secret_after_secure_store_call(monkeypatch, tmp_path: Path) -> None:
    import imapledger.credential_service as credential_service
    import imapledger.credentials as credentials

    recorded: dict[str, object] = {}

    def store_credential(**kwargs) -> None:
        recorded.update(kwargs)

    monkeypatch.setattr(credentials, "credential_backend_for_storage", lambda *args, **kwargs: object())
    monkeypatch.setattr(credential_service, "configure_stored_credential", store_credential)
    settings = Settings(imap=ImapSettings(host="imap.example", username="reader"))
    session = SimpleNamespace(
        settings=settings,
        config_path=tmp_path / "imapledger.toml",
        status=SessionState.DISCONNECTED,
        routing_rules=None,
        snapshot=lambda: None,
        rules_error_type=None,
        error_type=None,
        credential_summary="not inspected",
        reload=lambda: None,
    )
    runtime = object.__new__(TerminalRuntime)
    runtime.session = session
    runtime._system_lock = RLock()
    request = CredentialSetRequest("keyring", "private-password")

    outcome = runtime._execute_system_effect(Effect("system.credentials.set", request))

    assert outcome.success
    assert recorded["password"] == "private-password"
    assert request.password == ""
    assert "private-password" not in repr(outcome)


def test_credential_wizard_keeps_secret_values_out_of_workbench_state(tmp_path: Path) -> None:
    from prompt_toolkit.output import DummyOutput

    from imapledger.application.session import AppSession
    from imapledger.terminal.state import EditorOverlay

    session = AppSession(tmp_path / "missing.toml")
    session.load_local()
    runtime = TerminalRuntime(session, output=DummyOutput())
    runtime.state = replace(
        runtime.state,
        workspace=Workspace.SYSTEM,
        system_info=SystemInfo(
            "imapledger.toml",
            "DISCONNECTED",
            host="imap.example",
            auth_source="vault",
            vault_min_passphrase_length=4,
        ),
    )
    effects = []
    runtime._start_effects = effects.extend
    runtime._advance_credential_wizard(
        EditorOverlay("system.credentials.wizard", "Set credential", secret=True, target="password:vault"),
        "imap-password",
    )
    assert runtime.state.overlay.field_label == "Vault passphrase"
    runtime._advance_credential_wizard(runtime.state.overlay, "vault-passphrase")
    assert runtime.state.overlay.field_label == "Confirm vault passphrase"
    runtime._advance_credential_wizard(runtime.state.overlay, "vault-passphrase")
    assert runtime.state.overlay.field_label.startswith("Replace existing")
    assert "imap-password" not in repr(runtime.state)
    runtime._advance_credential_wizard(runtime.state.overlay, "n")
    request = effects[0].payload
    assert request.storage == "vault"
    assert request.password == "imap-password"
    assert request.passphrase == "vault-passphrase"
    assert "imap-password" not in repr(runtime.state)
    request.clear()
    runtime.close()


def test_vault_passphrase_wizard_uses_labeled_secret_fields(tmp_path: Path) -> None:
    from prompt_toolkit.output import DummyOutput

    from imapledger.application.session import AppSession
    from imapledger.terminal.state import EditorOverlay

    session = AppSession(tmp_path / "missing.toml")
    session.load_local()
    runtime = TerminalRuntime(session, output=DummyOutput())
    runtime.state = replace(
        runtime.state,
        workspace=Workspace.SYSTEM,
        system_info=SystemInfo(
            "imapledger.toml",
            "DISCONNECTED",
            host="imap.example",
            auth_source="vault",
            vault_min_passphrase_length=4,
        ),
    )
    effects = []
    runtime._start_effects = effects.extend
    runtime._advance_vault_wizard(
        EditorOverlay(
            "system.vault.wizard",
            "Change vault",
            secret=True,
            target="current",
            field_label="Current passphrase",
        ),
        "old-passphrase",
    )
    assert runtime.state.overlay.field_label == "New passphrase"
    runtime._advance_vault_wizard(runtime.state.overlay, "new-passphrase")
    assert runtime.state.overlay.field_label == "Confirm new passphrase"
    runtime._advance_vault_wizard(runtime.state.overlay, "new-passphrase")
    assert effects[0].kind == "system.vault.passphrase"
    assert effects[0].payload.old_passphrase == "old-passphrase"
    assert effects[0].payload.new_passphrase == "new-passphrase"
    assert "old-passphrase" not in repr(runtime.state)
    effects[0].payload.clear()

    runtime.close()


def test_system_connect_effect_clears_prompt_secret(tmp_path: Path) -> None:
    seen: list[str] = []
    session = SimpleNamespace(
        settings=None,
        config_path=tmp_path / "imapledger.toml",
        status=SessionState.DISCONNECTED,
        error_type=None,
        routing_rules=None,
        snapshot=lambda: None,
    )

    def connect(secret: str | None) -> None:
        seen.append(secret or "")
        session.status = SessionState.CONNECTED

    session.connect = connect
    runtime = object.__new__(TerminalRuntime)
    runtime.session = session
    runtime._system_lock = RLock()
    request = ConnectRequest("prompt-password")

    outcome = runtime._execute_system_effect(Effect("system.connect", request))

    assert outcome.success
    assert outcome.info.session_status == "CONNECTED"
    assert seen == ["prompt-password"]
    assert request.secret == ""


def test_config_pull_revalidates_before_apply(tmp_path: Path) -> None:
    target = tmp_path / "settings.toml"
    preview = ConfigPullPreview("imapledger", "v1", target, "content", True, "target", False, "")
    token = config_pull_token(preview)

    class FakeLedger:
        applied = False

        def preview_pull(self, tool, *, version, to):
            assert (tool, version, to) == ("imapledger", "v1", target)
            return preview

        def apply_pull(self, checked_preview, *, confirm_overwrite):
            assert checked_preview is preview
            assert confirm_overwrite is True
            self.applied = True
            return ConfigPullResult(target, "v1", True, False, False)

        def list_tools(self):
            return ()

    ledger = FakeLedger()
    runtime = object.__new__(TerminalRuntime)
    runtime._system_lock = RLock()
    runtime._config_ledger_call = lambda operation, *, writable=False: operation(ledger)
    runtime.session = SimpleNamespace(config_path=tmp_path / "active.toml")

    outcome = runtime._execute_config_ledger_effect(Effect("config.ledger.pull.apply", ConfigPullApplyRequest(token)))

    assert ledger.applied
    assert isinstance(outcome, ConfigLedgerMutationOutcome)
    assert outcome.info is None
    assert outcome.message == f"Pulled snapshot to {target}."


def test_sensitive_config_ledger_views_are_hidden() -> None:
    secret_text = '[imap]\npassword = "private-value"\n'
    secret_diff = '--- local\n+++ imap\n-password = "private-value"\n'

    assert "private-value" not in redact_config_text(secret_text)
    assert "private-value" not in redact_config_diff(secret_diff)



def test_config_push_requires_review_then_explicit_confirmation(tmp_path: Path) -> None:
    state = replace(
        initial_state("CONNECTED"),
        workspace=Workspace.CONFIG_LEDGER,
        config_store_folder="Config Ledger",
        config_ledger_selected_tool="example",
    )
    editor = reduce(state, "config.push")
    assert isinstance(editor.state.overlay, EditorOverlay)
    assert editor.state.overlay.kind == "config.push"

    path = tmp_path / "local settings.toml"
    reviewed = reduce(
        editor.state,
        "editor.submit",
        f'tool = "example"\npath = "{path}"\n',
    )
    assert isinstance(reviewed.state.overlay, ConfirmOverlay)
    assert reviewed.state.overlay.confirm_kind == "config.push.apply"
    assert "Likely plaintext secrets remain blocked." in reviewed.state.overlay.lines
    assert "The local file is read only; this writes one remote snapshot." in reviewed.state.overlay.lines
    assert reviewed.effects == ()

    cancelled = reduce(reviewed.state, "confirm.no")
    assert cancelled.effects == ()
    assert not cancelled.state.config_ledger_mutation_running

    confirmed = reduce(reviewed.state, "confirm.yes")
    assert confirmed.effects[0].kind == "config.ledger.push"
    assert isinstance(confirmed.effects[0].payload, ConfigPushRequest)
    assert confirmed.effects[0].payload.path == path
    assert not confirmed.effects[0].payload.allow_sensitive_plaintext
    assert not confirmed.effects[0].payload.resolve_conflict
    assert confirmed.state.config_ledger_mutation_running
