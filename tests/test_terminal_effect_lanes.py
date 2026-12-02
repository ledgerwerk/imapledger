import asyncio

from imapledger.terminal.effects import Effect, EffectRunner


def test_mailbox_mutations_and_session_operations_are_serialized() -> None:
    async def scenario() -> None:
        started = asyncio.Event()
        release = asyncio.Event()
        order: list[str] = []

        async def execute(effect: Effect) -> None:
            order.append(effect.kind + ":start")
            if effect.kind == "mail.create_folder":
                started.set()
                await release.wait()
            order.append(effect.kind + ":end")

        runner = EffectRunner(execute, lambda _event: None)
        runner.start(Effect("mail.create_folder"))
        await started.wait()
        runner.start(Effect("system.disconnect"))
        await asyncio.sleep(0.01)
        assert order == ["mail.create_folder:start"]
        release.set()
        await runner.close()
        assert order == [
            "mail.create_folder:start",
            "mail.create_folder:end",
            "system.disconnect:start",
            "system.disconnect:end",
        ]

    asyncio.run(scenario())


def test_config_push_and_pull_share_a_lane() -> None:
    from imapledger.terminal.effects import _lane

    assert _lane("config.ledger.push") == _lane("config.ledger.pull.apply") == _lane("system.reload")
