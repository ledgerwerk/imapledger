from __future__ import annotations

import asyncio
import inspect
from collections.abc import Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any

from .state import RequestToken

_MAILBOX_WRITES = frozenset(
    {
        "mail.apply",
        "mail.create_folder",
        "mail.rename_folder",
        "mail.delete_folder",
        "jobs.rule-run.execute",
    }
)
_RULE_WRITES = frozenset(
    {
        "rules.mutate",
        "rules.migration.apply",
        "rules.learn.save",
        "rules.clear-suppression",
        "rules.discovery.accept",
        "rules.discovery.reject",
    }
)
_CONFIG_WRITES = frozenset({"config.ledger.push", "config.ledger.pull.apply"})


def _lane(kind: str) -> str | None:
    if kind in _MAILBOX_WRITES or kind in _CONFIG_WRITES or (kind.startswith("system.") and kind != "system.doctor"):
        return "mailbox-session"
    if kind in _RULE_WRITES:
        return "rules"
    return None


@asynccontextmanager
async def _unlocked():
    yield


@dataclass(frozen=True, slots=True)
class Effect:
    kind: str
    payload: object = field(default=None, repr=False)
    token: RequestToken = field(default_factory=lambda: RequestToken(0))
    threaded: bool = True


@dataclass(frozen=True, slots=True)
class EffectEvent:
    kind: str
    payload: object = field(default=None, repr=False)
    token: RequestToken = field(default_factory=lambda: RequestToken(0))
    result: Any = field(default=None, repr=False)
    error_type: str | None = None


class EffectRunner:
    def __init__(
        self,
        execute: Callable[[Effect], Any],
        dispatch: Callable[[EffectEvent], None],
        *,
        concurrency: int = 4,
    ) -> None:
        self._execute = execute
        self._dispatch = dispatch
        self._semaphore = asyncio.Semaphore(concurrency)
        self._lane_locks = {name: asyncio.Lock() for name in ("mailbox-session", "rules")}
        self._tasks: set[asyncio.Task[None]] = set()
        self._closed = False

    def start(self, effect: Effect) -> None:
        if self._closed:
            raise RuntimeError("effect runner is closed")
        task = asyncio.create_task(self._run(effect))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _run(self, effect: Effect) -> None:
        lane = _lane(effect.kind)
        async with self._lane_locks[lane] if lane is not None else _unlocked(), self._semaphore:
            try:
                if effect.threaded and not inspect.iscoroutinefunction(self._execute):
                    result = await asyncio.to_thread(self._execute, effect)
                else:
                    result = self._execute(effect)
                    if inspect.isawaitable(result):
                        result = await result
            except Exception as exc:
                event = EffectEvent(effect.kind, effect.payload, effect.token, error_type=type(exc).__name__)
            else:
                event = EffectEvent(effect.kind, effect.payload, effect.token, result=result)
            self._dispatch(event)

    async def close(self) -> None:
        self._closed = True
        tasks = tuple(self._tasks)
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
