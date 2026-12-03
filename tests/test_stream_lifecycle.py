"""Stream lifecycle (#188 stream half, #320): holds, flapping, coalesced syncs, auth_expiring."""

from __future__ import annotations

import asyncio
import threading
import time
from collections.abc import Iterator

import pytest
from _clock import FakeClock
from _scripted_server import SYNC_BODY, Reply, Scripted, scripted_server

from westyx_nexus import AsyncNexusClient, HaltReason, NexusClient, NexusConfig, WIFConfig

_EVENT = ["event: config.updated", "data: {}", ""]


@pytest.fixture
def srv() -> Iterator[Scripted]:
    with scripted_server() as s:
        yield s


def _config(srv: Scripted, **kw: object) -> NexusConfig:
    cfg: dict[str, object] = {"base_url": srv.url, "api_key": "wxs_k", "stream": True}
    cfg.update(kw)
    return NexusConfig(**cfg)  # type: ignore[arg-type]


class _Connects:
    """A /v1/stream handler that answers from a list and signals each connection."""

    def __init__(self, *replies: Reply, then: Reply | None = None) -> None:
        self.replies = list(replies)
        self.then = then or Reply(503)
        self.count = 0
        self.changed = threading.Condition()

    def __call__(self, _method: str, _headers: dict[str, str]) -> Reply:
        with self.changed:
            self.count += 1
            self.changed.notify_all()
        return self.replies.pop(0) if self.replies else self.then

    def wait_for(self, count: int, timeout: float = 10.0) -> bool:
        with self.changed:
            return self.changed.wait_for(lambda: self.count >= count, timeout)


def _record_waits(monkeypatch: pytest.MonkeyPatch, cls: type, stop_after: int) -> tuple[list[float], threading.Event]:
    """Replace the stream's sleep with one that records each delay and returns at once."""
    waits: list[float] = []
    done = threading.Event()

    def wait_for(self: object, delay: float) -> bool:
        waits.append(delay)
        if len(waits) >= stop_after:
            done.set()
            return True
        return False

    monkeypatch.setattr(cls, "_wait_for", wait_for)
    return waits, done


def test_a_423_lockdown_does_not_end_the_stream_for_good(srv: Scripted, monkeypatch: pytest.MonkeyPatch) -> None:
    clock = FakeClock().install(monkeypatch)
    connects = _Connects(Reply(423, {"error": "service_locked"}))
    srv.reply("/v1/stream", connects)

    def wait_for(self: NexusClient, delay: float) -> bool:
        clock.advance(delay)  # the hold's five minutes pass at once
        return connects.count >= 2

    monkeypatch.setattr(NexusClient, "_wait_for", wait_for)
    client = NexusClient.create(_config(srv))
    try:
        assert connects.wait_for(2), "the stream probed again once the lockdown hold ended"
    finally:
        client.close()


async def test_a_423_lockdown_does_not_end_the_async_stream_for_good(
    srv: Scripted, monkeypatch: pytest.MonkeyPatch
) -> None:
    import asyncio

    clock = FakeClock().install(monkeypatch)
    connects = _Connects(Reply(423, {"error": "service_locked"}))
    srv.reply("/v1/stream", connects)

    async def wait_for(self: AsyncNexusClient, delay: float) -> bool:
        clock.advance(delay)
        await asyncio.sleep(0)
        return connects.count >= 2

    monkeypatch.setattr(AsyncNexusClient, "_wait_for", wait_for)
    client = await AsyncNexusClient.create(_config(srv))
    try:
        assert await asyncio.to_thread(connects.wait_for, 2)
    finally:
        await client.close()


def test_a_stream_that_drops_right_after_its_headers_escalates_its_backoff(
    srv: Scripted, monkeypatch: pytest.MonkeyPatch
) -> None:
    srv.reply("/v1/stream", Reply(200, stream_lines=[]))
    waits, done = _record_waits(monkeypatch, NexusClient, stop_after=4)
    client = NexusClient.create(_config(srv))
    try:
        assert done.wait(10)
        # Two quick retries, then the cooldown schedule - not a 1 s retry forever.
        assert waits[1] > waits[0] / 2
        assert max(waits) >= 150
    finally:
        client.close()


def test_a_shutting_down_server_is_retried_after_retry_after_without_counting_a_failure(
    srv: Scripted, monkeypatch: pytest.MonkeyPatch
) -> None:
    srv.reply("/v1/stream", Reply(503, {"error": "shutting_down"}, {"Retry-After": "1"}))
    attempts: list[int] = []

    class Obs:
        def on_reconnect_attempt(self, attempt: int) -> None:
            attempts.append(attempt)

    waits, done = _record_waits(monkeypatch, NexusClient, stop_after=5)
    client = NexusClient.create(_config(srv, stream_observer=Obs()))
    try:
        assert done.wait(10)
        assert attempts == []
        assert all(5 <= w <= 300 for w in waits)
    finally:
        client.close()


@pytest.mark.parametrize(
    ("status", "body", "reason"),
    [
        (402, None, HaltReason.BILLING),
        (410, {"error": "tenant_deleted"}, HaltReason.TENANT_DELETED),
        (404, None, HaltReason.NOT_FOUND),
        (403, {"error": "environment_disabled"}, HaltReason.ENVIRONMENT_DISABLED),
    ],
)
def test_a_stream_refusal_holds_the_client(srv: Scripted, status: int, body: object, reason: HaltReason) -> None:
    connects = _Connects(Reply(status, body))
    srv.reply("/v1/stream", connects)
    client = NexusClient.create(_config(srv))
    try:
        assert connects.wait_for(1)
        for _ in range(100):
            if client.halt_reason is not None:
                break
            threading.Event().wait(0.05)
        assert client.halt_reason == reason
    finally:
        client.close()


def test_a_stream_quarantine_holds_background_sync(srv: Scripted) -> None:
    from datetime import UTC, datetime, timedelta

    expires = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
    connects = _Connects(Reply(429, {"error": "quarantined", "reason": "abuse", "expires_at": expires}))
    srv.reply("/v1/stream", connects)
    client = NexusClient.create(_config(srv))
    try:
        assert connects.wait_for(1)
        for _ in range(100):
            if client.halt_reason is not None:
                break
            threading.Event().wait(0.05)
        assert client.halt_reason == HaltReason.QUARANTINED
    finally:
        client.close()


def test_an_event_burst_is_coalesced_into_at_most_two_syncs(srv: Scripted) -> None:
    gate = threading.Event()
    syncs = 0

    def sync(_m: str, _h: dict[str, str]) -> Reply:
        nonlocal syncs
        syncs += 1
        if syncs > 1:
            gate.wait(5)  # hold every event sync so the burst piles up behind it
        return Reply(200, SYNC_BODY)

    srv.reply("/v1/sync", sync)
    connects = _Connects(Reply(200, stream_lines=_EVENT * 20))
    srv.reply("/v1/stream", connects)
    client = NexusClient.create(_config(srv))
    try:
        assert connects.wait_for(2)  # the reader got through all 20 events while a sync was held
        gate.set()
        client.close()
        assert syncs <= 1 + 2
    finally:
        gate.set()
        client.close()


def test_a_burst_of_auth_expiring_frames_renews_the_session_once(srv: Scripted) -> None:
    srv.reply("/v1/auth/token-exchange", Reply(200, {"session_token": "s", "expires_in": 3600}))
    connects = _Connects(Reply(200, stream_lines=["event: auth_expiring", "data: {}", ""] * 50))
    srv.reply("/v1/stream", connects)
    cfg = NexusConfig(base_url=srv.url, wif=WIFConfig(enabled=True, token_source=lambda: "oidc"))
    client = NexusClient.create(cfg)
    try:
        assert connects.wait_for(2)
        threading.Event().wait(0.5)
        assert srv.count("/v1/auth/token-exchange") <= 2
    finally:
        client.close()


def test_auth_expiring_renewal_clears_stream_connected_and_notifies_observer(srv: Scripted) -> None:
    srv.reply("/v1/auth/token-exchange", Reply(200, {"session_token": "s", "expires_in": 3600}))
    first_done = threading.Event()
    second_entered = threading.Event()
    release_second = threading.Event()
    calls = 0

    def stream_reply(_m: str, _h: dict[str, str]) -> Reply:
        nonlocal calls
        calls += 1
        if calls == 1:
            return Reply(
                200,
                headers={"Content-Type": "text/event-stream"},
                chunks=[b"event: auth_expiring\ndata: {}\n\n", b": keepalive\n\n"],
                pause=0.05,
                until=first_done,
            )
        second_entered.set()
        release_second.wait(5)
        return Reply(423, {"error": "service_locked"})

    srv.reply("/v1/stream", stream_reply)
    disconnects: list[object] = []

    class Obs:
        def on_disconnected(self, err: object) -> None:
            disconnects.append(err)

    cfg = NexusConfig(
        base_url=srv.url,
        stream_observer=Obs(),  # type: ignore[arg-type]
        wif=WIFConfig(enabled=True, token_source=lambda: "oidc"),
    )
    client = NexusClient.create(cfg)
    try:
        assert second_entered.wait(5)
        assert client.stream_connected is False
        assert disconnects == [None]
        release_second.set()
        deadline = time.time() + 5
        while client.halt_reason is None and time.time() < deadline:
            time.sleep(0.02)
        assert client.stream_connected is False
        assert disconnects[0] is None
        assert len(disconnects) == 2
    finally:
        first_done.set()
        release_second.set()
        client.close()


async def test_async_auth_expiring_renewal_clears_stream_connected_and_notifies_observer(
    srv: Scripted,
) -> None:
    srv.reply("/v1/auth/token-exchange", Reply(200, {"session_token": "s", "expires_in": 3600}))
    first_done = threading.Event()
    second_entered = threading.Event()
    release_second = threading.Event()
    calls = 0

    def stream_reply(_m: str, _h: dict[str, str]) -> Reply:
        nonlocal calls
        calls += 1
        if calls == 1:
            return Reply(
                200,
                headers={"Content-Type": "text/event-stream"},
                chunks=[b"event: auth_expiring\ndata: {}\n\n", b": keepalive\n\n"],
                pause=0.05,
                until=first_done,
            )
        second_entered.set()
        release_second.wait(5)
        return Reply(503)

    srv.reply("/v1/stream", stream_reply)
    disconnects: list[object] = []

    class Obs:
        def on_disconnected(self, err: object) -> None:
            disconnects.append(err)

    cfg = NexusConfig(
        base_url=srv.url,
        stream_observer=Obs(),  # type: ignore[arg-type]
        wif=WIFConfig(enabled=True, token_source=lambda: "oidc"),
    )
    client = await AsyncNexusClient.create(cfg)
    try:
        deadline = time.time() + 5
        while not second_entered.is_set() and time.time() < deadline:
            await asyncio.sleep(0.02)
        assert second_entered.is_set()
        assert client.stream_connected is False
        assert disconnects == [None]
    finally:
        first_done.set()
        release_second.set()
        await client.close()


def test_a_refusal_from_the_token_exchange_holds_the_stream(srv: Scripted, monkeypatch: pytest.MonkeyPatch) -> None:
    from westyx_nexus import FALLBACK_REASON_SERVICE_LOCKED

    fallbacks: list[str] = []
    attempts: list[int] = []

    class Obs:
        def on_fallback(self, reason: str) -> None:
            fallbacks.append(reason)

        def on_reconnect_attempt(self, attempt: int) -> None:
            attempts.append(attempt)

    srv.reply("/v1/auth/token-exchange", Reply(200, {"session_token": "s", "expires_in": 3600}))
    cfg = NexusConfig(
        base_url=srv.url, stream=False, stream_observer=Obs(), wif=WIFConfig(enabled=True, token_source=lambda: "oidc")
    )
    client = NexusClient.create(cfg)
    try:
        srv.reply("/v1/auth/token-exchange", Reply(423, {"error": "service_locked"}))
        client._session = None  # the stream must refresh before it connects
        _waits, done = _record_waits(monkeypatch, NexusClient, stop_after=2)
        client.connect_stream()
        assert done.wait(10)
        assert fallbacks[:1] == [FALLBACK_REASON_SERVICE_LOCKED]
        assert attempts == []
    finally:
        client.close()


def test_a_transient_refresh_failure_before_a_stream_connect_backs_off(
    srv: Scripted, monkeypatch: pytest.MonkeyPatch
) -> None:
    srv.reply("/v1/auth/token-exchange", Reply(200, {"session_token": "s", "expires_in": 3600}))
    cfg = NexusConfig(base_url=srv.url, stream=False, wif=WIFConfig(enabled=True, token_source=lambda: "oidc"))
    client = NexusClient.create(cfg)  # WIF only: no api_key to fall back to
    try:
        srv.reply("/v1/auth/token-exchange", Reply(503))
        client._session = None
        waits, done = _record_waits(monkeypatch, NexusClient, stop_after=3)
        client.connect_stream()
        assert done.wait(10), "the stream never slept: a zero-delay reconnect loop"
        assert all(w > 0 for w in waits)
        assert client.halt_reason is None
    finally:
        client.close()
