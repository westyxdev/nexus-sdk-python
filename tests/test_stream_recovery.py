"""How the stream recovers: refusals, the failure count and the backoff."""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from _scripted_server import DISABLED, Reply, scripted_server

from westyx_nexus import (
    FALLBACK_REASON_ENVIRONMENT_DISABLED,
    FALLBACK_REASON_MAX_ERRORS,
    HaltReason,
    NexusClient,
    NexusConfig,
)
from westyx_nexus.client import _StreamRenewed, _cooldown_delay, _reconnect_delay_for, _transport_error_delay
from westyx_nexus.logger import NOOP_LOGGER
from westyx_nexus.observer import NOOP_STREAM_OBSERVER


@dataclass
class Recorder:
    fallbacks: list[str] = field(default_factory=list)
    attempts: list[int] = field(default_factory=list)
    connections: int = 0

    def on_connected(self) -> None:
        self.connections += 1

    def on_fallback(self, reason: str) -> None:
        self.fallbacks.append(reason)

    def on_reconnect_attempt(self, attempt: int) -> None:
        self.attempts.append(attempt)


def _wait(condition, timeout: float = 5.0) -> None:  # type: ignore[no-untyped-def]
    deadline = time.time() + timeout
    while not condition():
        assert time.time() < deadline, "timed out"
        time.sleep(0.02)


def _client(url: str, observer: Recorder, cooldown: list[int] | None = None) -> NexusClient:
    return NexusClient.create(NexusConfig(
        base_url=url, api_key="wxs_test", stream=True, stream_observer=observer,  # type: ignore[arg-type]
        sse_reconnect_cooldown=cooldown,
    ))


def test_a_switched_off_environment_moves_to_the_cooldown_without_a_strike() -> None:
    rec = Recorder()
    with scripted_server() as srv:
        srv.reply("/v1/stream", Reply(403, DISABLED))
        with _client(srv.url, rec):
            _wait(lambda: rec.fallbacks)
            assert rec.fallbacks == [FALLBACK_REASON_ENVIRONMENT_DISABLED]
            assert rec.attempts == []


def test_any_other_403_is_a_transport_failure() -> None:
    rec = Recorder()
    with scripted_server() as srv:
        srv.reply("/v1/stream", Reply(403, {"error": "forbidden"}))
        with _client(srv.url, rec):
            _wait(lambda: rec.attempts)
            assert rec.attempts[0] == 1
            assert rec.fallbacks == []


def test_a_401_holds_the_stream_until_a_sync_succeeds() -> None:
    rec = Recorder()
    with scripted_server() as srv:
        srv.reply("/v1/stream", Reply(401))
        with _client(srv.url, rec) as client:
            _wait(lambda: client.halt_reason == HaltReason.UNAUTHORIZED)
            connects = srv.count("/v1/stream")
            assert rec.attempts == []
            client.sync()
            _wait(lambda: srv.count("/v1/stream") > connects)


def test_a_connection_that_stayed_up_starts_the_count_over(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from _clock import FakeClock

    from westyx_nexus.client import _mark_stream_connected, _note_stream_alive

    clock = FakeClock().install(monkeypatch)
    state = _State(_stream_failures=2, _stream_backoff_index=3, _polling_attempts=1)
    _mark_stream_connected(state)  # type: ignore[arg-type]
    clock.advance(29)
    _note_stream_alive(state)  # type: ignore[arg-type]
    assert state._stream_failures == 2, "a stream that dropped within 30 s keeps its count"
    clock.advance(2)
    _note_stream_alive(state)  # type: ignore[arg-type]
    assert (state._stream_failures, state._stream_backoff_index, state._polling_attempts) == (0, 0, 0)


@dataclass
class _State:
    _stream_active: bool = False
    _stream_failures: int = 0
    _stream_backoff_index: int = 0
    _polling_attempts: int = 0
    _polling_schedule: list[int] = field(default_factory=lambda: [300])
    _stream_connected_at: float | None = None
    _logger: object = NOOP_LOGGER
    _observer: object = NOOP_STREAM_OBSERVER


def test_the_attempt_after_the_cooldown_starts_the_backoff_at_one_second() -> None:
    state = _State()
    err = OSError("dropped")
    # Equal jitter: each delay is between half its step and the step itself.
    assert 0.5 <= _transport_error_delay(state, err) <= 1  # type: ignore[arg-type]
    assert 1 <= _transport_error_delay(state, err) <= 2  # type: ignore[arg-type]
    assert 150 <= _transport_error_delay(state, err) <= 300  # type: ignore[arg-type]
    assert 0.5 <= _transport_error_delay(state, err) <= 1  # type: ignore[arg-type]


def test_a_cooldown_resets_the_count_and_the_backoff() -> None:
    state = _State(_stream_failures=2, _stream_backoff_index=4)
    _cooldown_delay(state, FALLBACK_REASON_MAX_ERRORS)  # type: ignore[arg-type]
    assert (state._stream_failures, state._stream_backoff_index) == (0, 0)


def test_stream_renewed_clears_stream_active_before_reconnect() -> None:
    disconnects: list[object] = []

    class Obs:
        def on_disconnected(self, err: object) -> None:
            disconnects.append(err)

    state = _State(_stream_active=True, _observer=Obs())
    delay = _reconnect_delay_for(state, _StreamRenewed())  # type: ignore[arg-type]
    assert delay == 0.0
    assert state._stream_active is False
    assert disconnects == [None]


def _chunks_that_must_not_be_exhausted():  # type: ignore[no-untyped-def]
    yield b"a" * 3000
    yield b"b" * 3000
    raise AssertionError("read past the bound")


def test_a_stream_error_body_is_read_only_up_to_the_bound() -> None:
    from westyx_nexus._transport import ERROR_BODY_BYTES, read_bounded

    chunks = _chunks_that_must_not_be_exhausted()
    body = read_bounded(chunks, limit=ERROR_BODY_BYTES, deadline=float("inf"), truncate=True)
    assert len(body) == ERROR_BODY_BYTES


async def test_the_async_bound_reads_no_further_either() -> None:
    from westyx_nexus._transport import ERROR_BODY_BYTES, read_bounded_async

    async def chunks():  # type: ignore[no-untyped-def]
        for c in _chunks_that_must_not_be_exhausted():
            yield c

    assert len(await read_bounded_async(chunks(), limit=ERROR_BODY_BYTES, truncate=True)) == ERROR_BODY_BYTES
