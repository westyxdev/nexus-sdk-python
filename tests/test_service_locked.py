from __future__ import annotations

import httpx
import pytest

from westyx_nexus import (
    FALLBACK_REASON_SERVICE_LOCKED,
    HaltReason,
    NexusApiError,
    NexusClient,
    NexusConfig,
    NexusServiceLockedError,
    StreamObserver,
)
from westyx_nexus._transport import Reply
from westyx_nexus.client import _api_error, _stream_failure, _StreamHeld
from westyx_nexus.errors import NexusUnauthorizedError

LOCKED = b'{"error":"service_locked"}'


def test_api_error_maps_423_service_locked() -> None:
    resp = Reply(423, httpx.Headers(), LOCKED)
    err = _api_error("sync", resp, NexusUnauthorizedError())
    assert isinstance(err, NexusServiceLockedError)
    assert isinstance(err, NexusApiError)
    assert err.status_code == 423
    assert err.code == "service_locked"


def test_api_error_keeps_other_423_as_plain_api_error() -> None:
    resp = Reply(423, httpx.Headers(), b'{"error":"other_lock"}')
    err = _api_error("sync", resp, NexusUnauthorizedError())
    assert isinstance(err, NexusApiError)
    assert not isinstance(err, NexusServiceLockedError)
    assert err.status_code == 423
    assert err.code == "other_lock"


def test_a_stream_423_service_locked_is_held() -> None:
    from westyx_nexus._holds import Holds
    from westyx_nexus.logger import NOOP_LOGGER
    from westyx_nexus.observer import NOOP_STREAM_OBSERVER

    class _Client:
        _logger = NOOP_LOGGER
        _observer = NOOP_STREAM_OBSERVER
        _holds = Holds()

        def _unauthorized(self) -> NexusUnauthorizedError:
            return NexusUnauthorizedError()

    client = _Client()
    refusal = _stream_failure(client, Reply(423, httpx.Headers(), LOCKED))  # type: ignore[arg-type]
    assert isinstance(refusal, _StreamHeld)
    assert client._holds.reason == HaltReason.SERVICE_LOCKED


def test_sync_and_stream_stop_on_423_service_locked(monkeypatch: pytest.MonkeyPatch) -> None:
    sync_calls = 0
    stream_calls = 0
    locked = False
    fallbacks: list[str] = []
    reconnects: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal sync_calls, stream_calls
        if request.url.path == "/v1/stream":
            stream_calls += 1
            return httpx.Response(423, content=LOCKED)
        sync_calls += 1
        if locked:
            return httpx.Response(423, content=LOCKED)
        return httpx.Response(
            200,
            json={
                "synced_at": "2026-11-19T00:00:00Z",
                "key_type": "sk",
                "flags": {"a": {"is_active": True, "source": "env"}},
            },
        )

    transport = httpx.MockTransport(handler)
    real_client = httpx.Client
    monkeypatch.setattr(httpx, "Client", lambda **_kw: real_client(transport=transport))

    class Obs(StreamObserver):
        def on_fallback(self, reason: str) -> None:
            fallbacks.append(reason)

        def on_reconnect_attempt(self, attempt: int) -> None:
            reconnects.append(attempt)

    client = NexusClient.create(
        NexusConfig(
            base_url="https://svc.westyx.dev",
            api_key="wxs_test_key_1234567890",
            ttl_seconds=60.0,
            stream=False,
            stream_observer=Obs(),
        )
    )
    try:
        client.connect_stream()
        assert client._stream_thread is not None
        for _ in range(100):
            if fallbacks:
                break
            client._stream_thread.join(timeout=0.05)
        # The stream waits out the lockdown hold instead of ending for good (#320).
        assert client._stream_thread.is_alive()
        assert stream_calls == 1
        assert reconnects == []
        assert fallbacks == [FALLBACK_REASON_SERVICE_LOCKED]

        locked = True
        with pytest.raises(NexusServiceLockedError):
            client.sync()
        assert client.halt_reason == HaltReason.SERVICE_LOCKED
    finally:
        client.close()
