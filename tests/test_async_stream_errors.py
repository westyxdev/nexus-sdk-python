"""Async SSE stream error branches: fatal status and a quarantine 429.

These drive the async _run_stream / _check_stream_status state machine, the
part of § 3.2 covered on the sync side (test_polling_reconnect) but not the
async one.
"""

from __future__ import annotations

import asyncio
import json
import threading
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from westyx_nexus import AsyncNexusClient, HaltReason, NexusConfig
from westyx_nexus.observer import FALLBACK_REASON_RATE_LIMITED

_SYNC_BODY = {
    "synced_at": "2026-01-01T00:00:00Z",
    "key_type": "sk",
    "service_kind": "backend",
    "configs": {},
    "secrets": {},
    "flags": {},
}


class _StreamState:
    def __init__(self) -> None:
        self.stream_status = 200
        self.quarantine_body: dict | None = None


@pytest.fixture
def stream_error_server() -> Iterator[tuple[str, _StreamState]]:
    state = _StreamState()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:
            return

        def do_GET(self) -> None:
            if self.path == "/v1/sync":
                payload = json.dumps(_SYNC_BODY).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            if self.path.startswith("/v1/stream"):
                if state.quarantine_body is not None:
                    payload = json.dumps(state.quarantine_body).encode("utf-8")
                    self.send_response(429)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                    return
                self.send_response(state.stream_status)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        yield f"http://127.0.0.1:{port}", state
    finally:
        server.shutdown()
        server.server_close()


class _CapturingObserver:
    def __init__(self) -> None:
        self.fallbacks: list[str] = []
        self.quarantines: list[tuple[str, datetime]] = []

    def on_fallback(self, reason: str) -> None:
        self.fallbacks.append(reason)

    def on_quarantined(self, reason: str, expires_at: datetime) -> None:
        self.quarantines.append((reason, expires_at))


async def _await_until(pred, timeout: float = 5.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if pred():
            return True
        await asyncio.sleep(0.02)
    return False


@pytest.mark.asyncio
async def test_async_stream_401_holds(
    stream_error_server: tuple[str, _StreamState],
) -> None:
    base_url, state = stream_error_server
    state.stream_status = 401
    observer = _CapturingObserver()
    client = await AsyncNexusClient.create(
        NexusConfig(base_url=base_url, api_key="wxs_test", stream=False, stream_observer=observer)
    )
    try:
        client.connect_stream()
        assert await _await_until(lambda: client.halt_reason == HaltReason.UNAUTHORIZED), "401 did not hold"
        assert client.stream_connected is False
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_async_stream_429_quarantine_notifies(
    stream_error_server: tuple[str, _StreamState],
) -> None:
    base_url, state = stream_error_server
    expires = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
    state.quarantine_body = {"error": "quarantined", "reason": "abuse", "expires_at": expires}
    observer = _CapturingObserver()
    client = await AsyncNexusClient.create(
        NexusConfig(base_url=base_url, api_key="wxs_test", stream=False, stream_observer=observer)
    )
    try:
        client.connect_stream()
        assert await _await_until(lambda: bool(observer.quarantines)), "429 quarantine not notified"
        reason, _ = observer.quarantines[0]
        assert reason == "abuse"
    finally:
        await client.close()  # sets stop; the long quarantine wait returns at once


@pytest.mark.asyncio
async def test_async_stream_plain_429_falls_back_to_polling(
    stream_error_server: tuple[str, _StreamState],
) -> None:
    base_url, state = stream_error_server
    state.stream_status = 429  # no quarantine body, no Retry-After
    observer = _CapturingObserver()
    client = await AsyncNexusClient.create(
        NexusConfig(base_url=base_url, api_key="wxs_test", stream=False, stream_observer=observer)
    )
    try:
        client.connect_stream()
        assert await _await_until(
            lambda: FALLBACK_REASON_RATE_LIMITED in observer.fallbacks
        ), "plain 429 did not fall back to polling"
    finally:
        await client.close()  # the 5-minute reconnect wait returns at once on stop
