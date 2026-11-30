"""The SSE stream's idle deadline: silence is a failure, keepalives are life.

A connection reaped by a load balancer blocks the read forever while the SDK
reports a healthy stream. The read deadline turns that silence into a
transport error the reconnect loop already handles - and keepalive comments
reset it, so a healthy-but-quiet stream is never torn down.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from westyx_nexus import AsyncNexusClient, NexusClient, NexusConfig

_SYNC_BODY = {
    "synced_at": "2026-01-01T00:00:00Z",
    "key_type": "sk",
    "service_kind": "backend",
    "configs": {},
    "secrets": {},
    "flags": {},
}


@dataclass
class _SseState:
    mode: str = "silent"  # "silent" | "pings"
    ping_interval: float = 0.2
    ping_duration: float = 3.0
    stream_connections: int = 0
    stop = None  # set to a threading.Event by the fixture


@pytest.fixture
def sse_state() -> _SseState:
    return _SseState()


@pytest.fixture
def sse_server(sse_state: _SseState) -> Iterator[str]:
    """Mock backend with a real (streamable) /v1/stream endpoint."""
    sse_state.stop = threading.Event()
    server = ThreadingHTTPServer(("127.0.0.1", 0), _SseHandler)
    server.state = sse_state  # type: ignore[attr-defined]
    server.daemon_threads = True
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        sse_state.stop.set()
        server.shutdown()
        server.server_close()


class _SseHandler(BaseHTTPRequestHandler):
    @property
    def state(self) -> _SseState:
        return self.server.state  # type: ignore[attr-defined,no-any-return]

    def log_message(self, format: str, *args) -> None:  # type: ignore[no-untyped-def]
        return

    def do_GET(self) -> None:
        if self.path == "/v1/sync":
            self._sync()
        elif self.path.startswith("/v1/stream"):
            self._stream()
        else:
            self.send_response(404)
            self.end_headers()

    def _sync(self) -> None:
        payload = json.dumps(_SYNC_BODY).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _stream(self) -> None:
        self.state.stream_connections += 1
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        with contextlib.suppress(BrokenPipeError, ConnectionResetError):  # client gave up - the point of the test
            if self.state.mode == "pings":
                self._ping()
            else:
                self._hold_silent()

    def _ping(self) -> None:
        state = self.state
        deadline = time.time() + state.ping_duration
        while time.time() < deadline and not state.stop.is_set():
            self.wfile.write(b": ping\n\n")
            self.wfile.flush()
            time.sleep(state.ping_interval)

    def _hold_silent(self) -> None:
        # Hold the connection open and send nothing.
        deadline = time.time() + 10.0
        while time.time() < deadline and not self.state.stop.is_set():
            time.sleep(0.05)


class _StreamObserver:
    def __init__(self) -> None:
        self.disconnect_causes: list[BaseException | None] = []
        self.reconnect_attempts: list[int] = []
        self.lock = threading.Lock()

    def on_disconnected(self, cause: BaseException | None) -> None:
        with self.lock:
            self.disconnect_causes.append(cause)

    def on_reconnect_attempt(self, attempt: int) -> None:
        with self.lock:
            self.reconnect_attempts.append(attempt)


def _config(base_url: str, **kw) -> NexusConfig:
    return NexusConfig(base_url=base_url, api_key="wxs_test", stream=False, **kw)


def _wait_until(predicate, deadline_s: float) -> bool:
    deadline = time.time() + deadline_s
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(0.05)
    return False


def test_idle_stream_times_out_and_reconnects(sse_server: str, sse_state: _SseState) -> None:
    """Silence past the idle deadline is a transport error, then a reconnect."""
    obs = _StreamObserver()
    with NexusClient.create(
        _config(sse_server, stream_idle_timeout=0.5, stream_observer=obs)
    ) as client:
        client.connect_stream()
        assert _wait_until(lambda: sse_state.stream_connections >= 2, 10.0), (
            "the idle deadline must produce a reconnect, not a silent return"
        )
    # The disconnect carried the transport error - not None, not a cancellation.
    assert obs.disconnect_causes
    assert obs.disconnect_causes[0] is not None
    assert obs.reconnect_attempts


def test_keepalives_reset_the_idle_deadline(sse_server: str, sse_state: _SseState) -> None:
    """A stream sending only `: ping` comments stays up past the deadline."""
    sse_state.mode = "pings"
    sse_state.ping_interval = 0.2
    sse_state.ping_duration = 5.0
    with NexusClient.create(_config(sse_server, stream_idle_timeout=1.5)) as client:
        client.connect_stream()
        assert _wait_until(lambda: client.stream_connected, 5.0)
        time.sleep(3.0)  # twice the idle deadline, fed only by keepalives
        assert client.stream_connected
        assert sse_state.stream_connections == 1


def test_stream_connect_deadline_fires_on_unroutable_address(
    sse_server: str, sse_state: _SseState
) -> None:
    """A black-holed stream endpoint fails fast instead of hanging forever."""
    obs = _StreamObserver()
    with NexusClient.create(
        _config(sse_server, timeout_seconds=0.75, stream_observer=obs)
    ) as client:
        client._stream_url = "https://10.255.255.1/v1/stream"
        client.connect_stream()
        # ConnectTimeout on a black hole, ConnectError on a refusing network -
        # either way the attempt must fail promptly and count as a reconnect.
        assert _wait_until(lambda: bool(obs.reconnect_attempts), 5.0), (
            "the connect attempt must fail within the connect deadline"
        )


@pytest.mark.asyncio
async def test_async_idle_stream_times_out_and_reconnects(
    sse_server: str, sse_state: _SseState
) -> None:
    obs = _StreamObserver()
    client = await AsyncNexusClient.create(
        _config(sse_server, stream_idle_timeout=0.5, stream_observer=obs)
    )
    try:
        client.connect_stream()
        deadline = time.time() + 10.0
        while time.time() < deadline and sse_state.stream_connections < 2:
            await asyncio.sleep(0.05)
        assert sse_state.stream_connections >= 2, (
            "the idle deadline must produce a reconnect, not a silent return"
        )
    finally:
        await client.close()
    assert obs.disconnect_causes
    assert obs.disconnect_causes[0] is not None


@pytest.mark.asyncio
async def test_async_keepalives_reset_the_idle_deadline(
    sse_server: str, sse_state: _SseState
) -> None:
    sse_state.mode = "pings"
    sse_state.ping_interval = 0.2
    sse_state.ping_duration = 5.0
    client = await AsyncNexusClient.create(_config(sse_server, stream_idle_timeout=1.5))
    try:
        client.connect_stream()
        deadline = time.time() + 5.0
        while time.time() < deadline and not client.stream_connected:
            await asyncio.sleep(0.05)
        assert client.stream_connected
        await asyncio.sleep(3.0)  # twice the idle deadline
        assert client.stream_connected
        assert sse_state.stream_connections == 1
    finally:
        await client.close()
