"""The SSE line reader is bounded and splits every separator correctly.

httpx's own line decoder has no length bound, so a server that never emits a
newline would buffer without limit. ``_BoundedLineBuffer`` caps a single line
and drops the stream instead. An integration test drives a real event through
the byte reader so the iter_bytes path is exercised end to end.
"""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from westyx_nexus import AsyncNexusClient, NexusClient, NexusConfig
from westyx_nexus.client import _MAX_SSE_LINE_BYTES, _BoundedLineBuffer

# ── _BoundedLineBuffer unit tests ─────────────────────────────────────────────


def test_lf_splitting_strips_endings() -> None:
    buf = _BoundedLineBuffer(1024)
    assert buf.push(b"event: x\n\n") == ["event: x", ""]


def test_crlf_splitting() -> None:
    buf = _BoundedLineBuffer(1024)
    assert buf.push(b"a\r\nb\r\n") == ["a", "b"]


def test_lone_cr_splitting() -> None:
    buf = _BoundedLineBuffer(1024)
    assert buf.push(b"a\rb\r") == ["a"]  # trailing CR is deferred (may be CRLF)
    assert buf.push(b"\n") == ["b"]  # the deferred CR + this LF form one CRLF


def test_cr_at_chunk_boundary_is_not_double_split() -> None:
    """A CR ending a chunk must join a following LF as one CRLF, not split twice."""
    buf = _BoundedLineBuffer(1024)
    assert buf.push(b"a\r") == []  # CR held back
    assert buf.push(b"\nb\n") == ["a", "b"]  # not ["a", "", "b"]


def test_partial_line_accumulates_until_newline() -> None:
    buf = _BoundedLineBuffer(1024)
    assert buf.push(b"eve") == []
    assert buf.push(b"nt: ") == []
    assert buf.push(b"secret.updated\n") == ["event: secret.updated"]


def test_line_over_the_cap_raises() -> None:
    buf = _BoundedLineBuffer(16)
    with pytest.raises(OSError, match="SSE line exceeded"):
        buf.push(b"x" * 17)  # no newline, over the cap


def test_accumulating_partial_over_the_cap_raises() -> None:
    buf = _BoundedLineBuffer(16)
    assert buf.push(b"x" * 10) == []
    with pytest.raises(OSError, match="SSE line exceeded"):
        buf.push(b"y" * 10)  # cumulative 20 > 16, still no newline


def test_terminated_line_at_the_cap_is_allowed() -> None:
    buf = _BoundedLineBuffer(16)
    assert buf.push(b"x" * 16 + b"\n") == ["x" * 16]  # terminated - not a buffering risk


def test_invalid_utf8_is_replaced_not_raised() -> None:
    buf = _BoundedLineBuffer(1024)
    assert buf.push(b"\xff\xfe\n") == ["��"]


def test_default_cap_is_256_kib() -> None:
    assert _MAX_SSE_LINE_BYTES == 256 * 1024


# ── Integration: a real event dispatches through the iter_bytes reader ─────────


class _DispatchState:
    def __init__(self) -> None:
        self.sync_calls = 0
        self.stop = threading.Event()
        self.lock = threading.Lock()


@pytest.fixture
def dispatch_server() -> Iterator[tuple[str, _DispatchState]]:
    state = _DispatchState()
    body = json.dumps({
        "synced_at": "2026-01-01T00:00:00Z",
        "key_type": "sk",
        "service_kind": "backend",
        "configs": {},
        "secrets": {},
        "flags": {"new.checkout": {"is_active": True, "source": "service"}},
    }).encode("utf-8")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:
            return

        def do_GET(self) -> None:
            if self.path == "/v1/sync":
                with state.lock:
                    state.sync_calls += 1
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path.startswith("/v1/stream"):
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.end_headers()
                try:
                    # One real event, deliberately chunked mid-frame so the
                    # bounded reader has to reassemble across reads.
                    self.wfile.write(b"event: flag.upda")
                    self.wfile.flush()
                    time.sleep(0.02)
                    self.wfile.write(b"ted\n\n")
                    self.wfile.flush()
                    deadline = time.time() + 5.0
                    while time.time() < deadline and not state.stop.is_set():
                        time.sleep(0.02)
                except (BrokenPipeError, ConnectionResetError):
                    pass
                return
            self.send_response(404)
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        yield f"http://127.0.0.1:{port}", state
    finally:
        state.stop.set()
        server.shutdown()
        server.server_close()


def _wait_until(pred, timeout: float = 5.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if pred():
            return True
        time.sleep(0.02)
    return False


def test_sync_client_dispatches_a_chunked_event(
    dispatch_server: tuple[str, _DispatchState],
) -> None:
    base_url, state = dispatch_server
    with NexusClient.create(
        NexusConfig(base_url=base_url, api_key="wxs_test", stream=False)
    ) as client:
        initial = state.sync_calls  # the create() sync
        client.connect_stream()
        # The event triggers a second /v1/sync through the byte reader.
        assert _wait_until(lambda: state.sync_calls > initial), "event did not dispatch a sync"
        client.disconnect_stream()


async def _await_until(pred, timeout: float = 5.0) -> bool:
    import asyncio

    deadline = time.time() + timeout
    while time.time() < deadline:
        if pred():
            return True
        await asyncio.sleep(0.02)  # yield to the loop so the stream task runs
    return False


@pytest.mark.asyncio
async def test_async_client_dispatches_a_chunked_event(
    dispatch_server: tuple[str, _DispatchState],
) -> None:
    base_url, state = dispatch_server
    client = await AsyncNexusClient.create(
        NexusConfig(base_url=base_url, api_key="wxs_test", stream=False)
    )
    try:
        initial = state.sync_calls
        client.connect_stream()
        assert await _await_until(lambda: state.sync_calls > initial), "event did not dispatch a sync"
        await client.disconnect_stream()
    finally:
        await client.close()


def test_a_whole_oversized_line_in_one_chunk_is_refused() -> None:
    from westyx_nexus.client import _BoundedLineBuffer

    buf, chunk = _BoundedLineBuffer(16), b"A" * 100 + b"\n"
    with pytest.raises(OSError):
        buf.push(chunk)


def test_an_oversized_line_followed_by_more_data_is_refused() -> None:
    from westyx_nexus.client import _BoundedLineBuffer

    buf, chunk = _BoundedLineBuffer(16), b"ok\n" + b"B" * 40 + b"\r\nnext"
    with pytest.raises(OSError):
        buf.push(chunk)


def test_a_line_at_the_bound_passes() -> None:
    from westyx_nexus.client import _BoundedLineBuffer

    assert _BoundedLineBuffer(16).push(b"C" * 16 + b"\n") == ["C" * 16]


def test_a_multibyte_character_split_across_chunks_survives() -> None:
    from westyx_nexus.client import _BoundedLineBuffer

    buf = _BoundedLineBuffer(1024)
    encoded = "data: árvíztűrő\n".encode()
    assert buf.push(encoded[:8]) == []
    assert buf.push(encoded[8:]) == ["data: árvíztűrő"]
