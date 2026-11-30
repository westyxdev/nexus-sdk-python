"""A3: a credential-bearing request must never follow a server-chosen redirect.

httpx does not follow redirects unless asked, but the SDK sets
``follow_redirects=False`` explicitly so the guarantee does not rest on the
default staying put. A 3xx from /v1/sync is treated as an unexpected status;
the redirect target is never contacted (which is where the auth header would
otherwise be replayed).
"""

from __future__ import annotations

import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from westyx_nexus import AsyncNexusClient, NexusClient, NexusConfig, NexusInitError


class _RedirectState:
    def __init__(self) -> None:
        self.leaked_hits = 0
        self.lock = threading.Lock()


@pytest.fixture
def redirect_server() -> Iterator[tuple[str, _RedirectState]]:
    state = _RedirectState()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:
            return

        def do_GET(self) -> None:
            if self.path == "/v1/sync":
                # Point the redirect at an endpoint on this same server so a
                # follow would be observable as a hit on /leaked.
                self.send_response(302)
                self.send_header("Location", "/leaked")
                self.send_header("Content-Length", "0")
                self.end_headers()
            elif self.path == "/leaked":
                with state.lock:
                    state.leaked_hits += 1
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()
            else:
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


def test_sync_client_does_not_follow_a_redirect(
    redirect_server: tuple[str, _RedirectState],
) -> None:
    base_url, state = redirect_server
    cfg = NexusConfig(base_url=base_url, api_key="wxs_test", stream=False)
    with pytest.raises(NexusInitError):
        NexusClient.create(cfg)
    assert state.leaked_hits == 0, "the SDK followed a redirect to a server-chosen host"


@pytest.mark.asyncio
async def test_async_client_does_not_follow_a_redirect(
    redirect_server: tuple[str, _RedirectState],
) -> None:
    base_url, state = redirect_server
    cfg = NexusConfig(base_url=base_url, api_key="wxs_test", stream=False)
    with pytest.raises(NexusInitError):
        await AsyncNexusClient.create(cfg)
    assert state.leaked_hits == 0, "the SDK followed a redirect to a server-chosen host"
