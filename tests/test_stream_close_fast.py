"""Regression test for #364: synchronous NexusClient.close() must not block for _CLOSE_JOIN_S."""

from __future__ import annotations

import http.server
import json
import threading
import time

from westyx_nexus import NexusClient, NexusConfig


def test_sync_client_close_interrupts_active_sse_stream_immediately() -> None:
    sse_connected = threading.Event()
    release_server = threading.Event()

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/v1/sync":
                body = json.dumps(
                    {
                        "synced_at": "2026-11-28T08:00:00Z",
                        "key_type": "sk",
                        "service_kind": "backend",
                        "configs": {"k": {"value": "v", "source": "service"}},
                        "flags": {},
                    }
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == "/v1/stream":
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                try:
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
                    sse_connected.set()
                    release_server.wait(timeout=10.0)
                except OSError:
                    pass
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()
    try:
        client = NexusClient.create(
            NexusConfig(base_url=f"http://127.0.0.1:{port}", api_key="wxs_test", stream=True)
        )
        try:
            assert sse_connected.wait(timeout=5.0), "SSE stream did not connect"
            # Give the reader thread a brief moment to block in recv() after the keepalive.
            time.sleep(0.05)

            start = time.monotonic()
            client.close()
            elapsed = time.monotonic() - start

            assert elapsed < 1.0, f"NexusClient.close() blocked for {elapsed:.3f}s with active SSE stream"
        finally:
            client.close()
    finally:
        release_server.set()
        server.shutdown()
        server.server_close()
