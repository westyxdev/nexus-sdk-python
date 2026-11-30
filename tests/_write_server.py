"""The in-process server both write-API suites run against: /v1/sync plus the secret writes."""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

SYNC_BODY = {
    "synced_at": "2026-01-01T00:00:00Z",
    "key_type": "sk",
    "service_kind": "backend",
    "configs": {},
    "secrets": {
        "DB_PASSWORD": {"value": "super-secret", "version": 1, "type": "text", "source": "service"},
    },
    "flags": {},
}

SYNC_BODY_PK = {
    "synced_at": "2026-01-01T00:00:00Z",
    "key_type": "pk",
    "service_kind": "backend",
    "configs": {},
    "flags": {},
}

_SECRETS_PREFIX = "/v1/secrets/"


@dataclass
class WriteState:
    """Knobs for write endpoint responses."""

    set_secret_status: int = 201
    last_set_secret_body: dict | None = None
    last_set_secret_api_key: str = ""
    set_secret_calls: int = 0
    delete_secret_status: int = 200
    last_delete_key: str = ""
    last_delete_version: str | None = None
    delete_secret_calls: int = 0


class _WriteHandler(BaseHTTPRequestHandler):
    @property
    def state(self) -> WriteState:
        return self.server.state  # type: ignore[attr-defined,no-any-return]

    def log_message(self, format: str, *args: object) -> None:
        return

    def _send_json(self, status: int, body: dict) -> None:
        payload = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _send_empty(self, status: int) -> None:
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self) -> None:
        if self.path == "/v1/sync":
            public = self.headers.get("X-Nexus-API-Key", "").startswith("wxp_")
            self._send_json(200, SYNC_BODY_PK if public else SYNC_BODY)
        else:
            self._send_empty(503 if self.path.startswith("/v1/stream") else 404)

    def do_POST(self) -> None:
        if self.path != "/v1/secrets":
            self._send_empty(404)
            return
        state = self.state
        state.set_secret_calls += 1
        state.last_set_secret_api_key = self.headers.get("X-Nexus-API-Key", "")
        raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        try:
            state.last_set_secret_body = json.loads(raw or b"{}")
        except json.JSONDecodeError:
            state.last_set_secret_body = None
        self._send_empty(state.set_secret_status)

    def do_DELETE(self) -> None:
        parsed = urlparse(self.path)
        if not parsed.path.startswith(_SECRETS_PREFIX):
            self._send_empty(404)
            return
        state = self.state
        state.delete_secret_calls += 1
        state.last_delete_key = parsed.path[len(_SECRETS_PREFIX) :]
        state.last_delete_version = parse_qs(parsed.query).get("version", [None])[0]
        self._send_empty(state.delete_secret_status)


@contextmanager
def write_server(state: WriteState) -> Iterator[str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _WriteHandler)
    server.state = state  # type: ignore[attr-defined]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
