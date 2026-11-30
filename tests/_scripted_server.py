"""A loopback server whose answer per path is a function the test sets."""

from __future__ import annotations

import contextlib
import json
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

SYNC_BODY: dict[str, Any] = {
    "synced_at": "2026-11-12T00:00:00Z",
    "key_type": "sk",
    "service_kind": "backend",
    "configs": {"greeting": {"value": "hi", "source": "service"}},
    "secrets": {"DB_PASSWORD": {"value": "hunter2", "version": 1, "type": "text", "source": "s"}},
    "flags": {"new.checkout": {"is_active": True, "source": "service"}},
}

DISABLED = {"error": "environment_disabled"}


@dataclass
class Reply:
    status: int = 200
    body: Any = None
    headers: dict[str, str] = field(default_factory=dict)
    # For /v1/stream with status 200: lines to send, then close.
    stream_lines: list[str] | None = None
    # A body sent in pieces, ``pause`` seconds apart; with ``until`` set, the last
    # piece repeats until that event is set (a trickling server).
    chunks: list[bytes] | None = None
    pause: float = 0.0
    until: threading.Event | None = None


Handler = Callable[[str, dict[str, str]], Reply]


@dataclass
class Scripted:
    url: str = ""
    routes: dict[str, Handler] = field(default_factory=dict)
    requests: list[tuple[str, str, dict[str, str]]] = field(default_factory=list)

    def count(self, path: str) -> int:
        return sum(1 for _, p, _ in self.requests if p == path)

    def reply(self, path: str, reply: Reply | Handler) -> None:
        self.routes[path] = reply if callable(reply) else (lambda _m, _h, r=reply: r)


# A repeated piece stops after 64 MiB or 15 s, so a client that reads without a
# bound fails its test instead of exhausting memory.
_TRICKLE_BUDGET_BYTES = 64 * 1024 * 1024
_TRICKLE_MAX_S = 15.0


def _payload(body: Any) -> bytes:
    if body is None:
        return b""
    return body.encode() if isinstance(body, str) else json.dumps(body).encode()


class _ScriptedHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    @property
    def state(self) -> Scripted:
        return self.server.state  # type: ignore[attr-defined,no-any-return]

    def log_message(self, format: str, *args: object) -> None:
        return

    def _handle(self, method: str) -> None:
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length:
            self.rfile.read(length)
        path = self.path.split("?")[0]
        headers = {k.lower(): v for k, v in self.headers.items()}
        self.state.requests.append((method, path, headers))
        handler = self.state.routes.get(path)
        reply = handler(method, headers) if handler else Reply(404)
        if reply.stream_lines is not None:
            self._send_lines(reply)
        elif reply.chunks is not None:
            self._send_chunks(reply)
        else:
            self._send_whole(reply)

    def _send_whole(self, reply: Reply) -> None:
        payload = _payload(reply.body)
        self.send_response(reply.status)
        self.send_header("Content-Type", "application/json")
        for k, v in reply.headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _send_lines(self, reply: Reply) -> None:
        self.send_response(reply.status)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Connection", "close")
        self.end_headers()
        for line in reply.stream_lines or []:
            self.wfile.write((line + "\n").encode())
            self.wfile.flush()
        self.close_connection = True

    def _send_chunks(self, reply: Reply) -> None:
        self.send_response(reply.status)
        for k, v in reply.headers.items():
            self.send_header(k, v)
        self.send_header("Connection", "close")
        self.end_headers()
        with contextlib.suppress(OSError):  # the client hung up, which is what these replies test
            self._trickle(reply)
        self.close_connection = True

    def _trickle(self, reply: Reply) -> None:
        pieces = list(reply.chunks or [])
        give_up, budget = time.monotonic() + _TRICKLE_MAX_S, _TRICKLE_BUDGET_BYTES
        while pieces and time.monotonic() < give_up and budget > 0:
            budget -= len(pieces[0])
            self.wfile.write(pieces[0])
            self.wfile.flush()
            if len(pieces) > 1 or reply.until is None or reply.until.is_set():
                pieces.pop(0)
            time.sleep(reply.pause)

    def do_GET(self) -> None:
        self._handle("GET")

    def do_POST(self) -> None:
        self._handle("POST")

    def do_DELETE(self) -> None:
        self._handle("DELETE")

    def do_PUT(self) -> None:
        self._handle("PUT")


@contextmanager
def scripted_server() -> Iterator[Scripted]:
    state = Scripted()
    state.reply("/v1/sync", Reply(200, SYNC_BODY, {"ETag": '"v1"'}))
    state.reply("/v1/stream", Reply(503))
    server = ThreadingHTTPServer(("127.0.0.1", 0), _ScriptedHandler)
    server.state = state  # type: ignore[attr-defined]
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    state.url = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        yield state
    finally:
        server.shutdown()
        server.server_close()
