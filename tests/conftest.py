"""Shared pytest fixtures.

Spins up an in-process :mod:`http.server` that mimics the
``GET /v1/sync`` and ``POST /v1/auth/token-exchange`` endpoints of
the Nexus backend. No external dependencies.
"""

from __future__ import annotations

import json
import os
import sys
import threading
from collections.abc import Iterator
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

_MAX_MEM_ENV = "NEXUS_PYTEST_MAX_MEM_GB"
_DEFAULT_MAX_MEM_GB = 10.0


def pytest_configure(config: pytest.Config) -> None:
    """Cap the test process's address space (Linux) so a runaway test raises
    MemoryError with a stack trace instead of being OOM-killed with its parent.
    ``NEXUS_PYTEST_MAX_MEM_GB`` overrides the 10 GB default; ``<= 0`` disables it.
    """
    if not sys.platform.startswith("linux"):
        return
    import resource

    limit_gb = float(os.environ.get(_MAX_MEM_ENV, _DEFAULT_MAX_MEM_GB))
    if limit_gb <= 0:
        return
    limit_bytes = int(limit_gb * 1024**3)
    soft, hard = resource.getrlimit(resource.RLIMIT_AS)
    if hard != resource.RLIM_INFINITY:
        limit_bytes = min(limit_bytes, hard)
    if soft == resource.RLIM_INFINITY or soft > limit_bytes:
        resource.setrlimit(resource.RLIMIT_AS, (limit_bytes, hard))

_FULL_BODY = {
    "synced_at": "2026-01-01T00:00:00Z",
    "key_type": "sk",
    "service_kind": "backend",
    "configs": {
        "database.url": {"value": "postgres://localhost", "source": "service"},
        "max.items": {"value": 42, "source": "service"},
    },
    "secrets": {
        "DB_PASSWORD": {"value": "super-secret", "version": 1, "type": "text", "source": "service"},
    },
    "flags": {
        "new.checkout": {"is_active": True, "source": "service"},
    },
}

_PUBLIC_BODY = {
    "synced_at": "2026-01-01T00:00:00Z",
    "key_type": "pk",
    "service_kind": "backend",
    "configs": {
        "public.banner": {"value": "Hello", "source": "service"},
    },
    "flags": {
        "new.checkout": {"is_active": True, "source": "service"},
    },
}

_FRONTEND_BODY = {
    "synced_at": "2026-01-01T00:00:00Z",
    "key_type": "pk",
    "service_kind": "frontend",
    "configs": {
        "public.banner": {"value": "Hello", "source": "service"},
    },
    "flags": {
        "new.checkout": {"is_active": True, "source": "service"},
    },
}


@dataclass
class _MockState:
    """Knobs the tests flip to drive the mock backend."""

    sync_status: int = 200
    sync_quarantine_body: dict | None = None  # when set and sync_status==429, send this body
    served_count: int = 0
    body_override: dict | None = None
    # Stream knobs
    stream_status: int = 503  # default: fast-refuse to avoid blocking tests
    stream_quarantine_body: dict | None = None  # when set and stream_status==429, send this body
    stream_retry_after: str | None = None  # Retry-After header value for stream 429
    # Token-exchange knobs
    token_exchange_status: int = 200
    token_exchange_body: dict = field(
        default_factory=lambda: {
            "session_token": "session-jwt-12345",
            "token_type": "Bearer",
            "expires_in": 3600,
            "service_kind": "backend",
            "wif_provider": "kubernetes",
        }
    )
    token_exchange_calls: int = 0
    last_authorization: str = ""
    last_api_key: str = ""
    last_token_exchange_request: dict | None = None
    # evaluate-ab knobs
    evaluate_ab_status: int = 200
    evaluate_ab_body: dict = field(
        default_factory=lambda: {"results": {"checkout-v2": True, "ui-redesign": False}}
    )
    evaluate_ab_calls: int = 0
    last_evaluate_ab_request: dict | None = None
    last_evaluate_ab_authorization: str = ""
    last_evaluate_ab_api_key: str = ""


@pytest.fixture
def mock_state() -> _MockState:
    return _MockState()


def _json(handler: BaseHTTPRequestHandler, status: int, body: object, headers: dict[str, str] | None = None) -> None:
    payload = json.dumps(body).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    for name, value in (headers or {}).items():
        handler.send_header(name, value)
    handler.send_header("Content-Length", str(len(payload)))
    handler.end_headers()
    handler.wfile.write(payload)


def _bare(handler: BaseHTTPRequestHandler, status: int, headers: dict[str, str] | None = None) -> None:
    handler.send_response(status)
    for name, value in (headers or {}).items():
        handler.send_header(name, value)
    handler.end_headers()


class _MockHandler(BaseHTTPRequestHandler):
    """The mock backend; its knobs are the server's ``state`` (a :class:`_MockState`)."""

    @property
    def state(self) -> _MockState:
        return self.server.state  # type: ignore[attr-defined,no-any-return]

    def log_message(self, format: str, *args: object) -> None:  # silence access logs
        return

    def _read_json(self) -> dict | None:
        raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        try:
            return json.loads(raw or b"{}")
        except json.JSONDecodeError:
            return None

    def do_GET(self) -> None:
        if self.path == "/v1/sync":
            self._sync()
        elif self.path.startswith("/v1/stream"):
            self._stream()
        else:
            _bare(self, 404)

    def do_POST(self) -> None:
        if self.path == "/v1/auth/token-exchange":
            self._token_exchange()
        elif self.path == "/v1/flags/evaluate-ab":
            self._evaluate_ab()
        else:
            _bare(self, 404)

    def _sync(self) -> None:
        state = self.state
        state.served_count += 1
        state.last_authorization = self.headers.get("Authorization", "")
        state.last_api_key = self.headers.get("X-Nexus-API-Key", "")
        if state.sync_status == 429 and state.sync_quarantine_body is not None:
            _json(self, 429, state.sync_quarantine_body)
        elif state.sync_status != 200:
            _bare(self, state.sync_status)
        else:
            _json(self, 200, self._sync_body(), {"ETag": '"v1"'})

    def _sync_body(self) -> dict:
        if self.state.body_override is not None:
            return self.state.body_override
        return _PUBLIC_BODY if self.headers.get("X-Nexus-API-Key", "").startswith("wxp_") else _FULL_BODY

    def _stream(self) -> None:
        state = self.state
        retry = {"Retry-After": state.stream_retry_after} if state.stream_retry_after is not None else {}
        if state.stream_status == 429 and state.stream_quarantine_body is not None:
            _json(self, 429, state.stream_quarantine_body, retry)
        elif state.stream_status == 429:
            _bare(self, 429, retry)
        else:
            # stream_status == 200 is not implemented (no test needs live SSE here)
            _bare(self, state.stream_status if state.stream_status != 200 else 503)

    def _token_exchange(self) -> None:
        state = self.state
        state.token_exchange_calls += 1
        state.last_token_exchange_request = self._read_json()
        if state.token_exchange_status != 200:
            _bare(self, state.token_exchange_status)
        else:
            _json(self, 200, state.token_exchange_body)

    def _evaluate_ab(self) -> None:
        state = self.state
        state.evaluate_ab_calls += 1
        state.last_evaluate_ab_authorization = self.headers.get("Authorization", "")
        state.last_evaluate_ab_api_key = self.headers.get("X-Nexus-API-Key", "")
        state.last_evaluate_ab_request = self._read_json()
        if state.evaluate_ab_status == 403:
            # The backend's add-on refusal carries this code (featureflags.ErrAddonNotAvailable).
            _json(self, 403, {"error": "ab_testing add-on not active"})
        elif state.evaluate_ab_status != 200:
            _bare(self, state.evaluate_ab_status, {"Content-Length": "0"})
        else:
            _json(self, 200, state.evaluate_ab_body)


@pytest.fixture
def mock_server(mock_state: _MockState) -> Iterator[str]:
    """Start an HTTP server returning canned sync responses, yield its base URL."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), _MockHandler)
    server.state = mock_state  # type: ignore[attr-defined]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture
def frontend_body() -> dict:
    return dict(_FRONTEND_BODY)


def _file_secret_body(value: str = "-----BEGIN CERT-----\nABCD\n-----END CERT-----\n") -> dict:
    return {
        "synced_at": "2026-01-01T00:00:00Z",
        "key_type": "sk",
        "service_kind": "backend",
        "configs": {},
        "secrets": {
            "TLS_CERT": {
                "value": value,
                "version": 1,
                "type": "file",
                "source": "service",
            },
            "DB_PASSWORD": {
                "value": "super-secret",
                "version": 1,
                "type": "text",
                "source": "service",
            },
        },
        "flags": {},
    }


@pytest.fixture
def file_secret_body() -> dict:
    return _file_secret_body()


@pytest.fixture
def make_file_secret_body():
    return _file_secret_body
