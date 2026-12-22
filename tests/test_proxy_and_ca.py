"""Closed-network HTTP/1.1 CONNECT proxy and custom Root CA tests (#627)."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import shutil
import socket
import ssl
import subprocess
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
import pytest

from westyx_nexus import (
    CA_CERT_ENV,
    CLOSED_NETWORK_ENV,
    DEFAULT_PROXY_PORT,
    PROXY_PORT_ENV,
    PROXY_URL_ENV,
    AsyncNexusClient,
    NexusClient,
    NexusConfig,
    NexusInitError,
    WIFConfig,
)
from westyx_nexus.wif import _entra_client, _metadata_client

_PROXY_ENV_VARS = (
    CLOSED_NETWORK_ENV,
    PROXY_PORT_ENV,
    PROXY_URL_ENV,
    CA_CERT_ENV,
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "ALL_PROXY",
    "all_proxy",
    "NO_PROXY",
    "no_proxy",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
)


@pytest.fixture(autouse=True)
def _clean_proxy_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in _PROXY_ENV_VARS:
        monkeypatch.delenv(name, raising=False)


def _run_openssl(args: list[str]) -> None:
    openssl_bin = shutil.which("openssl")
    assert openssl_bin is not None, "openssl binary is required for TLS tests"
    subprocess.run(  # noqa: S603
        [openssl_bin, *args],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )


def _generate_ca_and_leaf(directory: Path) -> tuple[Path, Path, Path]:
    ca_key = directory / "ca.key"
    ca_cert = directory / "ca.pem"
    leaf_key = directory / "leaf.key"
    leaf_csr = directory / "leaf.csr"
    leaf_cert = directory / "leaf.pem"
    ext_file = directory / "leaf.ext"
    ext_file.write_text(
        "\n".join(
            [
                "basicConstraints=critical,CA:FALSE",
                "keyUsage=critical,digitalSignature,keyEncipherment",
                "extendedKeyUsage=serverAuth",
                "subjectKeyIdentifier=hash",
                "authorityKeyIdentifier=keyid,issuer",
                "subjectAltName=IP:127.0.0.1,DNS:localhost",
            ]
        ),
        encoding="utf-8",
    )
    _run_openssl(
        [
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(ca_key),
            "-out",
            str(ca_cert),
            "-days",
            "2",
            "-subj",
            "/CN=Westyx Test Root CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-addext",
            "subjectKeyIdentifier=hash",
        ]
    )
    _run_openssl(
        [
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(leaf_key),
            "-out",
            str(leaf_csr),
            "-subj",
            "/CN=localhost",
        ]
    )
    _run_openssl(
        [
            "x509",
            "-req",
            "-in",
            str(leaf_csr),
            "-CA",
            str(ca_cert),
            "-CAkey",
            str(ca_key),
            "-CAcreateserial",
            "-out",
            str(leaf_cert),
            "-days",
            "2",
            "-extfile",
            str(ext_file),
        ]
    )
    return ca_cert, leaf_cert, leaf_key


class _ConnectProxy:
    """Minimal loopback HTTP/1.1 CONNECT tunnel proxy recording target authorities."""

    def __init__(self) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(64)
        self._sock.settimeout(0.1)
        self.port: int = int(self._sock.getsockname()[1])
        self.url: str = f"http://127.0.0.1:{self.port}"
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self.connect_targets: list[str] = []
        self._sockets: list[socket.socket] = []
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _track(self, sock: socket.socket) -> None:
        with self._lock:
            self._sockets.append(sock)

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                client_sock, _ = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            self._track(client_sock)
            threading.Thread(target=self._handle, args=(client_sock,), daemon=True).start()

    def _handle(self, client_sock: socket.socket) -> None:
        upstream: socket.socket | None = None
        try:
            client_sock.settimeout(5.0)
            buf = bytearray()
            while b"\r\n\r\n" not in buf and len(buf) < 8192:
                chunk = client_sock.recv(4096)
                if not chunk:
                    return
                buf.extend(chunk)
            header_end = buf.find(b"\r\n\r\n")
            if header_end == -1:
                client_sock.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                return
            first_line = bytes(buf[:header_end]).split(b"\r\n", 1)[0].decode("ascii", "replace")
            parts = first_line.split(" ")
            if len(parts) < 3 or parts[0].upper() != "CONNECT":
                client_sock.sendall(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
                return
            target = parts[1]
            host, sep, port_str = target.rpartition(":")
            if not sep or not port_str.isdigit():
                client_sock.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                return
            host = host.strip("[]")
            with self._lock:
                self.connect_targets.append(target)
            upstream = socket.create_connection((host, int(port_str)), timeout=5.0)
            self._track(upstream)
            client_sock.settimeout(None)
            upstream.settimeout(None)
            client_sock.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            leftover = bytes(buf[header_end + 4 :])
            if leftover:
                upstream.sendall(leftover)
            t1 = threading.Thread(target=self._relay, args=(client_sock, upstream), daemon=True)
            t2 = threading.Thread(target=self._relay, args=(upstream, client_sock), daemon=True)
            t1.start()
            t2.start()
            t1.join(timeout=10.0)
            t2.join(timeout=10.0)
        except OSError:
            pass
        finally:
            with contextlib.suppress(OSError):
                client_sock.close()
            if upstream is not None:
                with contextlib.suppress(OSError):
                    upstream.close()

    @staticmethod
    def _relay(src: socket.socket, dst: socket.socket) -> None:
        try:
            while True:
                data = src.recv(16384)
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        finally:
            with contextlib.suppress(OSError):
                dst.shutdown(socket.SHUT_WR)

    def clear_targets(self) -> None:
        with self._lock:
            self.connect_targets.clear()

    def target_count(self) -> int:
        with self._lock:
            return len(self.connect_targets)

    def close(self) -> None:
        self._stop.set()
        with contextlib.suppress(OSError):
            self._sock.close()
        with self._lock:
            sockets = list(self._sockets)
            self._sockets.clear()
        for sock in sockets:
            with contextlib.suppress(OSError):
                sock.shutdown(socket.SHUT_RDWR)
            with contextlib.suppress(OSError):
                sock.close()
        self._thread.join(timeout=2.0)


@dataclass
class _TlsState:
    secret_value: str = "v1-secret"
    sync_calls: int = 0
    token_exchange_calls: int = 0
    stream_calls: int = 0
    last_authorization: str = ""
    emit_sse_update: bool = False
    updated_secret_value: str = "v2-secret"
    stream_release: threading.Event = field(default_factory=threading.Event)
    sse_sent: threading.Event = field(default_factory=threading.Event)
    lock: threading.Lock = field(default_factory=threading.Lock)


class _TlsNexusHandler(BaseHTTPRequestHandler):
    @property
    def state(self) -> _TlsState:
        return self.server.state  # type: ignore[attr-defined,no-any-return]

    def log_message(self, format: str, *args: object) -> None:
        return

    def _send_json(self, status: int, body: dict[str, object]) -> None:
        payload = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_POST(self) -> None:
        if self.path == "/v1/auth/token-exchange":
            length = int(self.headers.get("Content-Length", "0"))
            self.rfile.read(length)
            with self.state.lock:
                self.state.token_exchange_calls += 1
            self._send_json(
                200,
                {
                    "session_token": "tls-session-token",
                    "token_type": "Bearer",
                    "expires_in": 3600,
                    "service_kind": "backend",
                    "wif_provider": "kubernetes",
                },
            )
            return
        self.send_response(404)
        self.end_headers()

    def do_GET(self) -> None:
        if self.path == "/v1/sync":
            with self.state.lock:
                self.state.sync_calls += 1
                self.state.last_authorization = self.headers.get("Authorization", "")
                value = self.state.secret_value
            self._send_json(
                200,
                {
                    "synced_at": "2026-12-22T00:00:00Z",
                    "key_type": "sk",
                    "service_kind": "backend",
                    "configs": {"env": {"value": "closed", "source": "service"}},
                    "secrets": {"DB_PASSWORD": {"value": value, "version": 1, "type": "text", "source": "service"}},
                    "flags": {"wxnet.enabled": {"is_active": True, "source": "service"}},
                },
            )
            return
        if self.path.startswith("/v1/stream"):
            with self.state.lock:
                self.state.stream_calls += 1
                emit = self.state.emit_sse_update
                if emit:
                    self.state.secret_value = self.state.updated_secret_value
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            if emit:
                with contextlib.suppress(OSError):
                    self.wfile.write(b"event: secret.updated\n\n")
                    self.wfile.flush()
                self.state.sse_sent.set()
            self.state.stream_release.wait(timeout=10.0)
            return
        self.send_response(404)
        self.end_headers()


class _TlsServer:
    def __init__(self, cert_path: Path, key_path: Path) -> None:
        self.state = _TlsState()
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _TlsNexusHandler)
        self._server.state = self.state  # type: ignore[attr-defined]
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        self._server.socket = ctx.wrap_socket(self._server.socket, server_side=True)
        self.port: int = int(self._server.server_address[1])
        self.url: str = f"https://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self.state.stream_release.set()
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)


@pytest.fixture
def tls_env(tmp_path: Path) -> Iterator[tuple[_TlsServer, _ConnectProxy, Path]]:
    ca_cert, leaf_cert, leaf_key = _generate_ca_and_leaf(tmp_path)
    server = _TlsServer(leaf_cert, leaf_key)
    proxy = _ConnectProxy()
    try:
        yield server, proxy, ca_cert
    finally:
        server.close()
        proxy.close()


def _wait_until(predicate, timeout: float = 5.0) -> bool:  # type: ignore[no-untyped-def]
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return False


def test_sync_client_sync_stream_and_token_exchange_via_connect_proxy_and_custom_ca(
    tls_env: tuple[_TlsServer, _ConnectProxy, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    server, proxy, ca_cert = tls_env
    server.state.emit_sse_update = True
    monkeypatch.setenv(CLOSED_NETWORK_ENV, "true")
    monkeypatch.setenv(PROXY_PORT_ENV, str(proxy.port))

    # Omitting WESTYX_CA_CERT / ca_cert_file must fail TLS verification.
    with pytest.raises(NexusInitError):
        NexusClient.create(
            NexusConfig(
                base_url=server.url,
                api_key="wxs_test",
                stream=False,
                timeout_seconds=3.0,
            )
        )

    monkeypatch.setenv(CA_CERT_ENV, str(ca_cert))
    proxy.clear_targets()
    with NexusClient.create(
        NexusConfig(
            base_url=server.url,
            wif=WIFConfig(enabled=True, token_source=lambda: "oidc-token-123"),
            stream=True,
            timeout_seconds=5.0,
        )
    ) as client:
        assert client._sync_http._trust_env is False
        assert client._stream_http._trust_env is False
        assert server.state.token_exchange_calls == 1
        assert server.state.last_authorization == "Bearer tls-session-token"
        assert _wait_until(lambda: client.get_secret("DB_PASSWORD") == "v2-secret")
        assert server.state.stream_calls >= 1
        assert proxy.target_count() >= 2
        assert f"127.0.0.1:{server.port}" in proxy.connect_targets


async def test_async_client_sync_stream_and_token_exchange_via_connect_proxy_and_custom_ca(
    tls_env: tuple[_TlsServer, _ConnectProxy, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    server, proxy, ca_cert = tls_env
    server.state.emit_sse_update = True
    monkeypatch.setenv(CLOSED_NETWORK_ENV, "true")
    monkeypatch.setenv(PROXY_PORT_ENV, str(proxy.port))
    monkeypatch.setenv(CA_CERT_ENV, str(ca_cert))
    proxy.clear_targets()

    client = await AsyncNexusClient.create(
        NexusConfig(
            base_url=server.url,
            wif=WIFConfig(enabled=True, token_source=lambda: "oidc-async-token"),
            stream=True,
            timeout_seconds=5.0,
        )
    )
    try:
        assert client._sync_http._trust_env is False
        assert client._stream_http._trust_env is False
        assert server.state.token_exchange_calls == 1
        assert server.state.last_authorization == "Bearer tls-session-token"
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and client.get_secret("DB_PASSWORD") != "v2-secret":
            await asyncio.sleep(0.02)
        assert client.get_secret("DB_PASSWORD") == "v2-secret"
        assert server.state.stream_calls >= 1
        assert proxy.target_count() >= 2
    finally:
        await client.close()


def test_post_fork_http_factory_preserves_proxy_ca_and_trust_env(
    tls_env: tuple[_TlsServer, _ConnectProxy, Path],
) -> None:
    server, proxy, ca_cert = tls_env
    with NexusClient.create(
        NexusConfig(
            base_url=server.url,
            api_key="wxs_test",
            stream=False,
            closed_network=True,
            proxy_port=proxy.port,
            ca_cert_file=str(ca_cert),
        )
    ) as client:
        assert client._sync_http._trust_env is False
        assert client._stream_http._trust_env is False
        old_sync = client._sync_http
        old_stream = client._stream_http
        before_targets = proxy.target_count()
        assert before_targets >= 1

        client._after_fork_in_child()
        try:
            assert client._sync_http is not old_sync
            assert client._stream_http is not old_stream
            assert client._sync_http._trust_env is False
            assert client._stream_http._trust_env is False
            client.sync()
            assert proxy.target_count() > before_targets
            assert client.get_secret("DB_PASSWORD") == "v1-secret"
        finally:
            old_sync.close()
            old_stream.close()


async def test_ca_cert_only_without_proxy_preserves_trust_env(
    tls_env: tuple[_TlsServer, _ConnectProxy, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    server, proxy, ca_cert = tls_env
    monkeypatch.setenv(CA_CERT_ENV, str(ca_cert))

    with NexusClient.create(
        NexusConfig(base_url=server.url, api_key="wxs_test", stream=False)
    ) as sync_client:
        assert sync_client._sync_http._trust_env is True
        assert sync_client._stream_http._trust_env is True
        assert sync_client.get_secret("DB_PASSWORD") == "v1-secret"
        assert proxy.target_count() == 0

    async_client = await AsyncNexusClient.create(
        NexusConfig(base_url=server.url, api_key="wxs_test", stream=False)
    )
    try:
        assert async_client._sync_http._trust_env is True
        assert async_client._stream_http._trust_env is True
        assert async_client.get_secret("DB_PASSWORD") == "v1-secret"
    finally:
        await async_client.close()

    # Corporate HTTPS_PROXY continues working when only WESTYX_CA_CERT is set.
    monkeypatch.setenv("HTTPS_PROXY", proxy.url)
    with NexusClient.create(
        NexusConfig(base_url=server.url, api_key="wxs_test", stream=False)
    ) as proxied_client:
        assert proxied_client._sync_http._trust_env is True
        assert proxied_client.get_secret("DB_PASSWORD") == "v1-secret"
        assert proxy.target_count() >= 1


def test_no_proxy_env_does_not_bypass_nexus_proxy(
    tls_env: tuple[_TlsServer, _ConnectProxy, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    server, proxy, ca_cert = tls_env
    monkeypatch.setenv("NO_PROXY", "*")
    monkeypatch.setenv("no_proxy", "*")
    monkeypatch.setenv(CLOSED_NETWORK_ENV, "true")
    monkeypatch.setenv(PROXY_PORT_ENV, str(proxy.port))
    monkeypatch.setenv(CA_CERT_ENV, str(ca_cert))

    with NexusClient.create(
        NexusConfig(base_url=server.url, api_key="wxs_test", stream=False)
    ) as client:
        assert client._sync_http._trust_env is False
        assert client.get_secret("DB_PASSWORD") == "v1-secret"
        assert proxy.target_count() >= 1


@pytest.mark.parametrize(
    "config_kwargs",
    [
        pytest.param({"closed_network": True}, id="closed_network_true"),
        pytest.param({"proxy_url": "http://127.0.0.1:24790"}, id="proxy_url"),
        pytest.param({}, id="env_closed_network"),
    ],
)
def test_non_https_endpoint_rejected_when_proxy_active(
    config_kwargs: dict[str, object],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if not config_kwargs:
        monkeypatch.setenv(CLOSED_NETWORK_ENV, "true")
    cfg = NexusConfig(
        base_url="http://127.0.0.1:9999",
        api_key="wxs_test",
        stream=False,
        **config_kwargs,  # type: ignore[arg-type]
    )
    with pytest.raises(ValueError, match="https://"):
        NexusClient.create(cfg)
    with pytest.raises(ValueError, match="https://"):
        asyncio.run(AsyncNexusClient.create(cfg))


@pytest.mark.parametrize(
    "bad_url",
    [
        "https://proxy:24790",
        "socks5://proxy:24790",
        "http://",
        "http://proxy:24790/extra",
        "http://proxy:24790?x=1",
        "http://proxy:24790#frag",
        "http://proxy:99999",
        "http://[v1.a]:1",
        "http://alice:supersecret@proxy:24790",
        "http://alice@proxy:24790",
    ],
)
def test_proxy_url_validation_and_userinfo_redaction(bad_url: str) -> None:
    cfg = NexusConfig(
        base_url="https://svc.westyx.dev",
        api_key="wxs_test",
        stream=False,
        proxy_url=bad_url,
    )
    with pytest.raises(ValueError) as real_exc:
        NexusClient.create(cfg)
    masked_scheme, _, rest = bad_url.partition("://")
    masked_url = (
        masked_scheme + "://" + "".join("x" if ch.isalpha() else ("9" if ch.isdigit() else ch) for ch in rest)
        if masked_scheme
        else bad_url
    )
    with pytest.raises(ValueError) as masked_exc:
        NexusClient.create(
            NexusConfig(
                base_url="https://svc.westyx.dev",
                api_key="wxs_test",
                stream=False,
                proxy_url=masked_url,
            )
        )
    assert str(real_exc.value) == str(masked_exc.value)

    secret_cfg = NexusConfig(
        base_url="https://svc.westyx.dev",
        api_key="wxs_test",
        stream=False,
        proxy_url="http://alice:supersecret@proxy:24790",
    )
    rendered = repr(secret_cfg)
    assert "alice" not in rendered
    assert "supersecret" not in rendered
    with pytest.raises(ValueError) as userinfo_exc:
        NexusClient.create(secret_cfg)
    assert "alice" not in str(userinfo_exc.value)
    assert "supersecret" not in str(userinfo_exc.value)


def test_per_field_precedence_adr_0010(
    tls_env: tuple[_TlsServer, _ConnectProxy, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    server, proxy, ca_cert = tls_env
    assert DEFAULT_PROXY_PORT == 24790

    # Explicit proxy_url + explicit closed_network=False fails closed.
    with pytest.raises(ValueError, match="closed_network"):
        NexusClient.create(
            NexusConfig(
                base_url=server.url,
                api_key="wxs_test",
                stream=False,
                proxy_url=proxy.url,
                closed_network=False,
            )
        )

    # Explicit closed_network=False disables proxy even when env vars are set.
    monkeypatch.setenv(PROXY_URL_ENV, "http://127.0.0.1:1")
    monkeypatch.setenv(CLOSED_NETWORK_ENV, "true")
    with NexusClient.create(
        NexusConfig(
            base_url=server.url,
            api_key="wxs_test",
            stream=False,
            closed_network=False,
            ca_cert_file=str(ca_cert),
        )
    ) as direct_client:
        assert direct_client._sync_http._trust_env is True
        assert direct_client.get_secret("DB_PASSWORD") == "v1-secret"
        assert proxy.target_count() == 0

    # Explicit closed_network=True honors WESTYX_PROXY_URL from env.
    monkeypatch.setenv(PROXY_URL_ENV, proxy.url)
    monkeypatch.delenv(PROXY_PORT_ENV, raising=False)
    with NexusClient.create(
        NexusConfig(
            base_url=server.url,
            api_key="wxs_test",
            stream=False,
            closed_network=True,
            ca_cert_file=str(ca_cert),
        )
    ) as env_url_client:
        assert env_url_client._sync_http._trust_env is False
        assert env_url_client.get_secret("DB_PASSWORD") == "v1-secret"
        assert proxy.target_count() >= 1

    # Explicit proxy_url overrides WESTYX_PROXY_URL and closed_network=True + proxy_port.
    proxy.clear_targets()
    monkeypatch.setenv(PROXY_URL_ENV, "http://127.0.0.1:1")
    with NexusClient.create(
        NexusConfig(
            base_url=server.url,
            api_key="wxs_test",
            stream=False,
            proxy_url=proxy.url,
            closed_network=True,
            proxy_port=1,
            ca_cert_file=str(ca_cert),
        )
    ) as explicit_url_client:
        assert explicit_url_client._sync_http._trust_env is False
        assert explicit_url_client.get_secret("DB_PASSWORD") == "v1-secret"
        assert proxy.target_count() >= 1

    # Explicit proxy_port overrides WESTYX_PROXY_PORT; blank env vars count as unset.
    proxy.clear_targets()
    monkeypatch.setenv(PROXY_URL_ENV, "   ")
    monkeypatch.setenv(PROXY_PORT_ENV, "1")
    with NexusClient.create(
        NexusConfig(
            base_url=server.url,
            api_key="wxs_test",
            stream=False,
            closed_network=True,
            proxy_port=proxy.port,
            ca_cert_file=str(ca_cert),
        )
    ) as port_client:
        assert port_client.get_secret("DB_PASSWORD") == "v1-secret"
        assert proxy.target_count() >= 1

    # Invalid WESTYX_CLOSED_NETWORK (including non-canonical yes/no/on/off) raises ValueError when field is None.
    for invalid_bool in ("maybe", "yes", "no", "on", "off"):
        monkeypatch.setenv(CLOSED_NETWORK_ENV, invalid_bool)
        with pytest.raises(ValueError, match=CLOSED_NETWORK_ENV):
            NexusClient.create(
                NexusConfig(base_url=server.url, api_key="wxs_test", stream=False)
            )


@pytest.mark.parametrize("bad_port", [0, -1, 65536, True, "24790"])
def test_invalid_proxy_port_field_rejected_even_when_proxy_disabled(bad_port: object) -> None:
    for overrides in ({"closed_network": False}, {"proxy_url": "http://127.0.0.1:24790"}):
        cfg = NexusConfig(
            base_url="https://svc.westyx.dev",
            api_key="wxs_test",
            stream=False,
            proxy_port=bad_port,  # type: ignore[arg-type]
            **overrides,  # type: ignore[arg-type]
        )
        with pytest.raises(ValueError, match="proxy_port"):
            NexusClient.create(cfg)


@pytest.mark.parametrize("bad_port_env", ["0", "-5", "65536", "abc"])
def test_invalid_proxy_port_env_rejected_even_when_proxy_disabled(
    bad_port_env: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(PROXY_PORT_ENV, bad_port_env)
    for overrides in ({"closed_network": False}, {"proxy_url": "http://127.0.0.1:24790"}):
        cfg = NexusConfig(
            base_url="https://svc.westyx.dev",
            api_key="wxs_test",
            stream=False,
            **overrides,  # type: ignore[arg-type]
        )
        with pytest.raises(ValueError, match=PROXY_PORT_ENV):
            NexusClient.create(cfg)


def test_invalid_ca_cert_file_fails_fast(tmp_path: Path) -> None:
    missing = tmp_path / "does-not-exist.pem"
    empty = tmp_path / "empty.pem"
    empty.write_text("", encoding="utf-8")
    comment_only = tmp_path / "comment.pem"
    comment_only.write_text("# just a comment\n", encoding="utf-8")
    malformed = tmp_path / "malformed.pem"
    malformed.write_text(
        "-----BEGIN CERTIFICATE-----\nnot-valid-base64\n-----END CERTIFICATE-----\n",
        encoding="utf-8",
    )

    for bad in (missing, tmp_path, empty, comment_only, malformed):
        cfg = NexusConfig(
            base_url="https://svc.westyx.dev",
            api_key="wxs_test",
            stream=False,
            ca_cert_file=str(bad),
        )
        with pytest.raises(ValueError, match="ca_cert_file"):
            NexusClient.create(cfg)


def test_wif_metadata_and_entra_clients_isolated(
    tls_env: tuple[_TlsServer, _ConnectProxy, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    server, proxy, ca_cert = tls_env
    monkeypatch.setenv(CLOSED_NETWORK_ENV, "true")
    monkeypatch.setenv(PROXY_URL_ENV, proxy.url)
    monkeypatch.setenv(CA_CERT_ENV, str(ca_cert))

    with _metadata_client(2.0) as meta_client:
        assert meta_client._trust_env is False
        assert meta_client._mounts == {}

    with _entra_client() as entra_client:
        assert entra_client._trust_env is True
        assert entra_client._mounts == {}
        with pytest.raises(httpx.ConnectError):
            entra_client.get(f"{server.url}/v1/sync")
        assert proxy.target_count() == 0


def test_proxy_mode_preserves_ssl_cert_file_without_widening_trust(
    tls_env: tuple[_TlsServer, _ConnectProxy, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    server, proxy, ca_cert = tls_env
    monkeypatch.setenv("SSL_CERT_FILE", str(ca_cert))
    monkeypatch.setenv(CLOSED_NETWORK_ENV, "true")
    monkeypatch.setenv(PROXY_PORT_ENV, str(proxy.port))

    with NexusClient.create(
        NexusConfig(base_url=server.url, api_key="wxs_test", stream=False)
    ) as client:
        assert client._sync_http._trust_env is False
        assert client.get_secret("DB_PASSWORD") == "v1-secret"
        assert proxy.target_count() >= 1

    from westyx_nexus._transport import build_ssl_context

    restricted_ctx = build_ssl_context(None, honor_env_certs=True)
    assert isinstance(restricted_ctx, ssl.SSLContext)
    assert len(restricted_ctx.get_ca_certs()) == 1

    augmented_ctx = build_ssl_context(str(ca_cert), honor_env_certs=True)
    assert isinstance(augmented_ctx, ssl.SSLContext)
    assert len(augmented_ctx.get_ca_certs()) == 1


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="requires POSIX mkfifo")
def test_ca_cert_fifo_fails_fast_without_blocking(tmp_path: Path) -> None:
    fifo_path = tmp_path / "ca.fifo"
    os.mkfifo(fifo_path)
    cfg = NexusConfig(
        base_url="https://svc.westyx.dev",
        api_key="wxs_test",
        stream=False,
        ca_cert_file=str(fifo_path),
    )
    with pytest.raises(ValueError, match="ca_cert_file"):
        NexusClient.create(cfg)
