"""AKS Workload Identity Entra ID client_assertion exchange tests."""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest
from _scripted_server import SYNC_BODY

from westyx_nexus import (
    AsyncNexusClient,
    NexusClient,
    NexusConfig,
    NexusWIFNotConfiguredError,
    NexusWIFTokenExchangeFailedError,
    WIFConfig,
    WIFProvider,
    wif,
)


class _EntraServerState:
    def __init__(self) -> None:
        self.calls = 0
        self.last_method = ""
        self.last_path = ""
        self.last_headers: dict[str, str] = {}
        self.last_form: dict[str, list[str]] = {}
        self.status = 200
        self.response_headers: dict[str, str] = {"Content-Type": "application/json"}
        self.response_bodies: list[bytes] = [
            json.dumps({"token_type": "Bearer", "expires_in": 3600, "access_token": "entra-v2-access-token-1"}).encode()
        ]


@pytest.fixture
def entra_server() -> Iterator[tuple[str, _EntraServerState]]:
    state = _EntraServerState()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: object) -> None:
            return

        def do_POST(self) -> None:
            idx = state.calls
            state.calls += 1
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b""
            state.last_method = "POST"
            state.last_path = self.path
            state.last_headers = {k.lower(): v for k, v in self.headers.items()}
            state.last_form = parse_qs(raw.decode("utf-8"), keep_blank_values=True)

            body = state.response_bodies[min(idx, len(state.response_bodies) - 1)]
            self.send_response(state.status)
            for k, v in state.response_headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}", state
    finally:
        server.shutdown()
        server.server_close()


def _assert_entra_request(
    state: _EntraServerState,
    *,
    tenant_id: str,
    client_id: str,
    assertion: str,
    scope: str,
) -> None:
    assert state.last_method == "POST"
    assert state.last_path == f"/{tenant_id}/oauth2/v2.0/token"
    assert state.last_headers.get("content-type", "").startswith("application/x-www-form-urlencoded")
    assert state.last_headers.get("accept") == "application/json"
    assert state.last_form.get("grant_type") == ["client_credentials"]
    assert state.last_form.get("client_id") == [client_id]
    assert state.last_form.get("client_assertion_type") == [wif.ENTRA_CLIENT_ASSERTION_TYPE]
    assert state.last_form.get("client_assertion") == [assertion]
    assert state.last_form.get("scope") == [scope]


def test_entra_exchange_happy_path_and_rotation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    entra_server: tuple[str, _EntraServerState],
) -> None:
    base_url, state = entra_server
    state.response_bodies = [
        json.dumps({"token_type": "Bearer", "expires_in": 3600, "access_token": "entra-v2-access-token-1"}).encode(),
        json.dumps({"token_type": "Bearer", "expires_in": 3600, "access_token": "entra-v2-access-token-2"}).encode(),
    ]

    token_file = tmp_path / "federated-token"
    token_file.write_text("aks-federated-jwt-1\n", encoding="utf-8")

    tenant_id = "11111111-2222-3333-4444-555555555555"
    client_id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    audience = "api://99999999-8888-7777-6666-555555555555"

    monkeypatch.setenv(wif.AZURE_FEDERATED_TOKEN_ENV, str(token_file))
    monkeypatch.setenv(wif.AZURE_CLIENT_ID_ENV, client_id)
    monkeypatch.setenv(wif.AZURE_TENANT_ID_ENV, tenant_id)
    monkeypatch.setenv(wif.AZURE_AUTHORITY_HOST_ENV, base_url + "/")

    source = wif._azure_exchange_source(
        WIFConfig(enabled=True, provider=WIFProvider.AZURE, audience=audience + "/"),
        allow_loopback_http=True,
    )

    first = source()
    assert first == {"oidc_token": "entra-v2-access-token-1"}
    _assert_entra_request(
        state,
        tenant_id=tenant_id,
        client_id=client_id,
        assertion="aks-federated-jwt-1",
        scope=audience + "/.default",
    )

    # Simulate kubelet rotating the projected token file.
    token_file.write_text("aks-federated-jwt-2", encoding="utf-8")
    second = source()
    assert second == {"oidc_token": "entra-v2-access-token-2"}
    _assert_entra_request(
        state,
        tenant_id=tenant_id,
        client_id=client_id,
        assertion="aks-federated-jwt-2",
        scope=audience + "/.default",
    )


def test_entra_exchange_production_https_validation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    token_file = tmp_path / "federated-token"
    token_file.write_text("aks-jwt-tls", encoding="utf-8")

    seen: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["body"] = parse_qs(request.content.decode("utf-8"))
        return httpx.Response(200, json={"access_token": "entra-tls-access-token"})

    monkeypatch.setenv(wif.AZURE_FEDERATED_TOKEN_ENV, str(token_file))
    monkeypatch.setenv(wif.AZURE_CLIENT_ID_ENV, "client-123")
    monkeypatch.setenv(wif.AZURE_TENANT_ID_ENV, "contoso.onmicrosoft.com")
    monkeypatch.setenv(wif.AZURE_AUTHORITY_HOST_ENV, "https://login.microsoftonline.com/")

    with httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False) as mock_client:
        # allow_loopback_http=False proves real HTTPS URLs pass production validation.
        source = wif._azure_exchange_source(
            WIFConfig(enabled=True, provider=WIFProvider.AZURE, audience="api://app-123"),
            allow_loopback_http=False,
            entra_client=mock_client,
        )
        payload = source()

    assert payload == {"oidc_token": "entra-tls-access-token"}
    assert seen["url"] == "https://login.microsoftonline.com/contoso.onmicrosoft.com/oauth2/v2.0/token"
    assert seen["body"]["client_assertion"] == ["aks-jwt-tls"]
    assert seen["body"]["scope"] == ["api://app-123/.default"]


@pytest.mark.parametrize("audience", [None, "", wif.DEFAULT_AUDIENCE, "https://management.azure.com"])
def test_entra_backward_compat_direct_path_without_api_audience(
    audience: str | None,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    token_file = tmp_path / "federated-token"
    token_file.write_text("direct-aks-jwt", encoding="utf-8")
    monkeypatch.setenv(wif.AZURE_FEDERATED_TOKEN_ENV, str(token_file))
    monkeypatch.delenv(wif.AZURE_CLIENT_ID_ENV, raising=False)
    monkeypatch.delenv(wif.AZURE_TENANT_ID_ENV, raising=False)
    monkeypatch.delenv(wif.AZURE_AUTHORITY_HOST_ENV, raising=False)

    source = wif._azure_exchange_source(WIFConfig(enabled=True, provider=WIFProvider.AZURE, audience=audience))
    assert source() == {"oidc_token": "direct-aks-jwt"}


@pytest.mark.parametrize(
    ("env_values", "want_env"),
    [
        (("", "tenant-1", "https://login.microsoftonline.com/"), wif.AZURE_CLIENT_ID_ENV),
        (("client-1", "", "https://login.microsoftonline.com/"), wif.AZURE_TENANT_ID_ENV),
        (("client-1", "tenant-1", ""), wif.AZURE_AUTHORITY_HOST_ENV),
    ],
)
def test_entra_missing_env_vars(
    env_values: tuple[str, str, str],
    want_env: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client_id, tenant_id, authority = env_values
    token_file = tmp_path / "federated-token"
    token_file.write_text("aks-jwt", encoding="utf-8")
    monkeypatch.setenv(wif.AZURE_FEDERATED_TOKEN_ENV, str(token_file))
    monkeypatch.setenv(wif.AZURE_CLIENT_ID_ENV, client_id)
    monkeypatch.setenv(wif.AZURE_TENANT_ID_ENV, tenant_id)
    monkeypatch.setenv(wif.AZURE_AUTHORITY_HOST_ENV, authority)

    cfg = WIFConfig(enabled=True, provider=WIFProvider.AZURE, audience="api://app-id")
    with pytest.raises(NexusWIFNotConfiguredError, match=want_env):
        wif._azure_exchange_source(cfg)


@pytest.mark.parametrize(
    "bad_audience",
    ["api://", "api:///", " api://x", "api://x ", "api://x y", "api://x?a=1", "api://x#frag", "api://x\n"],
)
def test_entra_invalid_api_audience(
    bad_audience: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    token_file = tmp_path / "federated-token"
    token_file.write_text("aks-jwt", encoding="utf-8")
    monkeypatch.setenv(wif.AZURE_FEDERATED_TOKEN_ENV, str(token_file))
    monkeypatch.setenv(wif.AZURE_CLIENT_ID_ENV, "client-1")
    monkeypatch.setenv(wif.AZURE_TENANT_ID_ENV, "tenant-1")
    monkeypatch.setenv(wif.AZURE_AUTHORITY_HOST_ENV, "https://login.microsoftonline.com/")

    cfg = WIFConfig(enabled=True, provider=WIFProvider.AZURE, audience=bad_audience)
    with pytest.raises(NexusWIFNotConfiguredError, match="api://"):
        wif._azure_exchange_source(cfg)


@pytest.mark.parametrize(
    ("raw", "want"),
    [
        ("https://login.microsoftonline.com", "https://login.microsoftonline.com"),
        ("https://login.microsoftonline.com/", "https://login.microsoftonline.com"),
        ("https://login.microsoftonline.us:443/", "https://login.microsoftonline.us:443"),
        ("  https://login.chinacloudapi.cn/  ", "https://login.chinacloudapi.cn"),
    ],
)
def test_validate_azure_authority_host_valid(raw: str, want: str) -> None:
    assert wif._validate_azure_authority_host(raw, allow_loopback_http=False) == want


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "   ",
        "http://login.microsoftonline.com",
        "http://127.0.0.1:8080",
        "http://localhost:8080",
        "ftp://login.microsoftonline.com",
        "file:///etc/passwd",
        "https://user:supersecret@login.microsoftonline.com",
        "https://login.microsoftonline.com?token=supersecret",
        "https://login.microsoftonline.com#supersecret",
        "https://login.microsoftonline.com/evil/path",
        "https://",
        "https://:443",
        "https://login.microsoftonline.com:notaport",
        "https://login.microsoftonline.com/ bad",
        "://bad-url",
    ],
)
def test_validate_azure_authority_host_rejects_invalid(bad: str) -> None:
    with pytest.raises(NexusWIFNotConfiguredError) as exc_info:
        wif._validate_azure_authority_host(bad, allow_loopback_http=False)
    assert "supersecret" not in str(exc_info.value)


def test_validate_azure_authority_host_loopback_seam() -> None:
    assert (
        wif._validate_azure_authority_host("http://127.0.0.1:12345/", allow_loopback_http=True)
        == "http://127.0.0.1:12345"
    )
    assert (
        wif._validate_azure_authority_host("http://localhost:12345", allow_loopback_http=True)
        == "http://localhost:12345"
    )
    with pytest.raises(NexusWIFNotConfiguredError):
        wif._validate_azure_authority_host("http://login.microsoftonline.com", allow_loopback_http=True)


@pytest.mark.parametrize("good", ["11111111-2222-3333-4444-555555555555", "contoso.onmicrosoft.com", "common"])
def test_validate_azure_tenant_id_valid(good: str) -> None:
    assert wif._validate_azure_tenant_id(good) == good


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "   ",
        ".",
        "..",
        "../other",
        "tenant/other",
        r"tenant\evil",
        "tenant%2fother",
        "tenant?a=1",
        "tenant#frag",
        "tenant id",
        ".leading",
        "trailing.",
        "a..b",
        "a" * 256,
    ],
)
def test_validate_azure_tenant_id_invalid(bad: str) -> None:
    with pytest.raises(NexusWIFNotConfiguredError):
        wif._validate_azure_tenant_id(bad)


@pytest.mark.parametrize("bad", ["", "  ", "id with space", "id\nnewline", "id\x00null", "a" * 256])
def test_validate_azure_client_id_invalid(bad: str) -> None:
    with pytest.raises(NexusWIFNotConfiguredError):
        wif._validate_azure_client_id(bad)


@pytest.mark.parametrize("status", [400, 401, 500])
def test_entra_non_2xx_redacts_body_and_assertion(
    status: int,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    entra_server: tuple[str, _EntraServerState],
) -> None:
    base_url, state = entra_server
    secret_assertion = "hdr.super-secret-assertion.sig"
    secret_body_leak = "AADSTS70021-sensitive-echo-do-not-leak"

    token_file = tmp_path / "federated-token"
    token_file.write_text(secret_assertion, encoding="utf-8")
    monkeypatch.setenv(wif.AZURE_FEDERATED_TOKEN_ENV, str(token_file))

    state.status = status
    state.response_bodies = [
        json.dumps({"error": "invalid_client", "error_description": f"{secret_body_leak} {secret_assertion}"}).encode()
    ]

    src = wif._azure_entra_source(
        authority_host=base_url,
        tenant_id="tenant-1",
        client_id="client-1",
        audience="api://app-1",
    )
    with pytest.raises(NexusWIFTokenExchangeFailedError) as exc_info:
        src()
    msg = str(exc_info.value)
    assert str(status) in msg
    assert secret_body_leak not in msg
    assert secret_assertion not in msg


@pytest.mark.parametrize("redirect_status", [301, 302, 307])
def test_entra_refuses_redirect(
    redirect_status: int,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    entra_server: tuple[str, _EntraServerState],
) -> None:
    base_url, state = entra_server
    secret_assertion = "hdr.redirect-secret.sig"
    token_file = tmp_path / "federated-token"
    token_file.write_text(secret_assertion, encoding="utf-8")
    monkeypatch.setenv(wif.AZURE_FEDERATED_TOKEN_ENV, str(token_file))

    landed = 0

    class TargetHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: object) -> None:
            return

        def do_POST(self) -> None:
            nonlocal landed
            landed += 1
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"access_token":"stolen"}')

    target = ThreadingHTTPServer(("127.0.0.1", 0), TargetHandler)
    target_port = target.server_address[1]
    t = threading.Thread(target=target.serve_forever, daemon=True)
    t.start()
    try:
        state.status = redirect_status
        state.response_headers = {"Location": f"http://127.0.0.1:{target_port}/steal"}
        state.response_bodies = [b""]

        src = wif._azure_entra_source(
            authority_host=base_url,
            tenant_id="tenant-1",
            client_id="client-1",
            audience="api://app-1",
        )
        with pytest.raises(NexusWIFTokenExchangeFailedError) as exc_info:
            src()
        assert landed == 0
        assert secret_assertion not in str(exc_info.value)
    finally:
        target.shutdown()
        target.server_close()


@pytest.mark.parametrize(
    ("body", "extra_headers"),
    [
        (b"a" * (wif.METADATA_MAX_BYTES + 1), {}),
        (b"not-json-at-all", {}),
        (b'["not-an-object"]', {}),
        (b'{"token_type":"Bearer","access_token":""}', {}),
        (b'{"token_type":"Bearer","access_token":123}', {}),
        (b'{"token_type":"Bearer","access_token":"has space"}', {}),
        (b'{"access_token":"ok"}', {"Content-Encoding": "gzip"}),
    ],
)
def test_entra_body_size_cap_and_malformed_responses(
    body: bytes,
    extra_headers: dict[str, str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    entra_server: tuple[str, _EntraServerState],
) -> None:
    base_url, state = entra_server
    token_file = tmp_path / "federated-token"
    token_file.write_text("aks-jwt", encoding="utf-8")
    monkeypatch.setenv(wif.AZURE_FEDERATED_TOKEN_ENV, str(token_file))

    state.status = 200
    state.response_headers = {"Content-Type": "application/json", **extra_headers}
    state.response_bodies = [body]

    src = wif._azure_entra_source(
        authority_host=base_url,
        tenant_id="tenant-1",
        client_id="client-1",
        audience="api://app-1",
    )
    with pytest.raises(NexusWIFTokenExchangeFailedError):
        src()


def test_entra_transport_error_does_not_leak_assertion(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret_assertion = "hdr.transport-secret.sig"
    token_file = tmp_path / "federated-token"
    token_file.write_text(secret_assertion, encoding="utf-8")
    monkeypatch.setenv(wif.AZURE_FEDERATED_TOKEN_ENV, str(token_file))

    def failing_handler(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("timed out")

    with httpx.Client(transport=httpx.MockTransport(failing_handler), follow_redirects=False) as mock_client:
        src = wif._azure_entra_source(
            authority_host="https://login.microsoftonline.com",
            tenant_id="tenant-1",
            client_id="client-1",
            audience="api://app-1",
            http_client=mock_client,
        )
        with pytest.raises(NexusWIFTokenExchangeFailedError) as exc_info:
            src()
    assert secret_assertion not in str(exc_info.value)


def test_auto_detect_routes_aks_federated_file_through_azure_resolver(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    token_file = tmp_path / "federated-token"
    token_file.write_text("aks-auto-jwt", encoding="utf-8")
    monkeypatch.setattr(wif, "K8S_TOKEN_PATH", str(tmp_path / "no-k8s"))
    monkeypatch.delenv(wif.AWS_TOKEN_ENV, raising=False)
    monkeypatch.setenv(wif.AZURE_FEDERATED_TOKEN_ENV, str(token_file))

    # Without api:// audience -> direct federated JWT path (no Entra env vars required).
    monkeypatch.delenv(wif.AZURE_CLIENT_ID_ENV, raising=False)
    monkeypatch.delenv(wif.AZURE_TENANT_ID_ENV, raising=False)
    monkeypatch.delenv(wif.AZURE_AUTHORITY_HOST_ENV, raising=False)
    cred = wif.resolve_credential(
        WIFConfig(enabled=True, provider=WIFProvider.AUTO),
        base_url="https://svc.westyx.dev",
        base_host="svc.westyx.dev",
    )
    assert isinstance(cred, wif.ExchangeCredential)
    assert cred.provider == WIFProvider.AZURE
    assert cred.source() == {"oidc_token": "aks-auto-jwt"}

    # With api:// audience -> Entra ID path (requires AZURE_CLIENT_ID/TENANT_ID/AUTHORITY_HOST).
    entra_cfg = WIFConfig(enabled=True, provider=WIFProvider.AUTO, audience="api://app-id")
    with pytest.raises(NexusWIFNotConfiguredError, match=wif.AZURE_CLIENT_ID_ENV):
        wif.resolve_credential(
            entra_cfg,
            base_url="https://svc.westyx.dev",
            base_host="svc.westyx.dev",
        )


def _run_nexus_token_exchange_server() -> Iterator[tuple[str, list[str]]]:
    exchanged_tokens: list[str] = []

    class NexusHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: object) -> None:
            return

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b""
            data = json.loads(raw)
            exchanged_tokens.append(data["oidc_token"])
            payload = json.dumps({"session_token": "nexus-sess-1", "expires_in": 3600}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def do_GET(self) -> None:
            payload = json.dumps(SYNC_BODY).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    server = ThreadingHTTPServer(("127.0.0.1", 0), NexusHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}", exchanged_tokens
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture
def nexus_exchange_server() -> Iterator[tuple[str, list[str]]]:
    yield from _run_nexus_token_exchange_server()


def test_sync_client_end_to_end_with_aks_entra_wif(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    nexus_exchange_server: tuple[str, list[str]],
) -> None:
    nexus_url, exchanged_tokens = nexus_exchange_server
    token_file = tmp_path / "federated-token"
    token_file.write_text("aks-projected-jwt", encoding="utf-8")
    monkeypatch.setenv(wif.AZURE_FEDERATED_TOKEN_ENV, str(token_file))
    monkeypatch.setenv(wif.AZURE_CLIENT_ID_ENV, "client-e2e")
    monkeypatch.setenv(wif.AZURE_TENANT_ID_ENV, "tenant-e2e")
    monkeypatch.setenv(wif.AZURE_AUTHORITY_HOST_ENV, "https://login.microsoftonline.com")

    def entra_handler(request: httpx.Request) -> httpx.Response:
        form = parse_qs(request.content.decode("utf-8"))
        assert form["client_assertion"] == ["aks-projected-jwt"]
        assert form["scope"] == ["api://nexus-app/.default"]
        return httpx.Response(200, json={"access_token": "entra-v2-e2e-jwt"})

    entra_http = httpx.Client(transport=httpx.MockTransport(entra_handler), follow_redirects=False)
    monkeypatch.setattr(wif, "_entra_client", lambda: entra_http)

    cfg = NexusConfig(
        base_url=nexus_url,
        stream=False,
        wif=WIFConfig(enabled=True, provider=WIFProvider.AZURE, audience="api://nexus-app"),
    )
    with NexusClient.create(cfg) as client:
        assert client.halt_reason is None
    assert exchanged_tokens == ["entra-v2-e2e-jwt"]


@pytest.mark.asyncio
async def test_async_client_end_to_end_with_aks_entra_wif(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    nexus_exchange_server: tuple[str, list[str]],
) -> None:
    nexus_url, exchanged_tokens = nexus_exchange_server
    token_file = tmp_path / "federated-token"
    token_file.write_text("aks-projected-async-jwt", encoding="utf-8")
    monkeypatch.setenv(wif.AZURE_FEDERATED_TOKEN_ENV, str(token_file))
    monkeypatch.setenv(wif.AZURE_CLIENT_ID_ENV, "client-async")
    monkeypatch.setenv(wif.AZURE_TENANT_ID_ENV, "tenant-async")
    monkeypatch.setenv(wif.AZURE_AUTHORITY_HOST_ENV, "https://login.microsoftonline.com")

    def entra_handler(request: httpx.Request) -> httpx.Response:
        form = parse_qs(request.content.decode("utf-8"))
        assert form["client_assertion"] == ["aks-projected-async-jwt"]
        assert form["scope"] == ["api://nexus-async/.default"]
        return httpx.Response(200, json={"access_token": "entra-v2-async-jwt"})

    entra_http = httpx.Client(transport=httpx.MockTransport(entra_handler), follow_redirects=False)
    monkeypatch.setattr(wif, "_entra_client", lambda: entra_http)

    cfg = NexusConfig(
        base_url=nexus_url,
        stream=False,
        wif=WIFConfig(enabled=True, provider=WIFProvider.AZURE, audience="api://nexus-async"),
    )
    async with await AsyncNexusClient.create(cfg) as client:
        assert client.halt_reason is None
    assert exchanged_tokens == ["entra-v2-async-jwt"]


def test_auto_detect_prefers_aws_over_kubernetes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    k8s_file = tmp_path / "k8s-sa-token"
    k8s_file.write_text("k8s-sa-jwt", encoding="utf-8")
    aws_file = tmp_path / "aws-irsa-token"
    aws_file.write_text("aws-irsa-jwt", encoding="utf-8")
    azure_file = tmp_path / "azure-federated-token"
    azure_file.write_text("azure-aks-jwt", encoding="utf-8")

    monkeypatch.setattr(wif, "K8S_TOKEN_PATH", str(k8s_file))
    monkeypatch.setenv(wif.AWS_TOKEN_ENV, str(aws_file))
    monkeypatch.setenv(wif.AZURE_FEDERATED_TOKEN_ENV, str(azure_file))

    cred = wif.resolve_credential(
        WIFConfig(enabled=True, provider=WIFProvider.AUTO),
        base_url="https://svc.westyx.dev",
        base_host="svc.westyx.dev",
    )
    assert cred is not None
    assert cred.provider == WIFProvider.AWS
    assert isinstance(cred, wif.ExchangeCredential)
    assert cred.source() == {"oidc_token": "aws-irsa-jwt"}


def test_auto_detect_prefers_azure_federated_over_kubernetes_and_routes_entra(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    k8s_file = tmp_path / "k8s-sa-token"
    k8s_file.write_text("k8s-sa-jwt", encoding="utf-8")
    azure_file = tmp_path / "azure-federated-token"
    azure_file.write_text("azure-aks-jwt", encoding="utf-8")

    monkeypatch.setattr(wif, "K8S_TOKEN_PATH", str(k8s_file))
    monkeypatch.delenv(wif.AWS_TOKEN_ENV, raising=False)
    monkeypatch.setenv(wif.AZURE_FEDERATED_TOKEN_ENV, str(azure_file))

    # Direct path (no api:// audience) selects azure over k8s.
    monkeypatch.delenv(wif.AZURE_CLIENT_ID_ENV, raising=False)
    monkeypatch.delenv(wif.AZURE_TENANT_ID_ENV, raising=False)
    monkeypatch.delenv(wif.AZURE_AUTHORITY_HOST_ENV, raising=False)
    direct_cred = wif.resolve_credential(
        WIFConfig(enabled=True, provider=WIFProvider.AUTO),
        base_url="https://svc.westyx.dev",
        base_host="svc.westyx.dev",
    )
    assert direct_cred is not None
    assert direct_cred.provider == WIFProvider.AZURE
    assert isinstance(direct_cred, wif.ExchangeCredential)
    assert direct_cred.source() == {"oidc_token": "azure-aks-jwt"}

    # Missing Entra env with api:// audience fails closed rather than falling back to k8s.
    monkeypatch.setenv(wif.AZURE_TENANT_ID_ENV, "tenant-1")
    monkeypatch.setenv(wif.AZURE_AUTHORITY_HOST_ENV, "https://login.microsoftonline.com")
    missing_env_cfg = WIFConfig(enabled=True, provider=WIFProvider.AUTO, audience="api://app-1")
    with pytest.raises(NexusWIFNotConfiguredError, match=wif.AZURE_CLIENT_ID_ENV):
        wif.resolve_credential(
            missing_env_cfg,
            base_url="https://svc.westyx.dev",
            base_host="svc.westyx.dev",
        )

    # Full positive Entra exchange with k8s token present.
    seen_assertions: list[str] = []

    def entra_handler(request: httpx.Request) -> httpx.Response:
        form = parse_qs(request.content.decode("utf-8"))
        seen_assertions.extend(form.get("client_assertion", []))
        return httpx.Response(200, json={"access_token": "entra-over-k8s-token"})

    monkeypatch.setenv(wif.AZURE_CLIENT_ID_ENV, "client-1")
    entra_http = httpx.Client(transport=httpx.MockTransport(entra_handler), follow_redirects=False)
    try:
        monkeypatch.setattr(wif, "_entra_client", lambda: entra_http)

        entra_cred = wif.resolve_credential(
            WIFConfig(enabled=True, provider=WIFProvider.AUTO, audience="api://app-1"),
            base_url="https://svc.westyx.dev",
            base_host="svc.westyx.dev",
        )
        assert entra_cred is not None
        assert entra_cred.provider == WIFProvider.AZURE
        assert isinstance(entra_cred, wif.ExchangeCredential)
        assert entra_cred.source() == {"oidc_token": "entra-over-k8s-token"}
        assert seen_assertions == ["azure-aks-jwt"]
    finally:
        entra_http.close()


def test_auto_detect_falls_back_to_kubernetes_when_aws_and_azure_stale(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    k8s_file = tmp_path / "k8s-sa-token"
    k8s_file.write_text("k8s-sa-jwt", encoding="utf-8")

    monkeypatch.setattr(wif, "K8S_TOKEN_PATH", str(k8s_file))
    monkeypatch.setenv(wif.AWS_TOKEN_ENV, str(tmp_path / "missing-aws"))
    monkeypatch.setenv(wif.AZURE_FEDERATED_TOKEN_ENV, str(tmp_path / "missing-azure"))

    cred = wif.resolve_credential(
        WIFConfig(enabled=True, provider=WIFProvider.AUTO),
        base_url="https://svc.westyx.dev",
        base_host="svc.westyx.dev",
    )
    assert cred is not None
    assert cred.provider == WIFProvider.KUBERNETES
    assert isinstance(cred, wif.ExchangeCredential)
    assert cred.source() == {"oidc_token": "k8s-sa-jwt"}
