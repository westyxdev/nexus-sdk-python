"""WIF provider + hardening tests (mirrors the Go ``wif_test.go`` suite).

Covers: per-provider token sources against a local mock metadata server,
auto-detect precedence, the Azure IMDS audience guard, the aws_iam signed
payload shape + SigV4 known-answer test (KAT) vectors, https enforcement, the
expires_in clamp, and the bounded metadata read.
"""

from __future__ import annotations

import dataclasses
import datetime
import json
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from westyx_nexus import WIFConfig, wif
from westyx_nexus.client import _is_loopback_host, _normalise_base
from westyx_nexus.errors import (
    NexusSessionExpiredError,
    NexusWIFNotConfiguredError,
)
from westyx_nexus.wif import (
    DEFAULT_AUDIENCE,
    WIF_PROVIDER_AWS,
    WIF_PROVIDER_AWS_IAM,
    WIF_PROVIDER_AZURE,
    WIF_PROVIDER_GCP,
    clamp_expires_in,
    resolve_exchange_source,
)

botocore = pytest.importorskip("botocore")


# ── Local mock metadata server ───────────────────────────────────────────────


class _MetadataServer:
    """Minimal metadata/IMDS mock. Records the last request; serves canned
    GCP (plain text) or Azure (JSON) responses, or an oversized body.
    """

    def __init__(self) -> None:
        self.last_path: str = ""
        self.last_headers: dict[str, str] = {}
        self.last_query: dict[str, list[str]] = {}
        self.mode: str = "gcp"  # gcp | azure | oversize | notfound
        self.gcp_token = "gcp-identity-jwt"
        self.azure_token = "azure-imds-jwt"


@pytest.fixture
def metadata() -> Iterator[tuple[str, _MetadataServer]]:
    state = _MetadataServer()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args) -> None:
            return

        def do_GET(self) -> None:
            parts = urlsplit(self.path)
            state.last_path = parts.path
            state.last_query = parse_qs(parts.query)
            state.last_headers = {k: v for k, v in self.headers.items()}
            if state.mode == "notfound":
                self.send_response(404)
                self.end_headers()
                return
            if state.mode == "oversize":
                payload = b"A" * (wif.METADATA_MAX_BYTES + 1024)
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            if state.mode == "azure":
                payload = json.dumps({"access_token": state.azure_token}).encode("utf-8")
            else:
                payload = state.gcp_token.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}", state
    finally:
        server.shutdown()
        server.server_close()


# ── GCP / Azure token sources ────────────────────────────────────────────────


def test_gcp_source_sends_metadata_header_and_audience(metadata, monkeypatch) -> None:
    base, state = metadata
    state.mode = "gcp"
    monkeypatch.setattr(wif, "GCP_IDENTITY_URL", base + "/computeMetadata/v1/identity")

    token = wif._gcp_source("westyx-nexus")()
    assert token == "gcp-identity-jwt"
    assert state.last_headers.get("Metadata-Flavor") == "Google"
    assert state.last_query.get("audience") == ["westyx-nexus"]


def test_azure_source_sends_metadata_header_and_resource(metadata, monkeypatch) -> None:
    base, state = metadata
    state.mode = "azure"
    monkeypatch.setattr(wif, "AZURE_IDENTITY_URL", base + "/metadata/identity/oauth2/token")

    token = wif._azure_source("api://11111111-2222-3333-4444-555555555555")()
    assert token == "azure-imds-jwt"
    assert state.last_headers.get("Metadata") == "true"
    assert state.last_query.get("resource") == ["api://11111111-2222-3333-4444-555555555555"]
    assert state.last_query.get("api-version") == ["2018-02-01"]


def test_metadata_read_is_bounded(metadata, monkeypatch) -> None:
    base, state = metadata
    state.mode = "oversize"
    monkeypatch.setattr(wif, "GCP_IDENTITY_URL", base + "/computeMetadata/v1/identity")
    gcp_source = wif._gcp_source("westyx-nexus")
    with pytest.raises(NexusWIFNotConfiguredError):
        gcp_source()


def test_kubernetes_and_aws_sources_read_files(tmp_path, monkeypatch) -> None:
    k8s = tmp_path / "sa-token"
    k8s.write_text("k8s-jwt\n")
    monkeypatch.setattr(wif, "K8S_TOKEN_PATH", str(k8s))
    assert wif._kubernetes_source()() == "k8s-jwt"

    irsa = tmp_path / "irsa-token"
    irsa.write_text("aws-oidc-token\n")
    monkeypatch.setenv(wif.AWS_TOKEN_ENV, str(irsa))
    assert wif._aws_source()() == "aws-oidc-token"


def test_aws_source_missing_env_and_file(monkeypatch, tmp_path) -> None:
    monkeypatch.delenv(wif.AWS_TOKEN_ENV, raising=False)
    aws_source = wif._aws_source()
    with pytest.raises(NexusWIFNotConfiguredError):
        aws_source()
    monkeypatch.setenv(wif.AWS_TOKEN_ENV, str(tmp_path / "nope"))
    aws_source = wif._aws_source()
    with pytest.raises(NexusWIFNotConfiguredError):
        aws_source()


def test_azure_federated_source_reads_file(tmp_path, monkeypatch) -> None:
    fed = tmp_path / "federated-token"
    fed.write_text("azure-federated-jwt\n")
    monkeypatch.setenv(wif.AZURE_FEDERATED_TOKEN_ENV, str(fed))
    assert wif._azure_federated_source()() == "azure-federated-jwt"


# ── A / F-1A: Azure IMDS path refuses the generic default audience ───────────


def test_azure_exchange_rejects_default_audience(monkeypatch) -> None:
    monkeypatch.delenv(wif.AZURE_FEDERATED_TOKEN_ENV, raising=False)
    for audience in ("", DEFAULT_AUDIENCE):
        cfg = WIFConfig(enabled=True, provider=WIF_PROVIDER_AZURE, audience=audience)
        with pytest.raises(NexusWIFNotConfiguredError) as ex:
            resolve_exchange_source(
                cfg,
                "svc.example.dev",
            )
        assert "api://" in str(ex.value)


def test_azure_exchange_prefers_federated_file(tmp_path, monkeypatch) -> None:
    fed = tmp_path / "federated-token"
    fed.write_text("federated")
    monkeypatch.setenv(wif.AZURE_FEDERATED_TOKEN_ENV, str(fed))
    # No audience configured - must still resolve because the federated file
    # path involves no SDK-side resource string.
    source, provider = resolve_exchange_source(
        WIFConfig(enabled=True, provider=WIF_PROVIDER_AZURE), "svc.example.dev"
    )
    assert provider == WIF_PROVIDER_AZURE
    payload = source()
    assert payload == {"oidc_token": "federated"}


# ── resolve_exchange_source dispatch + auto-detect precedence ─────────────────


def test_resolve_disabled_and_custom() -> None:
    assert resolve_exchange_source(None, "svc.example.dev") == (None, "")
    assert resolve_exchange_source(WIFConfig(enabled=False), "svc.example.dev") == (None, "")

    source, provider = resolve_exchange_source(
        WIFConfig(enabled=True, token_source=lambda: "custom-token"), "svc.example.dev"
    )
    assert provider == "custom"
    assert source() == {"oidc_token": "custom-token"}


def test_resolve_unknown_provider() -> None:
    # A value outside the closed set is refused at construction, naming the set,
    # rather than at resolution.
    with pytest.raises(ValueError, match="must be one of") as excinfo:
        WIFConfig(enabled=True, provider="okta")  # type: ignore[arg-type]
    assert excinfo.value.__cause__ is None


def test_aws_iam_requires_base_host() -> None:
    cfg = WIFConfig(enabled=True, provider=WIF_PROVIDER_AWS_IAM)
    with pytest.raises(NexusWIFNotConfiguredError):
        resolve_exchange_source(cfg, "")


def test_auto_detect_precedence_aws_over_k8s(tmp_path, monkeypatch) -> None:
    k8s = tmp_path / "sa-token"
    k8s.write_text("k8s-jwt")
    irsa = tmp_path / "irsa-token"
    irsa.write_text("aws-irsa-jwt")
    monkeypatch.setattr(wif, "K8S_TOKEN_PATH", str(k8s))
    monkeypatch.setenv(wif.AWS_TOKEN_ENV, str(irsa))
    monkeypatch.delenv(wif.AZURE_FEDERATED_TOKEN_ENV, raising=False)
    _source, provider = resolve_exchange_source(WIFConfig(enabled=True), "svc.example.dev")
    assert provider == WIF_PROVIDER_AWS


def test_auto_detect_aws_irsa_needs_file(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(wif, "K8S_TOKEN_PATH", str(tmp_path / "no-k8s"))
    monkeypatch.delenv(wif.AZURE_FEDERATED_TOKEN_ENV, raising=False)
    # env set but file missing -> AWS must NOT be selected
    monkeypatch.setenv(wif.AWS_TOKEN_ENV, str(tmp_path / "missing-irsa"))
    monkeypatch.setattr(wif, "_probe_metadata", lambda *a, **k: False)
    cfg = WIFConfig(enabled=True)
    with pytest.raises(NexusWIFNotConfiguredError):
        resolve_exchange_source(cfg, "svc.example.dev")
    # now create the file -> AWS selected
    irsa = tmp_path / "missing-irsa"
    irsa.write_text("irsa")
    _source, provider = resolve_exchange_source(WIFConfig(enabled=True), "svc.example.dev")
    assert provider == WIF_PROVIDER_AWS


def test_auto_detect_gcp_probe(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(wif, "K8S_TOKEN_PATH", str(tmp_path / "no-k8s"))
    monkeypatch.delenv(wif.AWS_TOKEN_ENV, raising=False)
    monkeypatch.delenv(wif.AZURE_FEDERATED_TOKEN_ENV, raising=False)

    def fake_probe(url: str, headers: dict) -> bool:
        return "Metadata-Flavor" in headers  # GCP probe succeeds, Azure fails

    monkeypatch.setattr(wif, "_probe_metadata", fake_probe)
    _source, provider = resolve_exchange_source(WIFConfig(enabled=True), "svc.example.dev")
    assert provider == WIF_PROVIDER_GCP


def test_auto_detect_never_selects_aws_iam(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(wif, "K8S_TOKEN_PATH", str(tmp_path / "no-k8s"))
    monkeypatch.delenv(wif.AWS_TOKEN_ENV, raising=False)
    monkeypatch.delenv(wif.AZURE_FEDERATED_TOKEN_ENV, raising=False)
    monkeypatch.setattr(wif, "_probe_metadata", lambda *a, **k: False)
    cfg = WIFConfig(enabled=True)
    with pytest.raises(NexusWIFNotConfiguredError):
        resolve_exchange_source(cfg, "svc.example.dev")


# ── aws_iam: signed GetCallerIdentity payload + SigV4 KAT ─────────────────────

_KAT_REGION = "eu-central-1"
_KAT_SERVER_ID = "ultra-mountain-sisrp.westyx.dev"
_KAT_BODY = "Action=GetCallerIdentity&Version=2011-06-15"
_KAT_FROZEN = datetime.datetime(2026, 7, 3, 12, 0, 0, tzinfo=datetime.UTC)


def _signed_headers_map(payload: dict) -> dict[str, str]:
    return {k.lower(): v for k, v in payload["aws_sts_request"]["headers"].items()}


def test_aws_iam_payload_shape(monkeypatch) -> None:
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIAEXAMPLE")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "test-secret-key")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "FAKESESSIONTOKEN==")
    monkeypatch.setenv("AWS_REGION", _KAT_REGION)

    source, provider = resolve_exchange_source(
        WIFConfig(enabled=True, provider=WIF_PROVIDER_AWS_IAM), _KAT_SERVER_ID
    )
    assert provider == WIF_PROVIDER_AWS_IAM
    payload = source()
    assert payload["provider"] == "aws_iam"
    assert payload["aws_sts_request"]["body"] == _KAT_BODY

    h = _signed_headers_map(payload)
    assert h["host"] == f"sts.{_KAT_REGION}.amazonaws.com"
    assert h["x-nexus-server-id"] == _KAT_SERVER_ID
    assert h["x-amz-date"]
    assert h["x-amz-security-token"] == "FAKESESSIONTOKEN=="

    auth = h["authorization"]
    assert auth.startswith("AWS4-HMAC-SHA256 ")
    signed = auth.split("SignedHeaders=")[1].split(",")[0].split(";")
    for required in ("host", "x-amz-date", "x-nexus-server-id", "x-amz-security-token"):
        assert required in signed


def test_aws_iam_region_override_wins(monkeypatch) -> None:
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIAEXAMPLE")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "test-secret-key")
    monkeypatch.delenv("AWS_SESSION_TOKEN", raising=False)
    monkeypatch.setenv("AWS_REGION", "us-east-1")

    source, _ = resolve_exchange_source(
        WIFConfig(enabled=True, provider=WIF_PROVIDER_AWS_IAM, aws_region="eu-west-1"),
        _KAT_SERVER_ID,
    )
    payload = source()
    assert _signed_headers_map(payload)["host"] == "sts.eu-west-1.amazonaws.com"


def _sign_frozen(access_key: str, secret: str, token: str | None, monkeypatch) -> dict:
    import botocore.auth

    if not hasattr(botocore.auth, "get_current_datetime"):
        # The clock seam arrived in botocore 1.41; the floor job still signs, the KAT runs on current botocore.
        pytest.skip("this botocore has no clock seam to pin the KAT timestamp")
    """Sign an aws_iam payload with a frozen clock so the signature is
    deterministic and can be matched against the spec §2 KAT vectors.
    """
    monkeypatch.setattr(wif, "_probe_metadata", lambda *a, **k: False)
    frozen = _KAT_FROZEN
    monkeypatch.setattr("botocore.auth.get_current_datetime", lambda: frozen, raising=False)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", access_key)
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", secret)
    if token:
        monkeypatch.setenv("AWS_SESSION_TOKEN", token)
    else:
        monkeypatch.delenv("AWS_SESSION_TOKEN", raising=False)
    monkeypatch.setenv("AWS_REGION", _KAT_REGION)
    source, _ = resolve_exchange_source(
        WIFConfig(enabled=True, provider=WIF_PROVIDER_AWS_IAM), _KAT_SERVER_ID
    )
    return source()


def test_aws_iam_kat_vector_1_static(monkeypatch) -> None:
    payload = _sign_frozen(
        "AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", None, monkeypatch
    )
    h = _signed_headers_map(payload)
    assert h["x-amz-date"] == "20260703T120000Z"
    expected = (
        "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20260703/eu-central-1/sts/aws4_request, "
        "SignedHeaders=content-length;content-type;host;x-amz-date;x-nexus-server-id, "
        "Signature=898a19dcc7c2529cd29fd1cc4434b6c2c94858c2783aa761cc5e23df257db719"
    )
    assert h["authorization"] == expected


def test_aws_iam_kat_vector_2_temporary(monkeypatch) -> None:
    payload = _sign_frozen(
        "ASIAEXAMPLE",
        "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
        "IQoJb3JpZ2luX2VjEXAMPLETOKEN",
        monkeypatch,
    )
    h = _signed_headers_map(payload)
    assert h["x-amz-date"] == "20260703T120000Z"
    expected = (
        "AWS4-HMAC-SHA256 Credential=ASIAEXAMPLE/20260703/eu-central-1/sts/aws4_request, "
        "SignedHeaders=content-length;content-type;host;x-amz-date;x-amz-security-token;x-nexus-server-id, "
        "Signature=5f908f741d88ec6f5c732ebe2c68a6b6096c505b2e348a3a3f23119c1003390d"
    )
    assert h["authorization"] == expected


def test_aws_iam_missing_botocore_actionable(monkeypatch) -> None:
    """When botocore is not importable the SDK raises an actionable error
    naming the exact extra to install.
    """
    import builtins

    real_import = builtins.__import__

    def fake_import(name, *args, **kwargs):
        if name.startswith("botocore"):
            raise ImportError("No module named 'botocore'")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    cfg = WIFConfig(enabled=True, provider=WIF_PROVIDER_AWS_IAM)
    with pytest.raises(NexusWIFNotConfiguredError) as ex:
        resolve_exchange_source(cfg, _KAT_SERVER_ID)
    assert "westyx-nexus-sdk[aws-iam]" in str(ex.value)


# ── B: https enforcement ─────────────────────────────────────────────────────


def test_normalise_base_rejects_plain_http() -> None:
    with pytest.raises(ValueError) as ex:
        _normalise_base("http://svc.example.com")
    assert "https" in str(ex.value)


def test_normalise_base_allows_loopback_http() -> None:
    base, host = _normalise_base("http://127.0.0.1:8080")
    assert base == "http://127.0.0.1:8080"
    base, host = _normalise_base("http://localhost:9000")
    assert host == "localhost:9000"


def test_is_loopback_host() -> None:
    for host, want in {
        "localhost": True,
        "127.0.0.1": True,
        "::1": True,
        "LOCALHOST.evil.com": False,
        "svc.example.com": False,
        "10.0.0.5": False,
        "169.254.169.254": False,
    }.items():
        assert _is_loopback_host(host) is want, host


# ── E: expires_in clamp ──────────────────────────────────────────────────────


def test_clamp_expires_in() -> None:
    assert clamp_expires_in(3600) == 3600.0
    assert clamp_expires_in(0) == wif.MIN_EXPIRES_IN_S
    assert clamp_expires_in(-5) == wif.MIN_EXPIRES_IN_S
    assert clamp_expires_in(None) == wif.MIN_EXPIRES_IN_S
    assert clamp_expires_in("not-a-number") == wif.MIN_EXPIRES_IN_S
    assert clamp_expires_in(10) == wif.MIN_EXPIRES_IN_S  # below floor
    assert clamp_expires_in(10**9) == wif.MAX_EXPIRES_IN_S  # absurd -> capped


# ── Client-level integration (sync + async) ──────────────────────────────────

from westyx_nexus import AsyncNexusClient, NexusClient, NexusConfig  # noqa: E402


def test_client_rejects_plain_http_base_url() -> None:
    cfg = NexusConfig(base_url="http://svc.example.com", api_key="wxs_x", stream=False)
    with pytest.raises(ValueError) as ex:
        NexusClient.create(cfg)
    assert "https" in str(ex.value)


def test_aws_iam_payload_reaches_exchange_sync(mock_server, mock_state, monkeypatch) -> None:
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIAEXAMPLE")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "test-secret-key")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "FAKESESSIONTOKEN==")
    monkeypatch.setenv("AWS_REGION", _KAT_REGION)
    mock_state.token_exchange_body = {
        "session_token": "session-jwt-aws-iam",
        "token_type": "Bearer",
        "expires_in": 3600,
        "service_kind": "backend",
        "wif_provider": "aws_iam",
    }
    with NexusClient.create(
        NexusConfig(
            base_url=mock_server,
            stream=False,
            wif=WIFConfig(enabled=True, provider=WIF_PROVIDER_AWS_IAM),
        )
    ):
        assert mock_state.token_exchange_calls == 1
        req = mock_state.last_token_exchange_request
        assert req is not None
        assert req["provider"] == "aws_iam"
        assert req["aws_sts_request"]["body"] == _KAT_BODY
        headers = {k.lower(): v for k, v in req["aws_sts_request"]["headers"].items()}
        assert headers["x-nexus-server-id"] == urlsplit(mock_server).netloc
        assert headers["host"] == f"sts.{_KAT_REGION}.amazonaws.com"
        assert mock_state.last_authorization == "Bearer session-jwt-aws-iam"
        assert mock_state.last_api_key == ""


@pytest.mark.asyncio
async def test_aws_iam_payload_reaches_exchange_async(mock_server, mock_state, monkeypatch) -> None:
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIAEXAMPLE")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "test-secret-key")
    monkeypatch.delenv("AWS_SESSION_TOKEN", raising=False)
    monkeypatch.setenv("AWS_REGION", _KAT_REGION)
    mock_state.token_exchange_body = {
        "session_token": "session-jwt-aws-iam-async",
        "token_type": "Bearer",
        "expires_in": 3600,
        "service_kind": "backend",
        "wif_provider": "aws_iam",
    }
    async with await AsyncNexusClient.create(
        NexusConfig(
            base_url=mock_server,
            stream=False,
            wif=WIFConfig(enabled=True, provider=WIF_PROVIDER_AWS_IAM),
        )
    ):
        assert mock_state.token_exchange_calls == 1
        req = mock_state.last_token_exchange_request
        assert req["provider"] == "aws_iam"
        assert mock_state.last_authorization == "Bearer session-jwt-aws-iam-async"


def test_rejected_session_with_no_api_key_fallback_is_session_expired(
    mock_server, mock_state, monkeypatch
) -> None:
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIAEXAMPLE")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "test-secret-key")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "FAKESESSIONTOKEN==")
    monkeypatch.setenv("AWS_REGION", _KAT_REGION)
    mock_state.token_exchange_body = {
        "session_token": "session-jwt-aws-iam",
        "token_type": "Bearer",
        "expires_in": 3600,
        "service_kind": "backend",
        "wif_provider": "aws_iam",
    }
    with NexusClient.create(
        NexusConfig(
            base_url=mock_server,
            stream=False,
            wif=WIFConfig(enabled=True, provider=WIF_PROVIDER_AWS_IAM),
        )
    ) as client:
        mock_state.sync_status = 401
        client._snapshot = dataclasses.replace(client._snapshot, synced_at=0.0)
        with pytest.raises(NexusSessionExpiredError):
            client.sync()


@pytest.mark.asyncio
async def test_rejected_session_with_no_api_key_fallback_is_session_expired_async(
    mock_server, mock_state, monkeypatch
) -> None:
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIAEXAMPLE")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "test-secret-key")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "FAKESESSIONTOKEN==")
    monkeypatch.setenv("AWS_REGION", _KAT_REGION)
    mock_state.token_exchange_body = {
        "session_token": "session-jwt-aws-iam-async",
        "token_type": "Bearer",
        "expires_in": 3600,
        "service_kind": "backend",
        "wif_provider": "aws_iam",
    }
    client = await AsyncNexusClient.create(
        NexusConfig(
            base_url=mock_server,
            stream=False,
            wif=WIFConfig(enabled=True, provider=WIF_PROVIDER_AWS_IAM),
        )
    )
    try:
        mock_state.sync_status = 401
        client._snapshot = dataclasses.replace(client._snapshot, synced_at=0.0)
        with pytest.raises(NexusSessionExpiredError):
            await client.sync()
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_async_sync_token_source_offloaded_not_blocking(mock_server, mock_state) -> None:
    """A synchronous token source that blocks must be offloaded to a thread by
    the async client, so it runs on a worker thread, not the event loop.
    """
    called_thread = {}

    def blocking_source() -> str:
        called_thread["name"] = threading.current_thread().name
        return "oidc-blocking"

    async with await AsyncNexusClient.create(
        NexusConfig(
            base_url=mock_server,
            stream=False,
            wif=WIFConfig(enabled=True, token_source=blocking_source),
        )
    ):
        assert mock_state.token_exchange_calls == 1
        # run_in_executor uses a worker thread, not MainThread.
        assert called_thread["name"] != threading.current_thread().name


def test_expires_in_zero_does_not_storm(mock_server, mock_state) -> None:
    """A zero expires_in must be floored so the session is not treated as
    already expired (which would re-exchange on every call).
    """
    mock_state.token_exchange_body = {
        "session_token": "session-jwt-zero",
        "token_type": "Bearer",
        "expires_in": 0,
        "service_kind": "backend",
        "wif_provider": "kubernetes",
    }
    with NexusClient.create(
        NexusConfig(
            base_url=mock_server,
            stream=False,
            wif=WIFConfig(enabled=True, token_source=lambda: "oidc"),
        )
    ) as client:
        # One exchange at init. A read triggers ensure-session-fresh; with the
        # floor applied the session is NOT expiring, so no second exchange.
        client.evaluate_ab(keys=["x"], user_id="u", attributes={})
        assert mock_state.token_exchange_calls == 1
