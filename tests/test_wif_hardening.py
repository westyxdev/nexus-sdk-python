"""WIF hardening (#185) and developer-credential origin matching (#317)."""

from __future__ import annotations

import json
import os
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest
from _scripted_server import SYNC_BODY, Reply, Scripted, scripted_server

from westyx_nexus import (
    HaltReason,
    NexusClient,
    NexusConfig,
    NexusInitError,
    NexusServiceLockedError,
    NexusSessionExpiredError,
    NexusWIFNotConfiguredError,
    NexusWIFTokenExchangeFailedError,
    WIFConfig,
    wif,
)
from westyx_nexus.wif import MAX_EXPIRES_IN_S, MIN_EXPIRES_IN_S, clamp_expires_in

posix_only = pytest.mark.skipif(os.name == "nt", reason="POSIX file semantics")


def _raises_without_blocking(fn, error: type[Exception], match: str) -> None:  # type: ignore[no-untyped-def]
    """Run ``fn`` on a daemon thread: a read that blocks on a FIFO fails the test instead of hanging it."""
    outcome: list[BaseException | None] = []

    def run() -> None:
        try:
            fn()
            outcome.append(None)
        except BaseException as ex:  # noqa: BLE001 - handed back to the test
            outcome.append(ex)

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    worker.join(5)
    assert outcome, "the read blocked"
    assert isinstance(outcome[0], error), outcome[0]
    assert match in str(outcome[0])


@pytest.fixture
def srv() -> Iterator[Scripted]:
    with scripted_server() as s:
        yield s


# ── expires_in ───────────────────────────────────────────────────────────────


@pytest.mark.parametrize("raw", [float("nan"), "nan", "NaN", float("inf"), "inf", True, False, -5, None, "x"])
def test_expires_in_that_cannot_be_meant_floors(raw: object) -> None:
    assert clamp_expires_in(raw) == MIN_EXPIRES_IN_S


def test_expires_in_keeps_a_real_lifetime_and_caps_an_absurd_one() -> None:
    assert clamp_expires_in("3600") == 3600.0
    assert clamp_expires_in(10**9) == MAX_EXPIRES_IN_S


# ── Token files ──────────────────────────────────────────────────────────────


def _point_k8s_at(monkeypatch: pytest.MonkeyPatch, path: Path) -> None:
    monkeypatch.setattr(wif, "K8S_TOKEN_PATH", str(path))


@posix_only
def test_a_fifo_at_a_token_path_is_refused_without_blocking(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fifo = tmp_path / "token"
    os.mkfifo(fifo)
    _point_k8s_at(monkeypatch, fifo)
    _raises_without_blocking(wif._kubernetes_source(), NexusWIFNotConfiguredError, "regular file")


def test_an_oversized_token_file_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    big = tmp_path / "token"
    big.write_bytes(b"a" * (2 * 1024 * 1024))
    _point_k8s_at(monkeypatch, big)
    read_token = wif._kubernetes_source()
    with pytest.raises(NexusWIFNotConfiguredError, match="size"):
        read_token()


@posix_only
def test_a_projected_token_symlink_is_followed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Kubernetes projects the token as token -> ..data/token; it must keep working.
    data = tmp_path / "..data"
    data.mkdir()
    (data / "token").write_text(" jwt-value\n")
    link = tmp_path / "token"
    link.symlink_to(data / "token")
    _point_k8s_at(monkeypatch, link)
    assert wif._kubernetes_source()() == "jwt-value"


@posix_only
def test_a_fifo_as_developer_credentials_is_refused(tmp_path: Path) -> None:
    fifo = tmp_path / "dev-credentials.json"
    os.mkfifo(fifo, 0o600)
    _raises_without_blocking(lambda: wif._load_dev_entries(str(fifo)), NexusWIFNotConfiguredError, "regular file")


def test_oversized_developer_credentials_are_refused(tmp_path: Path) -> None:
    path = tmp_path / "dev-credentials.json"
    path.write_text(json.dumps({"credentials": [], "pad": "a" * (2 * 1024 * 1024)}))
    path.chmod(0o600)
    with pytest.raises(NexusWIFNotConfiguredError, match="size"):
        wif._load_dev_entries(str(path))


# ── aws_region ───────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "region",
    [
        "us-east-1.evil.com/",
        "evil.com#",
        "US-EAST-1",
        "cn-north-1",
        "us-iso-east-1",
        "us-isob-east-1",
        "eusc-de-east-1",
        "x",
    ],
)
def test_an_aws_region_that_is_not_a_commercial_region_is_refused(region: str, monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("botocore")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIAEXAMPLE")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "secret")
    cfg = WIFConfig(enabled=True, provider="aws_iam", aws_region=region)
    with pytest.raises(NexusWIFNotConfiguredError, match="aws_region"):
        wif._aws_iam_source(cfg, "svc.westyx.dev")


def test_a_region_from_the_environment_is_validated_too(monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("botocore")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIAEXAMPLE")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "secret")
    monkeypatch.setenv("AWS_REGION", "us-east-1.evil.com")
    cfg = WIFConfig(enabled=True, provider="aws_iam")
    with pytest.raises(NexusWIFNotConfiguredError, match="aws_region"):
        wif._aws_iam_source(cfg, "svc.westyx.dev")


def test_imds_without_a_v2_token_yields_no_region(srv: Scripted, monkeypatch: pytest.MonkeyPatch) -> None:
    srv.reply("/latest/api/token", Reply(403))
    srv.reply("/latest/meta-data/placement/region", Reply(200, "us-east-1"))
    monkeypatch.setattr(wif, "EC2_IMDS_BASE", srv.url)
    assert wif._ec2_imds_region() == ""


# ── Azure IMDS audience (cross-SDK) ──────────────────────────────────────────


@pytest.mark.parametrize(
    "audience", ["https://management.azure.com", " api://x", "api://x ", "api://x y", "api://", "westyx-nexus"]
)
def test_an_azure_imds_audience_that_is_not_an_app_id_uri_is_refused(
    audience: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("AZURE_FEDERATED_TOKEN_FILE", raising=False)
    cfg = WIFConfig(enabled=True, provider="azure", audience=audience)
    with pytest.raises(NexusWIFNotConfiguredError, match="api://"):
        wif._azure_source_for_token(cfg)


def test_an_app_id_uri_audience_is_accepted(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AZURE_FEDERATED_TOKEN_FILE", raising=False)
    wif._azure_source_for_token(
        WIFConfig(enabled=True, provider="azure", audience="api://0f8fad5b-d9cb-469f-a165-70867728950e")
    )


def test_the_projected_azure_token_ignores_the_audience(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    token = tmp_path / "azure"
    token.write_text("jwt")
    monkeypatch.setenv("AZURE_FEDERATED_TOKEN_FILE", str(token))
    source = wif._azure_source_for_token(
        WIFConfig(enabled=True, provider="azure", audience="https://management.azure.com")
    )
    assert source() == "jwt"


# ── Token values ─────────────────────────────────────────────────────────────


@pytest.mark.parametrize("bad", [None, "", "   ", "a b", "tok\x00en", 42])
def test_a_token_source_value_that_is_not_a_token_is_refused(bad: object) -> None:
    build = wif._oidc_exchange(lambda: bad)  # type: ignore[arg-type,return-value]
    with pytest.raises(NexusWIFTokenExchangeFailedError):
        build()


def test_a_token_source_value_is_trimmed() -> None:
    assert wif._oidc_exchange(lambda: " tok\n")() == {"oidc_token": "tok"}


def test_a_session_token_that_is_not_a_string_is_refused(srv: Scripted) -> None:
    srv.reply("/v1/auth/token-exchange", Reply(200, {"session_token": {"x": 1}, "expires_in": 3600}))
    cfg = NexusConfig(base_url=srv.url, stream=False, wif=WIFConfig(enabled=True, token_source=lambda: "oidc"))
    with pytest.raises(NexusInitError) as caught:
        NexusClient.create(cfg)
    assert isinstance(caught.value.__cause__, NexusWIFTokenExchangeFailedError)


# ── Exchange refusals and the 401 retry ──────────────────────────────────────


def _wif_client(srv: Scripted, **kw: object) -> NexusClient:
    srv.reply("/v1/auth/token-exchange", Reply(200, {"session_token": "s1", "expires_in": 3600}))
    cfg = NexusConfig(
        base_url=srv.url,
        stream=False,
        wif=WIFConfig(enabled=True, token_source=lambda: "oidc"),
        **kw,  # type: ignore[arg-type]
    )
    return NexusClient.create(cfg)


def test_a_lockdown_from_the_token_exchange_propagates_even_with_a_held_session(srv: Scripted) -> None:
    client = _wif_client(srv, api_key="wxs_fallback")
    try:
        client._session = wif.Session(token="old", expires_at=0.0, service_kind="", wif_provider="custom")
        srv.reply("/v1/auth/token-exchange", Reply(423, {"error": "service_locked"}))
        with pytest.raises(NexusServiceLockedError):
            client.sync()
        assert client.halt_reason == HaltReason.SERVICE_LOCKED
    finally:
        client.close()


def test_a_401_on_the_session_renews_it_once_and_retries(srv: Scripted) -> None:
    client = _wif_client(srv)
    try:
        calls = 0

        def sync(_m: str, headers: dict[str, str]) -> Reply:
            nonlocal calls
            calls += 1
            return Reply(401) if calls == 1 else Reply(200, SYNC_BODY)

        srv.reply("/v1/sync", sync)
        exchanges = srv.count("/v1/auth/token-exchange")
        client.sync()
        assert srv.count("/v1/auth/token-exchange") == exchanges + 1
        assert client.halt_reason is None
    finally:
        client.close()


def test_a_second_401_after_the_renewal_holds_as_unauthorized(srv: Scripted) -> None:
    client = _wif_client(srv)
    try:
        srv.reply("/v1/sync", Reply(401))
        with pytest.raises(NexusSessionExpiredError):  # WIF only: no api_key to fall back to
            client.sync()
        assert client.halt_reason == HaltReason.UNAUTHORIZED
    finally:
        client.close()


# ── Auto-detection and metadata clients ──────────────────────────────────────


def test_a_failing_metadata_server_stops_auto_detection(
    srv: Scripted, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    srv.reply("/computeMetadata/v1/", Reply(503))
    monkeypatch.setattr(wif, "GCP_METADATA_PROBE_URL", srv.url + "/computeMetadata/v1/")
    monkeypatch.setattr(wif, "K8S_TOKEN_PATH", str(tmp_path / "absent"))
    monkeypatch.delenv("AWS_WEB_IDENTITY_TOKEN_FILE", raising=False)
    monkeypatch.delenv("AZURE_FEDERATED_TOKEN_FILE", raising=False)
    monkeypatch.setattr(wif, "_developer_available", lambda _url: True)
    cfg = WIFConfig(enabled=True)
    with pytest.raises(NexusWIFNotConfiguredError, match="metadata"):
        wif._auto_detect(cfg, "aud", "https://svc.westyx.dev")


def test_a_compressed_metadata_response_is_refused(srv: Scripted, monkeypatch: pytest.MonkeyPatch) -> None:
    srv.reply("/identity", Reply(200, "jwt", {"Content-Encoding": "gzip"}))
    monkeypatch.setattr(wif, "GCP_IDENTITY_URL", srv.url + "/identity")
    read_token = wif._gcp_source("aud")
    with pytest.raises(NexusWIFNotConfiguredError):
        read_token()


def test_metadata_requests_carry_no_sdk_header(srv: Scripted, monkeypatch: pytest.MonkeyPatch) -> None:
    srv.reply("/identity", Reply(200, "jwt"))
    monkeypatch.setattr(wif, "GCP_IDENTITY_URL", srv.url + "/identity")
    assert wif._gcp_source("aud")() == "jwt"
    headers = srv.requests[-1][2]
    assert "x-nexus-sdk" not in headers
    assert headers.get("accept-encoding") == "identity"


# ── Developer credentials match by origin (#317) ─────────────────────────────


def test_an_https_entry_never_matches_an_http_client_on_the_same_port() -> None:
    assert wif._endpoint_key("https://x.dev:443") != wif._endpoint_key("http://x.dev:443")
    assert wif._endpoint_key("http://localhost:8080") != wif._endpoint_key("https://localhost:8080")


def test_auth_expiring_is_not_a_thread_per_frame_after_close(srv: Scripted) -> None:
    # Guard for the renewal claim: closing never leaves a renewal worker behind.
    client = _wif_client(srv)
    client._handle_auth_expiring()
    client.close()
    for worker in list(client._workers):
        worker.join(5)
    assert not [w for w in client._workers if w.is_alive()], "close() left this client's renewal worker running"


@pytest.mark.parametrize("value", ["tok en", "tok\r\nX-Injected: 1", "tok\x07"])
def test_a_developer_token_from_the_environment_is_validated(value: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WESTYX_DEV_TOKEN", value)
    with pytest.raises(NexusWIFNotConfiguredError):
        wif._developer_session("https://svc.westyx.dev")


@pytest.mark.parametrize("token", [None, 42, {"t": 1}])
def test_an_azure_imds_access_token_that_is_not_a_string_is_refused(
    srv: Scripted, monkeypatch: pytest.MonkeyPatch, token: object
) -> None:
    srv.reply("/token", Reply(200, {"access_token": token}))
    monkeypatch.setattr(wif, "AZURE_IDENTITY_URL", srv.url + "/token")
    read_token = wif._azure_source("api://0f8fad5b-d9cb-469f-a165-70867728950e")
    with pytest.raises(NexusWIFNotConfiguredError):
        read_token()
