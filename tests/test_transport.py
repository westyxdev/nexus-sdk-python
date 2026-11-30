"""One bounded send path (#190, #183, #267): caps, deadline, encoding, cookies, the SDK header."""

from __future__ import annotations

import itertools
import threading
from collections.abc import Iterator

import pytest
from _scripted_server import SYNC_BODY, Reply, scripted_server

from westyx_nexus import AsyncNexusClient, NexusClient, NexusConfig, __version__
from westyx_nexus.errors import (
    NexusAbAddonNotAvailableError,
    NexusApiError,
    NexusError,
    NexusInitError,
    NexusPublicKeyError,
    NexusRateLimitedError,
    NexusResponseMalformedError,
    NexusResponseTooLargeError,
    NexusServiceLockedError,
    NexusTenantDeletedError,
)

_SDK = f"python/{__version__}"


def _cfg(url: str, **kw: object) -> NexusConfig:
    base: dict[str, object] = {"base_url": url, "api_key": "wxs_k", "stream": False}
    base.update(kw)
    return NexusConfig(**base)  # type: ignore[arg-type]


@pytest.fixture
def srv() -> Iterator[object]:
    with scripted_server() as s:
        yield s


# ── Size caps ────────────────────────────────────────────────────────────────


def test_an_oversized_sync_body_is_refused_without_being_read_whole(srv) -> None:
    piece = b" " * 65536
    srv.reply("/v1/sync", Reply(200, chunks=[b"{", piece], until=threading.Event()))
    config = _cfg(srv.url)
    with pytest.raises(NexusInitError) as caught:
        NexusClient.create(config)
    assert isinstance(caught.value.__cause__, NexusResponseTooLargeError)


@pytest.mark.parametrize("op", ["evaluate_ab", "set_secret"])
def test_an_oversized_success_body_is_refused_on_other_endpoints(srv, op: str) -> None:
    client = NexusClient.create(_cfg(srv.url))
    try:
        stop = threading.Event()
        path = "/v1/flags/evaluate-ab" if op == "evaluate_ab" else "/v1/secrets"
        status = 200 if op == "evaluate_ab" else 201
        srv.reply(path, Reply(status, chunks=[b"{", b" " * 65536], until=stop))
        call = (
            (lambda: client.evaluate_ab(["a"], "u", {}))
            if op == "evaluate_ab"
            else (lambda: client.set_secret("K", "v"))
        )
        with pytest.raises(NexusResponseTooLargeError):
            call()
        stop.set()
    finally:
        client.close()


# ── Deadline ─────────────────────────────────────────────────────────────────


def test_a_trickling_sync_fails_on_the_end_to_end_deadline(srv) -> None:
    stop = threading.Event()
    srv.reply("/v1/sync", Reply(200, chunks=[b"{", b" "], pause=0.05, until=stop))
    try:
        config = _cfg(srv.url, timeout_seconds=0.2)
        with pytest.raises(NexusInitError):
            NexusClient.create(config)
    finally:
        stop.set()


async def test_a_trickling_sync_fails_on_the_deadline_in_the_async_client(srv) -> None:
    stop = threading.Event()
    srv.reply("/v1/sync", Reply(200, chunks=[b"{", b" "], pause=0.05, until=stop))
    try:
        config = _cfg(srv.url, timeout_seconds=0.2)
        with pytest.raises(NexusInitError):
            await AsyncNexusClient.create(config)
    finally:
        stop.set()


def test_the_bounded_reader_stops_at_the_deadline_on_a_fake_clock() -> None:
    from westyx_nexus import _transport

    ticks = itertools.count(0.0, 1.0)
    clock = lambda: next(ticks)  # noqa: E731 - one second per read
    chunks = iter([b"a"] * 100)
    with pytest.raises(_transport.DeadlineExceeded):
        _transport.read_bounded(chunks, limit=1000, deadline=20.0, now=clock)


# ── Encoding ─────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("encoding", ["gzip", "br", "deflate", "identity, gzip"])
def test_a_compressed_response_is_refused(srv, encoding: str) -> None:
    srv.reply("/v1/sync", Reply(200, SYNC_BODY, {"Content-Encoding": encoding}))
    config = _cfg(srv.url)
    with pytest.raises(NexusInitError) as caught:
        NexusClient.create(config)
    assert isinstance(caught.value.__cause__, NexusResponseMalformedError)


def test_requests_ask_for_identity_encoding(srv) -> None:
    NexusClient.create(_cfg(srv.url)).close()
    assert srv.requests[-1][2]["accept-encoding"] == "identity"


# ── Cookies, netrc ───────────────────────────────────────────────────────────


def test_a_set_cookie_is_never_replayed(srv) -> None:
    srv.reply("/v1/sync", Reply(200, SYNC_BODY, {"Set-Cookie": "sid=abc; Path=/"}))
    client = NexusClient.create(_cfg(srv.url))
    try:
        client.sync()
    finally:
        client.close()
    assert all("cookie" not in headers for _, _, headers in srv.requests)


async def test_a_set_cookie_is_never_replayed_by_the_async_client(srv) -> None:
    srv.reply("/v1/sync", Reply(200, SYNC_BODY, {"Set-Cookie": "sid=abc; Path=/"}))
    client = await AsyncNexusClient.create(_cfg(srv.url))
    try:
        await client.sync()
    finally:
        await client.close()
    assert all("cookie" not in headers for _, _, headers in srv.requests)


def test_a_netrc_entry_adds_no_credentials(srv, tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Guard: httpx reads .netrc only through an explicit NetRCAuth since 0.24.
    netrc = tmp_path / ".netrc"
    netrc.write_text("machine 127.0.0.1 login leaked password leaked\n")
    netrc.chmod(0o600)
    monkeypatch.setenv("NETRC", str(netrc))
    monkeypatch.setenv("HOME", str(tmp_path))
    NexusClient.create(_cfg(srv.url)).close()
    assert "authorization" not in srv.requests[-1][2]


# ── X-Nexus-SDK ──────────────────────────────────────────────────────────────


def test_every_nexus_request_carries_the_sdk_header(srv) -> None:
    srv.reply("/v1/flags/evaluate-ab", Reply(200, {"results": {"a": True}, "missing": []}))
    srv.reply("/v1/secrets", Reply(201, {}))
    srv.reply("/v1/secrets/K", Reply(200, {}))
    client = NexusClient.create(_cfg(srv.url))
    try:
        client.evaluate_ab(["a"], "u", {})
        client.set_secret("K", "v")
        client.delete_secret("K")
        client.delete_secret_version("K", 2)
    finally:
        client.close()
    paths = {path for _, path, _ in srv.requests}
    assert {"/v1/sync", "/v1/flags/evaluate-ab", "/v1/secrets", "/v1/secrets/K"} <= paths
    assert all(headers.get("x-nexus-sdk") == _SDK for _, _, headers in srv.requests)


def test_the_stream_handshake_carries_the_sdk_header(srv) -> None:
    seen = threading.Event()

    def stream(_m: str, headers: dict[str, str]) -> Reply:
        if headers.get("x-nexus-sdk") == _SDK:
            seen.set()
        return Reply(503)

    srv.reply("/v1/stream", stream)
    client = NexusClient.create(_cfg(srv.url, stream=True))
    try:
        assert seen.wait(5)
    finally:
        client.close()


def test_the_token_exchange_carries_the_sdk_header(srv) -> None:
    from westyx_nexus import WIFConfig

    srv.reply("/v1/auth/token-exchange", Reply(200, {"session_token": "s", "expires_in": 3600}))
    cfg = NexusConfig(base_url=srv.url, stream=False, wif=WIFConfig(enabled=True, token_source=lambda: "oidc"))
    NexusClient.create(cfg).close()
    exchange = [h for _, p, h in srv.requests if p == "/v1/auth/token-exchange"]
    assert exchange
    assert exchange[0].get("x-nexus-sdk") == _SDK


# ── Error mapping ────────────────────────────────────────────────────────────


def _evaluate_with(srv, status: int, body: object, headers: dict[str, str] | None = None) -> BaseException:
    srv.reply("/v1/flags/evaluate-ab", Reply(status, body, headers or {}))
    client = NexusClient.create(_cfg(srv.url))
    try:
        with pytest.raises(NexusError) as caught:
            client.evaluate_ab(["a"], "u", {})
        return caught.value
    finally:
        client.close()


def test_only_the_backend_add_on_code_is_the_add_on_error(srv) -> None:
    err = _evaluate_with(srv, 403, {"error": "ab_testing add-on not active"})
    assert isinstance(err, NexusAbAddonNotAvailableError)


@pytest.mark.parametrize(
    "body", [{"error": "developer_wif_env_not_allowed"}, {"error": "ip_not_allowed"}, None, "<html>WAF</html>"]
)
def test_any_other_403_on_evaluate_ab_is_a_plain_api_error(srv, body: object) -> None:
    err = _evaluate_with(srv, 403, body)
    assert not isinstance(err, NexusAbAddonNotAvailableError)
    assert isinstance(err, NexusApiError)
    assert err.status_code == 403


def test_a_public_key_refusal_on_a_write_is_the_public_key_error(srv) -> None:
    srv.reply("/v1/secrets", Reply(403, {"error": "secrets_not_available_with_pk_key"}))
    client = NexusClient.create(_cfg(srv.url))
    try:
        with pytest.raises(NexusPublicKeyError):
            client.set_secret("K", "v")
    finally:
        client.close()


def test_a_long_error_body_still_yields_its_code(srv) -> None:
    body = '{"error":"service_locked","detail":"' + "x" * 6000 + '"}'
    err = _evaluate_with(srv, 423, body)
    assert isinstance(err, NexusServiceLockedError)


def test_a_long_error_body_keeps_a_code_with_spaces(srv) -> None:
    body = '{"error":"ab_testing add-on not active","detail":"' + "x" * 6000 + '"}'
    assert isinstance(_evaluate_with(srv, 403, body), NexusAbAddonNotAvailableError)


def test_a_410_tenant_deleted_is_its_own_error(srv) -> None:
    assert isinstance(_evaluate_with(srv, 410, {"error": "tenant_deleted"}), NexusTenantDeletedError)


def test_an_http_date_retry_after_is_read(srv) -> None:
    from datetime import UTC, datetime, timedelta
    from email.utils import format_datetime

    when = format_datetime(datetime.now(UTC) + timedelta(seconds=120), usegmt=True)
    err = _evaluate_with(srv, 429, None, {"Retry-After": when})
    assert isinstance(err, NexusRateLimitedError)
    assert err.retry_after is not None
    assert 5 <= err.retry_after <= 300


def test_a_quarantine_body_with_a_non_string_reason_is_not_a_quarantine() -> None:
    from westyx_nexus import _transport

    body = b'{"error":"quarantined","reason":5,"expires_at":"2026-01-01T00:00:00Z"}'
    assert _transport.parse_quarantine_body(body) is None


@pytest.mark.parametrize("header", ["²", "1²", "٣"])
def test_a_retry_after_of_non_ascii_digits_is_ignored(header: str) -> None:
    from westyx_nexus import _transport

    assert _transport.parse_retry_after(header) is None
