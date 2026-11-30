"""What a request does when the WIF session cannot be refreshed - both clients."""

from __future__ import annotations

import time

import pytest
from _scripted_server import Reply, scripted_server

from westyx_nexus import (
    AsyncNexusClient,
    NexusClient,
    NexusConfig,
    NexusSessionExpiredError,
    NexusWIFNotConfiguredError,
    NexusWIFTokenExchangeFailedError,
    WIFConfig,
)

SESSION = {"session_token": "jwt-1", "token_type": "Bearer", "expires_in": 3600, "service_kind": "backend"}


def _client(url: str, api_key: str = "", token_source=lambda: "oidc") -> NexusClient:  # type: ignore[no-untyped-def]
    return NexusClient.create(NexusConfig(
        base_url=url, api_key=api_key, stream=False,
        wif=WIFConfig(enabled=True, token_source=token_source),
    ))


def _expire_in(client: NexusClient | AsyncNexusClient, seconds: float) -> None:
    session = client._session
    assert session is not None
    client._session = type(session)(
        token=session.token, expires_at=time.monotonic() + seconds,
        service_kind=session.service_kind, wif_provider=session.wif_provider,
    )


def _last_sync_auth(srv) -> tuple[str, str]:  # type: ignore[no-untyped-def]
    _, _, headers = [r for r in srv.requests if r[1] == "/v1/sync"][-1]
    return headers.get("authorization", ""), headers.get("x-nexus-api-key", "")


def test_a_valid_session_keeps_serving_while_the_refresh_fails(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level("WARNING", logger="westyx_nexus")
    with scripted_server() as srv:
        srv.reply("/v1/auth/token-exchange", Reply(200, SESSION))
        with _client(srv.url) as client:
            srv.reply("/v1/auth/token-exchange", Reply(500))
            _expire_in(client, 30)  # inside the refresh window, still valid
            client.sync()
            assert _last_sync_auth(srv)[0] == "Bearer jwt-1"
            assert any("refresh failed" in r.getMessage() for r in caplog.records)


def test_an_expired_session_is_session_expired_with_the_refresh_error_as_cause() -> None:
    with scripted_server() as srv:
        srv.reply("/v1/auth/token-exchange", Reply(200, SESSION))
        with _client(srv.url) as client:
            srv.reply("/v1/auth/token-exchange", Reply(500))
            _expire_in(client, -1)
            with pytest.raises(NexusSessionExpiredError) as info:
                client.sync()
            assert isinstance(info.value.__cause__, NexusWIFTokenExchangeFailedError)


def test_an_expired_session_falls_back_to_the_api_key() -> None:
    with scripted_server() as srv:
        srv.reply("/v1/auth/token-exchange", Reply(200, SESSION))
        with _client(srv.url, api_key="wxs_fallback") as client:
            srv.reply("/v1/auth/token-exchange", Reply(500))
            _expire_in(client, -1)
            client.sync()
            assert _last_sync_auth(srv) == ("", "wxs_fallback")


def test_a_credential_that_is_gone_fails_closed() -> None:
    gone = {"value": False}

    def source() -> str:
        if gone["value"]:
            raise NexusWIFNotConfiguredError("the token file is gone")
        return "oidc"

    with scripted_server() as srv:
        srv.reply("/v1/auth/token-exchange", Reply(200, SESSION))
        with _client(srv.url, token_source=source) as client:
            gone["value"] = True
            _expire_in(client, 30)
            before = srv.count("/v1/sync")
            with pytest.raises(NexusWIFNotConfiguredError):
                client.sync()
            assert srv.count("/v1/sync") == before


async def test_the_async_client_decides_the_same_way() -> None:
    with scripted_server() as srv:
        srv.reply("/v1/auth/token-exchange", Reply(200, SESSION))
        client = await AsyncNexusClient.create(NexusConfig(
            base_url=srv.url, stream=False, wif=WIFConfig(enabled=True, token_source=lambda: "oidc"),
        ))
        try:
            srv.reply("/v1/auth/token-exchange", Reply(500))
            _expire_in(client, 30)
            await client.sync()
            assert _last_sync_auth(srv)[0] == "Bearer jwt-1"
            _expire_in(client, -1)
            with pytest.raises(NexusSessionExpiredError):
                await client.sync()
        finally:
            await client.close()
