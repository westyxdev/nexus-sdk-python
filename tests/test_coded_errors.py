"""Coded API errors and a switched-off environment, in both clients."""

from __future__ import annotations

import time

import httpx
import pytest
from _scripted_server import DISABLED, Reply, scripted_server

from westyx_nexus import (
    AsyncNexusClient,
    HaltReason,
    NexusAbAddonNotAvailableError,
    NexusApiError,
    NexusClient,
    NexusConfig,
    NexusEnvironmentDisabledError,
    NexusError,
    NexusInitError,
    NexusQuarantinedError,
    NexusRateLimitedError,
    NexusTenantDeletedError,
    NexusUnauthorizedError,
    NexusWIFTokenExchangeFailedError,
    WIFConfig,
)
from westyx_nexus._transport import Reply as TransportReply
from westyx_nexus.client import _api_error


def _response(status: int, body: bytes) -> TransportReply:
    return TransportReply(status, httpx.Headers(), body)


class TestMapping:
    @pytest.mark.parametrize("op", ["sync", "set_secret", "evaluate_ab", "token-exchange"])
    def test_environment_disabled_is_its_own_error_on_every_operation(self, op: str) -> None:
        err = _api_error(op, _response(403, b'{"error":"environment_disabled"}'), NexusUnauthorizedError())
        assert isinstance(err, NexusEnvironmentDisabledError)
        assert isinstance(err, NexusApiError)
        assert isinstance(err, NexusError)
        assert (err.status_code, err.code, err.operation) == (403, "environment_disabled", op)

    def test_a_switched_off_environment_is_not_a_missing_add_on(self) -> None:
        disabled = _api_error(
            "evaluate_ab", _response(403, b'{"error":"environment_disabled"}'),
            NexusUnauthorizedError(), ab_addon=True,
        )
        assert isinstance(disabled, NexusEnvironmentDisabledError)
        addon = _api_error(
            "evaluate_ab", _response(403, b'{"error":"ab_testing add-on not active"}'),
            NexusUnauthorizedError(), ab_addon=True,
        )
        assert isinstance(addon, NexusAbAddonNotAvailableError)

    @pytest.mark.parametrize(
        ("status", "body", "code"),
        [
            (410, b'{"error":"gone_for_another_reason"}', "gone_for_another_reason"),
            (403, b'{"error":"developer_wif_env_not_allowed"}', "developer_wif_env_not_allowed"),
            (502, b"<html>bad gateway</html>", None),
            (502, b"", None),
            (502, b'{"error":42}', None),
            (502, b'{"error":""}', None),
            (502, b'["error"]', None),
            (502, b"null", None),
            # Cut at the 4 KiB bound, the leading error member is still read.
            (502, b'{"error":"x","pad":"' + b"a" * 5000 + b'"}', "x"),
        ],
    )
    def test_keeps_the_status_and_the_code(self, status: int, body: bytes, code: str | None) -> None:
        err = _api_error("sync", _response(status, body), NexusUnauthorizedError())
        assert type(err) is NexusApiError
        assert (err.status_code, err.code) == (status, code)
        assert "<html>" not in str(err)
        assert f"HTTP {status}" in str(err)

    def test_410_tenant_deleted_is_its_own_api_error(self) -> None:
        err = _api_error("sync", _response(410, b'{"error":"tenant_deleted"}'), NexusUnauthorizedError())
        assert isinstance(err, NexusTenantDeletedError)
        assert (err.status_code, err.code) == (410, "tenant_deleted")

    def test_429_is_rate_limiting_unless_it_carries_a_quarantine(self) -> None:
        plain = _api_error("sync", _response(429, b'{"error":"rate_limited"}'), NexusUnauthorizedError())
        assert isinstance(plain, NexusRateLimitedError)
        quarantine = _api_error(
            "sync",
            _response(429, b'{"error":"quarantined","reason":"abuse","expires_at":"2099-01-01T00:00:00Z"}'),
            NexusUnauthorizedError(),
        )
        assert isinstance(quarantine, NexusQuarantinedError)


def _sync_client(url: str, **extra: object) -> NexusClient:
    return NexusClient.create(NexusConfig(base_url=url, api_key="wxs_test", stream=False, **extra))  # type: ignore[arg-type]


class TestSwitchedOffEnvironment:
    def test_refresh_raises_it_and_the_cache_keeps_serving(self) -> None:
        with scripted_server() as srv, _sync_client(srv.url) as client:
            srv.reply("/v1/sync", Reply(403, DISABLED))
            srv.reply("/v1/secrets", Reply(403, DISABLED))
            with pytest.raises(NexusEnvironmentDisabledError):
                client.sync()
            with pytest.raises(NexusEnvironmentDisabledError):
                client.set_secret("k", "v")
            assert client.get_config("greeting") == "hi"

    def test_holds_the_background_refresh_until_a_sync_succeeds(self, caplog: pytest.LogCaptureFixture) -> None:
        caplog.set_level("DEBUG", logger="westyx_nexus")
        with scripted_server() as srv, _sync_client(srv.url, ttl_seconds=0.05) as client:
            srv.reply("/v1/sync", Reply(403, DISABLED))
            with pytest.raises(NexusEnvironmentDisabledError):
                client.sync()
            held = srv.count("/v1/sync")
            for _ in range(10):
                client.get_config("greeting")
                time.sleep(0.05)
            assert srv.count("/v1/sync") == held
            warnings = [r for r in caplog.records if r.levelname == "WARNING" and "switched off" in r.getMessage()]
            assert len(warnings) == 1

            srv.reply("/v1/sync", Reply(200, {"key_type": "sk", "configs": {}}))
            client.sync()
            resumed = srv.count("/v1/sync")
            deadline = time.time() + 3
            while srv.count("/v1/sync") == resumed and time.time() < deadline:
                client.get_config("greeting")
                time.sleep(0.05)
            assert srv.count("/v1/sync") > resumed

    def test_a_refused_token_exchange_keeps_both_errors(self) -> None:
        with scripted_server() as srv:
            srv.reply("/v1/auth/token-exchange", Reply(403, DISABLED))
            config = NexusConfig(
                base_url=srv.url, stream=False,
                wif=WIFConfig(enabled=True, token_source=lambda: "oidc"),
            )
            with pytest.raises(NexusInitError) as info:
                NexusClient.create(config)
            exchange = info.value.__cause__
            assert isinstance(exchange, NexusWIFTokenExchangeFailedError)
            assert isinstance(exchange.__cause__, NexusEnvironmentDisabledError)

    async def test_the_async_client_raises_it_and_holds(self) -> None:
        with scripted_server() as srv:
            client = await AsyncNexusClient.create(
                NexusConfig(base_url=srv.url, api_key="wxs_test", stream=False, ttl_seconds=0.05)
            )
            try:
                srv.reply("/v1/sync", Reply(403, DISABLED))
                srv.reply("/v1/flags/evaluate-ab", Reply(403, DISABLED))
                with pytest.raises(NexusEnvironmentDisabledError):
                    await client.sync()
                with pytest.raises(NexusEnvironmentDisabledError):
                    await client.evaluate_ab(["f"], "u", {})
                assert client.halt_reason == HaltReason.ENVIRONMENT_DISABLED
                assert client.get_config("greeting") == "hi"
            finally:
                await client.close()
