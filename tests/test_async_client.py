"""Tests for :class:`AsyncNexusClient`."""

from __future__ import annotations

import hashlib
import os
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from westyx_nexus import (
    AsyncNexusClient,
    NexusAbAddonNotAvailableError,
    NexusBillingError,
    NexusConfig,
    NexusError,
    NexusInitError,
    NexusPublicKeyError,
    NexusQuarantinedError,
    NexusSecretNotFoundError,
    NexusServiceKindMismatchError,
    NexusWIFTokenExchangeFailedError,
    WIFConfig,
)


def _config(base_url: str, api_key: str = "wxs_test", **kw) -> NexusConfig:
    return NexusConfig(base_url=base_url, api_key=api_key, stream=False, **kw)


@pytest.mark.asyncio
async def test_initial_sync_populates_cache(mock_server: str) -> None:
    async with await AsyncNexusClient.create(_config(mock_server)) as client:
        assert client.key_type == "sk"
        assert client.get_config("database.url") == "postgres://localhost"
        assert client.get_flag("new.checkout") is True
        assert client.get_secret("DB_PASSWORD") == "super-secret"


@pytest.mark.asyncio
async def test_public_key_blocks_secret_access(mock_server: str) -> None:
    async with await AsyncNexusClient.create(_config(mock_server, api_key="wxp_test")) as client:
        assert client.key_type == "pk"
        with pytest.raises(NexusPublicKeyError):
            client.get_secret("DB_PASSWORD")


@pytest.mark.asyncio
async def test_missing_secret_raises(mock_server: str) -> None:
    async with await AsyncNexusClient.create(_config(mock_server)) as client:
        with pytest.raises(NexusSecretNotFoundError):
            client.get_secret("does.not.exist")


@pytest.mark.asyncio
async def test_init_fails_when_server_returns_401(mock_server: str, mock_state) -> None:
    mock_state.sync_status = 401
    cfg = _config(mock_server)
    with pytest.raises(NexusInitError):
        await AsyncNexusClient.create(cfg)


@pytest.mark.asyncio
async def test_manual_sync_does_not_throw_within_ttl(mock_server: str) -> None:
    async with await AsyncNexusClient.create(_config(mock_server)) as client:
        await client.sync()  # explicit re-sync should always work
        assert client.get_flag("new.checkout") is True


# ── v0.2.0 - service-kind awareness ──────────────────────────────────────────


@pytest.mark.asyncio
async def test_kind_propagated_from_sync_response(mock_server: str) -> None:
    async with await AsyncNexusClient.create(_config(mock_server)) as client:
        assert client.kind == "backend"


@pytest.mark.asyncio
async def test_get_secret_blocked_on_frontend_kind(
    mock_server: str, mock_state, frontend_body: dict
) -> None:
    mock_state.body_override = frontend_body
    async with await AsyncNexusClient.create(_config(mock_server, api_key="wxs_x")) as client:
        assert client.kind == "frontend"
        with pytest.raises(NexusServiceKindMismatchError):
            client.get_secret("DB_PASSWORD")


# ── v0.2.0 - 402 Payment Required ────────────────────────────────────────────


@pytest.mark.asyncio
async def test_init_fails_when_server_returns_402(mock_server: str, mock_state) -> None:
    mock_state.sync_status = 402
    cfg = _config(mock_server)
    with pytest.raises(NexusInitError) as ex:
        await AsyncNexusClient.create(cfg)
    assert isinstance(ex.value.__cause__, NexusBillingError)


@pytest.mark.asyncio
async def test_402_after_initial_sync_sets_flag_and_serves_cache(
    mock_server: str, mock_state
) -> None:
    async with await AsyncNexusClient.create(_config(mock_server)) as client:
        assert client.billing_overdue is False
        mock_state.sync_status = 402
        with pytest.raises(NexusBillingError):
            await client.sync()
        assert client.billing_overdue is True
        assert client.get_config("database.url") == "postgres://localhost"


# ── v0.2.0 - WIF / split clients ─────────────────────────────────────────────


@pytest.mark.asyncio
async def test_wif_token_source_drives_bearer_auth(mock_server: str, mock_state) -> None:
    def fake_token_source() -> str:
        return "oidc-fake-jwt"

    async with await AsyncNexusClient.create(
        NexusConfig(
            base_url=mock_server,
            stream=False,
            wif=WIFConfig(enabled=True, token_source=fake_token_source),
        )
    ) as client:
        assert mock_state.token_exchange_calls == 1
        assert mock_state.last_authorization == "Bearer session-jwt-12345"
        assert mock_state.last_api_key == ""
        assert client.kind == "backend"


@pytest.mark.asyncio
async def test_wif_token_exchange_failure_blocks_init(
    mock_server: str, mock_state
) -> None:
    mock_state.token_exchange_status = 500

    def fake_token_source() -> str:
        return "oidc-fake-jwt"

    cfg = NexusConfig(
        base_url=mock_server,
        stream=False,
        wif=WIFConfig(enabled=True, token_source=fake_token_source),
    )
    with pytest.raises(NexusInitError) as ex:
        await AsyncNexusClient.create(cfg)
    assert isinstance(ex.value.__cause__, NexusWIFTokenExchangeFailedError)


@pytest.mark.asyncio
async def test_async_token_source_is_awaited(mock_server: str, mock_state) -> None:
    """The async client must await an async token source."""

    async def async_token_source() -> str:
        return "async-oidc-jwt"

    async with await AsyncNexusClient.create(
        NexusConfig(
            base_url=mock_server,
            stream=False,
            wif=WIFConfig(enabled=True, token_source=async_token_source),
        )
    ) as client:
        assert mock_state.token_exchange_calls == 1
        assert client.kind == "backend"


# ── evaluate_ab - AB Testing batch evaluation ────────────────────────────────


@pytest.mark.asyncio
async def test_evaluate_ab_returns_results_dict(mock_server: str, mock_state) -> None:
    mock_state.evaluate_ab_body = {
        "results": {"checkout-v2": True, "ui-redesign": False}
    }
    async with await AsyncNexusClient.create(_config(mock_server)) as client:
        result = await client.evaluate_ab(
            keys=["checkout-v2", "ui-redesign"],
            user_id="user-abc",
            attributes={"plan": "pro", "country": "HU"},
        )
    assert result == {"checkout-v2": True, "ui-redesign": False}
    assert mock_state.evaluate_ab_calls == 1
    sent = mock_state.last_evaluate_ab_request
    assert sent == {
        "keys": ["checkout-v2", "ui-redesign"],
        "user_id": "user-abc",
        "attributes": {"plan": "pro", "country": "HU"},
    }


@pytest.mark.asyncio
async def test_evaluate_ab_403_raises_addon_not_available(
    mock_server: str, mock_state
) -> None:
    async with await AsyncNexusClient.create(_config(mock_server)) as client:
        mock_state.evaluate_ab_status = 403
        with pytest.raises(NexusAbAddonNotAvailableError):
            await client.evaluate_ab(keys=["x"], user_id="u", attributes={})


@pytest.mark.asyncio
async def test_evaluate_ab_402_raises_billing_error(
    mock_server: str, mock_state
) -> None:
    async with await AsyncNexusClient.create(_config(mock_server)) as client:
        mock_state.evaluate_ab_status = 402
        with pytest.raises(NexusBillingError):
            await client.evaluate_ab(keys=["x"], user_id="u", attributes={})


@pytest.mark.asyncio
async def test_evaluate_ab_uses_bearer_when_wif_active(
    mock_server: str, mock_state
) -> None:
    def fake_token_source() -> str:
        return "oidc-fake-jwt"

    async with await AsyncNexusClient.create(
        NexusConfig(
            base_url=mock_server,
            stream=False,
            wif=WIFConfig(enabled=True, token_source=fake_token_source),
        )
    ) as client:
        await client.evaluate_ab(keys=["x"], user_id="u", attributes={})
    assert mock_state.last_evaluate_ab_authorization == "Bearer session-jwt-12345"
    assert mock_state.last_evaluate_ab_api_key == ""


# ── file-type secrets ───────────────────────────────────────────────────────


def _file_secret_filename(key: str, value: str) -> str:
    """The hash-derived filename of a materialised file secret.

    Per-client isolation lives in the private directory, not the name - see
    the sync-client test for the directory assertions.
    """
    key_hash = hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]
    value_digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]
    return f"{key_hash}-{value_digest}"


@pytest.mark.asyncio
async def test_file_secret_path_written_on_sync(
    mock_server: str, mock_state, file_secret_body: dict
) -> None:
    mock_state.body_override = file_secret_body
    value = file_secret_body["secrets"]["TLS_CERT"]["value"]
    async with await AsyncNexusClient.create(_config(mock_server)) as client:
        path = client.get_secret_file_path("TLS_CERT")
        assert path is not None
        p = Path(path)
        assert p.exists()
        assert p.read_text() == value
        # The file lives in a per-client private directory under the temp dir.
        assert p.parent.parent == Path(tempfile.gettempdir())
        assert p.parent.name.startswith("nexus-")
        assert p.name == _file_secret_filename("TLS_CERT", value)
    assert not p.exists()
    # close() removes the private directory too, not only the files in it.
    assert not p.parent.exists()


@pytest.mark.asyncio
async def test_file_secret_is_owner_readable_only(
    mock_server: str, mock_state, file_secret_body: dict
) -> None:
    """The async client shares _FileSecretManager, so it must hold the same 0600 guarantee."""
    mock_state.body_override = file_secret_body
    async with await AsyncNexusClient.create(_config(mock_server)) as client:
        path = client.get_secret_file_path("TLS_CERT")
        assert path is not None
        mode = os.stat(path).st_mode & 0o777
        assert mode == 0o600, f"expected 0600, got {mode:#o}"


@pytest.mark.asyncio
async def test_get_secret_file_path_returns_none_for_text_secret(
    mock_server: str, mock_state, file_secret_body: dict
) -> None:
    mock_state.body_override = file_secret_body
    async with await AsyncNexusClient.create(_config(mock_server)) as client:
        assert client.get_secret_file_path("DB_PASSWORD") is None


@pytest.mark.asyncio
async def test_get_secret_file_path_returns_none_for_missing_key(
    mock_server: str, mock_state, file_secret_body: dict
) -> None:
    mock_state.body_override = file_secret_body
    async with await AsyncNexusClient.create(_config(mock_server)) as client:
        assert client.get_secret_file_path("does-not-exist") is None


@pytest.mark.asyncio
async def test_get_secret_returns_raw_value_for_file_secret(
    mock_server: str, mock_state, file_secret_body: dict
) -> None:
    mock_state.body_override = file_secret_body
    async with await AsyncNexusClient.create(_config(mock_server)) as client:
        assert client.get_secret("TLS_CERT") == file_secret_body["secrets"]["TLS_CERT"]["value"]


@pytest.mark.asyncio
async def test_file_secret_rewritten_when_value_changes(
    mock_server: str, mock_state, make_file_secret_body
) -> None:
    initial = make_file_secret_body("cert-v1-contents")
    updated = make_file_secret_body("cert-v2-contents-different")
    mock_state.body_override = initial
    async with await AsyncNexusClient.create(_config(mock_server)) as client:
        first_path = client.get_secret_file_path("TLS_CERT")
        assert first_path is not None
        assert Path(first_path).read_text() == "cert-v1-contents"
        mock_state.body_override = updated
        await client.sync()
        second_path = client.get_secret_file_path("TLS_CERT")
        assert second_path is not None
        assert second_path != first_path
        assert Path(second_path).read_text() == "cert-v2-contents-different"
        assert not Path(first_path).exists()


@pytest.mark.asyncio
async def test_file_secret_unchanged_value_not_rewritten(
    mock_server: str, mock_state, file_secret_body: dict
) -> None:
    mock_state.body_override = file_secret_body
    async with await AsyncNexusClient.create(_config(mock_server)) as client:
        path = client.get_secret_file_path("TLS_CERT")
        assert path is not None
        first_mtime = os.path.getmtime(path)
        await client.sync()
        second_path = client.get_secret_file_path("TLS_CERT")
        assert second_path == path
        assert os.path.getmtime(path) == first_mtime


@pytest.mark.asyncio
async def test_file_secret_cleaned_up_on_close(
    mock_server: str, mock_state, file_secret_body: dict
) -> None:
    mock_state.body_override = file_secret_body
    client = await AsyncNexusClient.create(_config(mock_server))
    path = client.get_secret_file_path("TLS_CERT")
    assert path is not None
    assert Path(path).exists()
    await client.close()
    assert not Path(path).exists()


@pytest.mark.asyncio
async def test_split_clients_consumer_timeout_does_not_kill_stream(
    mock_server: str,
) -> None:
    async with await AsyncNexusClient.create(
        NexusConfig(
            base_url=mock_server,
            api_key="wxs_test",
            stream=False,
            timeout_seconds=0.5,
        )
    ) as client:
        sync_timeout = client._sync_http.timeout  # type: ignore[attr-defined]
        assert any(
            getattr(sync_timeout, attr) == 0.5
            for attr in ("connect", "read", "write", "pool")
        )
        stream_timeout = client._stream_http.timeout  # type: ignore[attr-defined]
        # The read deadline is the 90 s liveness deadline - see the sync test.
        assert stream_timeout.read == 90.0, "the SSE read deadline is the idle deadline"
        for attr in ("connect", "write", "pool"):
            assert getattr(stream_timeout, attr) == 0.5, (
                f"{attr} must stay bounded on the stream client"
            )


# ── v0.4.0 - quarantine detection ────────────────────────────────────────────


class _AsyncQuarantineRecordingObserver:
    def __init__(self) -> None:
        self.quarantined_calls: list[tuple[str, datetime]] = []

    def on_quarantined(self, reason: str, expires_at: datetime) -> None:
        self.quarantined_calls.append((reason, expires_at))


@pytest.mark.asyncio
async def test_sync_429_quarantine_body_raises_quarantined_error(
    mock_server: str, mock_state
) -> None:
    """429 with quarantine body raises NexusQuarantinedError in async client."""
    expected_expires_at = datetime.now(UTC).replace(microsecond=0) + timedelta(hours=1)
    mock_state.sync_quarantine_body = {
        "error": "quarantined",
        "reason": "abuse",
        "expires_at": expected_expires_at.isoformat(),
    }
    obs = _AsyncQuarantineRecordingObserver()
    async with await AsyncNexusClient.create(_config(mock_server, stream_observer=obs)) as client:
        mock_state.sync_status = 429
        with pytest.raises(NexusQuarantinedError) as exc_info:
            await client.sync()
    err = exc_info.value
    assert err.reason == "abuse"
    assert err.expires_at == expected_expires_at
    assert len(obs.quarantined_calls) == 1
    assert obs.quarantined_calls[0] == ("abuse", expected_expires_at)


@pytest.mark.asyncio
async def test_sync_429_quarantine_expiry_is_clamped_to_24h(
    mock_server: str, mock_state
) -> None:
    """A server-supplied expires_at years away must not park the refresh."""
    mock_state.sync_quarantine_body = {
        "error": "quarantined",
        "reason": "abuse",
        "expires_at": "2030-01-01T00:00:00+00:00",
    }
    async with await AsyncNexusClient.create(_config(mock_server)) as client:
        mock_state.sync_status = 429
        with pytest.raises(NexusQuarantinedError) as exc_info:
            await client.sync()
    ceiling = datetime.now(UTC) + timedelta(hours=24, minutes=1)
    assert exc_info.value.expires_at <= ceiling


@pytest.mark.asyncio
async def test_sync_429_regular_rate_limit_raises_generic_error(
    mock_server: str, mock_state
) -> None:
    """429 without quarantine body raises generic NexusError (not NexusQuarantinedError) in async client."""
    # sync_quarantine_body is None by default - plain 429 with no body
    async with await AsyncNexusClient.create(_config(mock_server)) as client:
        mock_state.sync_status = 429
        with pytest.raises(NexusError) as exc_info:
            await client.sync()
    assert not isinstance(exc_info.value, NexusQuarantinedError)
