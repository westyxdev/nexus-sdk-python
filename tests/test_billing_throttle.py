"""A 402 throttles the background refresh; it must never latch it off.

The latch shape this guards against: the flag cleared only inside the code
path an early return skips, so one 402 ended background refresh for the life
of the process - and a manual sync() answered 304 did not recover it either.
"""

from __future__ import annotations

import asyncio

import pytest
from _clock import FakeClock, wait_background

from westyx_nexus import (
    AsyncNexusClient,
    HaltReason,
    NexusBillingError,
    NexusClient,
    NexusConfig,
)


def _config(base_url: str, **kw) -> NexusConfig:
    return NexusConfig(base_url=base_url, api_key="wxs_test", stream=False, **kw)


# ── Sync client ───────────────────────────────────────────────────────────────


def test_402_throttles_refresh_and_retries_after_interval(
    mock_server: str, mock_state, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = FakeClock().install(monkeypatch)
    with NexusClient.create(_config(mock_server, ttl_seconds=1)) as client:
        mock_state.sync_status = 402
        with pytest.raises(NexusBillingError):
            client.sync()
        assert client.billing_overdue is True

        # Within the interval: reads serve cache, no sync attempt goes out.
        served = mock_state.served_count
        clock.advance(299)
        client.get_config("database.url")
        wait_background(client)
        assert mock_state.served_count == served

        # Interval elapsed: the next read attempts a sync again, and the still-402
        # answer re-arms the hold instead of spinning.
        clock.advance(2)
        client.get_config("database.url")
        wait_background(client)
        assert mock_state.served_count == served + 1
        client.get_config("database.url")
        wait_background(client)
        assert mock_state.served_count == served + 1
        assert client.billing_overdue is True


def test_402_cleared_by_following_200(mock_server: str, mock_state) -> None:
    with NexusClient.create(_config(mock_server)) as client:
        mock_state.sync_status = 402
        with pytest.raises(NexusBillingError):
            client.sync()
        assert client.billing_overdue is True
        mock_state.sync_status = 200
        client.sync()
        assert client.billing_overdue is False


def test_402_cleared_by_304(mock_server: str, mock_state) -> None:
    """A 304 is a successful sync - the ordinary answer when nothing changed."""
    with NexusClient.create(_config(mock_server)) as client:
        mock_state.sync_status = 402
        with pytest.raises(NexusBillingError):
            client.sync()
        assert client.billing_overdue is True
        mock_state.sync_status = 304
        client.sync()
        assert client.billing_overdue is False


def test_evaluate_ab_402_also_arms_the_throttle(mock_server: str, mock_state) -> None:
    """The AB endpoint sets the same flag, so it must arm the same throttle."""
    with NexusClient.create(_config(mock_server)) as client:
        mock_state.evaluate_ab_status = 402
        with pytest.raises(NexusBillingError):
            client.evaluate_ab(["k"], "user-1", {})
        assert client.billing_overdue is True
        assert client.halt_reason == HaltReason.BILLING


# ── Async client ──────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_async_402_throttles_refresh_and_retries_after_interval(
    mock_server: str, mock_state, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = FakeClock().install(monkeypatch)
    client = await AsyncNexusClient.create(_config(mock_server, ttl_seconds=1))
    try:
        mock_state.sync_status = 402
        with pytest.raises(NexusBillingError):
            await client.sync()
        assert client.billing_overdue is True

        served = mock_state.served_count
        clock.advance(299)
        client.get_config("database.url")
        await _settle()
        assert mock_state.served_count == served

        clock.advance(2)
        client.get_config("database.url")
        for _ in range(200):
            if mock_state.served_count > served:
                break
            await asyncio.sleep(0.01)
        assert mock_state.served_count == served + 1
    finally:
        await client.close()


async def _settle() -> None:
    for _ in range(20):
        await asyncio.sleep(0)


@pytest.mark.asyncio
async def test_async_402_cleared_by_following_200(mock_server: str, mock_state) -> None:
    client = await AsyncNexusClient.create(_config(mock_server))
    try:
        mock_state.sync_status = 402
        with pytest.raises(NexusBillingError):
            await client.sync()
        assert client.billing_overdue is True
        mock_state.sync_status = 200
        await client.sync()
        assert client.billing_overdue is False
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_async_402_cleared_by_304(mock_server: str, mock_state) -> None:
    client = await AsyncNexusClient.create(_config(mock_server))
    try:
        mock_state.sync_status = 402
        with pytest.raises(NexusBillingError):
            await client.sync()
        assert client.billing_overdue is True
        mock_state.sync_status = 304
        await client.sync()
        assert client.billing_overdue is False
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_async_evaluate_ab_402_also_arms_the_throttle(
    mock_server: str, mock_state
) -> None:
    client = await AsyncNexusClient.create(_config(mock_server))
    try:
        mock_state.evaluate_ab_status = 402
        with pytest.raises(NexusBillingError):
            await client.evaluate_ab(["k"], "user-1", {})
        assert client.billing_overdue is True
        assert client.halt_reason == HaltReason.BILLING
    finally:
        await client.close()
