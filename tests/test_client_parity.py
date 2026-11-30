"""The sync and async clients must offer the same contract.

AsyncNexusClient shipped without sse_reconnect_cooldown wired in at all: the
documented NexusConfig field was a silent no-op there, and both terminal SSE
branches returned instead of scheduling a reconnect. After three transient
network errors the stream was gone for the lifetime of the process, while the
sync client reconnected on the configured schedule.

These tests pin the shared surface so the two implementations cannot drift
apart again unnoticed.
"""

from __future__ import annotations

import asyncio
import inspect

import pytest

from westyx_nexus import AsyncNexusClient, NexusClient, NexusConfig
from westyx_nexus.client import _rate_limited_delay, _reconnect_delay_for, _transport_error_delay


def _init_params(cls: type) -> set[str]:
    return set(inspect.signature(cls.__init__).parameters) - {"self"}


def _create_and_settle(cls: type, config: NexusConfig) -> None:
    """Create a client, driving the async coroutine to completion so any error surfaces from one call."""
    result = cls.create(config)
    if inspect.isawaitable(result):
        asyncio.run(result)  # type: ignore[arg-type]


def test_constructors_accept_the_same_options() -> None:
    """Neither client may quietly drop a constructor option the other honours."""
    sync_only = _init_params(NexusClient) - _init_params(AsyncNexusClient)
    async_only = _init_params(AsyncNexusClient) - _init_params(NexusClient)
    assert not sync_only, f"AsyncNexusClient is missing: {sorted(sync_only)}"
    assert not async_only, f"NexusClient is missing: {sorted(async_only)}"


@pytest.mark.parametrize("attr", ["_polling_schedule", "_polling_attempts"])
def test_both_clients_track_the_reconnect_schedule(attr: str) -> None:
    """Both must resolve the schedule, not just the sync client."""
    for cls in (NexusClient, AsyncNexusClient):
        source = inspect.getsource(cls.__init__)
        assert f"self.{attr}" in source, f"{cls.__name__}.__init__ does not set {attr}"


@pytest.mark.parametrize("cls", [NexusClient, AsyncNexusClient], ids=lambda c: c.__name__)
def test_invalid_cooldown_rejected_by_both(cls: type) -> None:
    config = NexusConfig(
        base_url="https://example.westyx.dev",
        api_key="wxs_test",
        sse_reconnect_cooldown="nope",  # type: ignore[arg-type]
    )
    with pytest.raises(ValueError, match="sse_reconnect_cooldown"):
        _create_and_settle(cls, config)


@pytest.mark.parametrize("cls", [NexusClient, AsyncNexusClient], ids=lambda c: c.__name__)
@pytest.mark.parametrize("ttl", [0, -5, 0.0, True], ids=repr)
def test_unmeanable_ttl_rejected_by_both(cls: type, ttl: object) -> None:
    """Zero, negative and bool TTLs cannot be meant - reject, never coerce."""
    config = NexusConfig(
        base_url="https://example.westyx.dev",
        api_key="wxs_test",
        ttl_seconds=ttl,  # type: ignore[arg-type]
    )
    with pytest.raises(ValueError, match="ttl_seconds"):
        _create_and_settle(cls, config)


@pytest.mark.parametrize("cls", [NexusClient, AsyncNexusClient], ids=lambda c: c.__name__)
@pytest.mark.parametrize("value", [0, -1, True], ids=repr)
def test_unmeanable_stream_idle_timeout_rejected_by_both(cls: type, value: object) -> None:
    config = NexusConfig(
        base_url="https://example.westyx.dev",
        api_key="wxs_test",
        stream_idle_timeout=value,  # type: ignore[arg-type]
    )
    with pytest.raises(ValueError, match="stream_idle_timeout"):
        _create_and_settle(cls, config)


def test_ttl_none_takes_default(mock_server: str) -> None:
    with NexusClient.create(
        NexusConfig(base_url=mock_server, api_key="wxs_test", stream=False)
    ) as client:
        assert client._ttl == 60.0


@pytest.mark.asyncio
async def test_ttl_none_takes_default_async(mock_server: str) -> None:
    client = await AsyncNexusClient.create(
        NexusConfig(base_url=mock_server, api_key="wxs_test", stream=False)
    )
    try:
        assert client._ttl == 60.0
    finally:
        await client.close()


def test_both_run_streams_use_the_shared_reconnect_helper() -> None:
    """Both clients map every stream error through one shared function."""
    for cls in (NexusClient, AsyncNexusClient):
        assert "_reconnect_delay_for(self, ex)" in inspect.getsource(cls._run_stream), (
            f"{cls.__name__} must route stream errors through the shared helper"
        )
    shared = inspect.getsource(_reconnect_delay_for)
    assert "_transport_error_delay" in shared
    assert "_rate_limited_delay" in shared
    assert "SSE 3 consecutive transport errors" in inspect.getsource(_transport_error_delay)


def test_a_429_without_retry_after_reconnects_on_the_schedule() -> None:
    assert "SSE 429 no Retry-After" in inspect.getsource(_rate_limited_delay)


@pytest.mark.parametrize("name", ["set_secret", "delete_secret", "delete_secret_version"])
def test_both_clients_expose_the_write_api(name: str) -> None:
    """The async client shipped without any write API; both must offer it now."""
    assert callable(getattr(NexusClient, name, None)), f"NexusClient.{name} missing"
    assert callable(getattr(AsyncNexusClient, name, None)), f"AsyncNexusClient.{name} missing"


def _public_methods(cls: type) -> set[str]:
    """Public method names on ``cls`` (functions/coroutines, not properties)."""
    return {
        name
        for name in dir(cls)
        if not name.startswith("_") and inspect.isfunction(inspect.getattr_static(cls, name))
    }


def test_public_method_surface_matches() -> None:
    """A mechanical diff of the whole method surface, not just the write API.

    Either client silently gaining or dropping a public method is exactly the
    drift the constructor-parity test cannot see.
    """
    sync_only = _public_methods(NexusClient) - _public_methods(AsyncNexusClient)
    async_only = _public_methods(AsyncNexusClient) - _public_methods(NexusClient)
    assert not sync_only, f"AsyncNexusClient is missing methods: {sorted(sync_only)}"
    assert not async_only, f"NexusClient is missing methods: {sorted(async_only)}"
