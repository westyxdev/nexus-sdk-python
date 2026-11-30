"""Tests for AsyncNexusClient write API: set_secret, delete_secret, delete_secret_version.

Mirrors tests/test_write.py against the async client so the two write surfaces
stay at parity - the async client shipped without a write API at all.
"""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from _write_server import WriteState as _WriteState
from _write_server import write_server as _serve

from westyx_nexus import (
    AsyncNexusClient,
    NexusBillingError,
    NexusConfig,
    NexusError,
    NexusNotFoundError,
    NexusPublicKeyError,
    NexusRateLimitedError,
    NexusUnauthorizedError,
)


@pytest.fixture
def write_state() -> _WriteState:
    return _WriteState()


@pytest.fixture
def write_server(write_state: _WriteState) -> Iterator[str]:
    with _serve(write_state) as url:
        yield url


def _sk_config(base_url: str, **kw) -> NexusConfig:
    return NexusConfig(base_url=base_url, api_key="wxs_test", stream=False, **kw)


def _pk_config(base_url: str, **kw) -> NexusConfig:
    return NexusConfig(base_url=base_url, api_key="wxp_test", stream=False, **kw)


# ── set_secret ────────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_set_secret_sk_success(write_server: str, write_state: _WriteState) -> None:
    async with await AsyncNexusClient.create(_sk_config(write_server)) as client:
        await client.set_secret("MY_KEY", "my-value")
    assert write_state.set_secret_calls == 1
    assert write_state.last_set_secret_body == {"key": "MY_KEY", "value": "my-value", "type": "text"}
    assert write_state.last_set_secret_api_key == "wxs_test"


@pytest.mark.asyncio
async def test_set_secret_pk_raises(write_server: str, write_state: _WriteState) -> None:
    async with await AsyncNexusClient.create(_pk_config(write_server)) as client:
        with pytest.raises(NexusPublicKeyError):
            await client.set_secret("MY_KEY", "my-value")
    assert write_state.set_secret_calls == 0


@pytest.mark.asyncio
async def test_set_secret_custom_type(write_server: str, write_state: _WriteState) -> None:
    async with await AsyncNexusClient.create(_sk_config(write_server)) as client:
        await client.set_secret("CERT", "-----BEGIN CERT-----", secret_type="file")
    assert write_state.last_set_secret_body["type"] == "file"


@pytest.mark.asyncio
async def test_set_secret_unauthorized(write_server: str, write_state: _WriteState) -> None:
    write_state.set_secret_status = 401
    async with await AsyncNexusClient.create(_sk_config(write_server)) as client:
        with pytest.raises(NexusUnauthorizedError):
            await client.set_secret("MY_KEY", "my-value")


@pytest.mark.asyncio
async def test_set_secret_billing_error(write_server: str, write_state: _WriteState) -> None:
    write_state.set_secret_status = 402
    async with await AsyncNexusClient.create(_sk_config(write_server)) as client:
        with pytest.raises(NexusBillingError):
            await client.set_secret("MY_KEY", "my-value")


@pytest.mark.asyncio
async def test_set_secret_rate_limited(write_server: str, write_state: _WriteState) -> None:
    write_state.set_secret_status = 429
    async with await AsyncNexusClient.create(_sk_config(write_server)) as client:
        with pytest.raises(NexusRateLimitedError):
            await client.set_secret("MY_KEY", "my-value")


# ── delete_secret ─────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_delete_secret_sk_success(write_server: str, write_state: _WriteState) -> None:
    async with await AsyncNexusClient.create(_sk_config(write_server)) as client:
        await client.delete_secret("MY_KEY")
    assert write_state.delete_secret_calls == 1
    assert write_state.last_delete_key == "MY_KEY"
    assert write_state.last_delete_version is None


@pytest.mark.asyncio
async def test_delete_secret_pk_raises(write_server: str, write_state: _WriteState) -> None:
    async with await AsyncNexusClient.create(_pk_config(write_server)) as client:
        with pytest.raises(NexusPublicKeyError):
            await client.delete_secret("MY_KEY")
    assert write_state.delete_secret_calls == 0


@pytest.mark.asyncio
async def test_delete_secret_not_found(write_server: str, write_state: _WriteState) -> None:
    write_state.delete_secret_status = 404
    async with await AsyncNexusClient.create(_sk_config(write_server)) as client:
        with pytest.raises(NexusNotFoundError):
            await client.delete_secret("MISSING_KEY")


@pytest.mark.asyncio
async def test_delete_secret_key_with_special_chars(
    write_server: str, write_state: _WriteState
) -> None:
    async with await AsyncNexusClient.create(_sk_config(write_server)) as client:
        await client.delete_secret("my/key with space")
    assert write_state.last_delete_key == "my%2Fkey%20with%20space"


# ── delete_secret_version ─────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_delete_secret_version_sk_success(
    write_server: str, write_state: _WriteState
) -> None:
    async with await AsyncNexusClient.create(_sk_config(write_server)) as client:
        await client.delete_secret_version("MY_KEY", 2)
    assert write_state.delete_secret_calls == 1
    assert write_state.last_delete_key == "MY_KEY"
    assert write_state.last_delete_version == "2"


@pytest.mark.asyncio
async def test_delete_secret_version_pk_raises(
    write_server: str, write_state: _WriteState
) -> None:
    async with await AsyncNexusClient.create(_pk_config(write_server)) as client:
        with pytest.raises(NexusPublicKeyError):
            await client.delete_secret_version("MY_KEY", 1)
    assert write_state.delete_secret_calls == 0


@pytest.mark.asyncio
async def test_delete_secret_version_not_found(
    write_server: str, write_state: _WriteState
) -> None:
    write_state.delete_secret_status = 404
    async with await AsyncNexusClient.create(_sk_config(write_server)) as client:
        with pytest.raises(NexusNotFoundError):
            await client.delete_secret_version("MY_KEY", 99)


# ── unmapped status maps to NexusError, per method ────────────────────────────


@pytest.mark.asyncio
async def test_set_secret_unexpected_status_raises(
    write_server: str, write_state: _WriteState
) -> None:
    write_state.set_secret_status = 500
    async with await AsyncNexusClient.create(_sk_config(write_server)) as client:
        with pytest.raises(NexusError, match="HTTP 500"):
            await client.set_secret("MY_KEY", "my-value")


@pytest.mark.asyncio
async def test_delete_secret_unexpected_status_raises(
    write_server: str, write_state: _WriteState
) -> None:
    write_state.delete_secret_status = 500
    async with await AsyncNexusClient.create(_sk_config(write_server)) as client:
        with pytest.raises(NexusError, match="HTTP 500"):
            await client.delete_secret("MY_KEY")


@pytest.mark.asyncio
async def test_delete_secret_version_unexpected_status_raises(
    write_server: str, write_state: _WriteState
) -> None:
    write_state.delete_secret_status = 500
    async with await AsyncNexusClient.create(_sk_config(write_server)) as client:
        with pytest.raises(NexusError, match="HTTP 500"):
            await client.delete_secret_version("MY_KEY", 2)
