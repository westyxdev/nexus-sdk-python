"""The public-key guard reads the server's key_type, not just the prefix.

A key must be refused secrets if EITHER signal says public - the prefix
convention OR the backend's parsed key_type - so a public key without the
prefix cannot pass a check whose whole purpose is to not depend on the server.
"""

from __future__ import annotations

import pytest

from westyx_nexus import (
    AsyncNexusClient,
    NexusClient,
    NexusConfig,
    NexusPublicKeyError,
)

# Server says pk and (perversely) ships a secret; the api_key prefix says sk.
_PK_WITH_SECRET = {
    "synced_at": "2026-01-01T00:00:00Z",
    "key_type": "pk",
    "service_kind": "backend",
    "configs": {},
    "secrets": {
        "DB_PASSWORD": {"value": "leaked", "version": 1, "type": "text", "source": "service"},
    },
    "flags": {},
}


def test_sync_server_pk_refuses_secret_even_with_sk_prefix(mock_server: str, mock_state) -> None:
    mock_state.body_override = _PK_WITH_SECRET
    with NexusClient.create(
        NexusConfig(base_url=mock_server, api_key="wxs_test", stream=False)
    ) as client:
        assert client.key_type == "pk"  # the server's answer, although the prefix says secret
        with pytest.raises(NexusPublicKeyError):
            client.get_secret("DB_PASSWORD")
        # The write guards read the same signal.
        with pytest.raises(NexusPublicKeyError):
            client.set_secret("NEW", "v")
        with pytest.raises(NexusPublicKeyError):
            client.delete_secret("DB_PASSWORD")


@pytest.mark.asyncio
async def test_async_server_pk_refuses_secret_even_with_sk_prefix(
    mock_server: str, mock_state
) -> None:
    mock_state.body_override = _PK_WITH_SECRET
    client = await AsyncNexusClient.create(
        NexusConfig(base_url=mock_server, api_key="wxs_test", stream=False)
    )
    try:
        assert client.key_type == "pk"
        with pytest.raises(NexusPublicKeyError):
            client.get_secret("DB_PASSWORD")
        with pytest.raises(NexusPublicKeyError):
            await client.set_secret("NEW", "v")
        with pytest.raises(NexusPublicKeyError):
            await client.delete_secret("DB_PASSWORD")
    finally:
        await client.close()
