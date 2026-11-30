"""Tests for NexusClient write API: set_secret, delete_secret, delete_secret_version."""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from _write_server import WriteState as _WriteState
from _write_server import write_server as _serve

from westyx_nexus import (
    NexusBillingError,
    NexusClient,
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


# ── set_secret tests ──────────────────────────────────────────────────────────


def test_set_secret_sk_success(write_server: str, write_state: _WriteState) -> None:
    with NexusClient.create(_sk_config(write_server)) as client:
        client.set_secret("MY_KEY", "my-value")
    assert write_state.set_secret_calls == 1
    assert write_state.last_set_secret_body == {
        "key": "MY_KEY",
        "value": "my-value",
        "type": "text",
    }
    assert write_state.last_set_secret_api_key == "wxs_test"


def test_set_secret_pk_raises(write_server: str, write_state: _WriteState) -> None:
    with NexusClient.create(_pk_config(write_server)) as client, pytest.raises(NexusPublicKeyError):
        client.set_secret("MY_KEY", "my-value")
    # No HTTP call to the write endpoint must have been made.
    assert write_state.set_secret_calls == 0


def test_set_secret_custom_type(write_server: str, write_state: _WriteState) -> None:
    with NexusClient.create(_sk_config(write_server)) as client:
        client.set_secret("CERT", "-----BEGIN CERT-----", secret_type="file")
    assert write_state.last_set_secret_body["type"] == "file"


def test_set_secret_unauthorized(write_server: str, write_state: _WriteState) -> None:
    write_state.set_secret_status = 401
    with NexusClient.create(_sk_config(write_server)) as client, pytest.raises(NexusUnauthorizedError):
        client.set_secret("MY_KEY", "my-value")


def test_set_secret_billing_error(write_server: str, write_state: _WriteState) -> None:
    write_state.set_secret_status = 402
    with NexusClient.create(_sk_config(write_server)) as client, pytest.raises(NexusBillingError):
        client.set_secret("MY_KEY", "my-value")


def test_set_secret_rate_limited(write_server: str, write_state: _WriteState) -> None:
    write_state.set_secret_status = 429
    with NexusClient.create(_sk_config(write_server)) as client, pytest.raises(NexusRateLimitedError):
        client.set_secret("MY_KEY", "my-value")


# ── delete_secret tests ───────────────────────────────────────────────────────


def test_delete_secret_sk_success(write_server: str, write_state: _WriteState) -> None:
    with NexusClient.create(_sk_config(write_server)) as client:
        client.delete_secret("MY_KEY")
    assert write_state.delete_secret_calls == 1
    # The key should be URL-encoded in the path segment.
    assert write_state.last_delete_key == "MY_KEY"
    assert write_state.last_delete_version is None


def test_delete_secret_pk_raises(write_server: str, write_state: _WriteState) -> None:
    with NexusClient.create(_pk_config(write_server)) as client, pytest.raises(NexusPublicKeyError):
        client.delete_secret("MY_KEY")
    assert write_state.delete_secret_calls == 0


def test_delete_secret_not_found(write_server: str, write_state: _WriteState) -> None:
    write_state.delete_secret_status = 404
    with NexusClient.create(_sk_config(write_server)) as client, pytest.raises(NexusNotFoundError):
        client.delete_secret("MISSING_KEY")


def test_delete_secret_key_with_special_chars(write_server: str, write_state: _WriteState) -> None:
    """Keys with slashes or spaces must be percent-encoded in the URL."""
    with NexusClient.create(_sk_config(write_server)) as client:
        client.delete_secret("my/key with space")
    # The raw path segment received by the server should be URL-encoded.
    assert write_state.last_delete_key == "my%2Fkey%20with%20space"


# ── delete_secret_version tests ───────────────────────────────────────────────


def test_delete_secret_version_sk_success(write_server: str, write_state: _WriteState) -> None:
    with NexusClient.create(_sk_config(write_server)) as client:
        client.delete_secret_version("MY_KEY", 2)
    assert write_state.delete_secret_calls == 1
    assert write_state.last_delete_key == "MY_KEY"
    assert write_state.last_delete_version == "2"


def test_delete_secret_version_pk_raises(write_server: str, write_state: _WriteState) -> None:
    with NexusClient.create(_pk_config(write_server)) as client, pytest.raises(NexusPublicKeyError):
        client.delete_secret_version("MY_KEY", 1)
    assert write_state.delete_secret_calls == 0


def test_delete_secret_version_not_found(write_server: str, write_state: _WriteState) -> None:
    write_state.delete_secret_status = 404
    with NexusClient.create(_sk_config(write_server)) as client, pytest.raises(NexusNotFoundError):
        client.delete_secret_version("MY_KEY", 99)


# ── unmapped status maps to NexusError, per method ────────────────────────────


def test_set_secret_unexpected_status_raises(write_server: str, write_state: _WriteState) -> None:
    write_state.set_secret_status = 500
    with NexusClient.create(_sk_config(write_server)) as client, pytest.raises(
        NexusError, match="HTTP 500"
    ):
        client.set_secret("MY_KEY", "my-value")


def test_delete_secret_unexpected_status_raises(write_server: str, write_state: _WriteState) -> None:
    write_state.delete_secret_status = 500
    with NexusClient.create(_sk_config(write_server)) as client, pytest.raises(
        NexusError, match="HTTP 500"
    ):
        client.delete_secret("MY_KEY")


def test_delete_secret_version_unexpected_status_raises(
    write_server: str, write_state: _WriteState
) -> None:
    write_state.delete_secret_status = 500
    with NexusClient.create(_sk_config(write_server)) as client, pytest.raises(
        NexusError, match="HTTP 500"
    ):
        client.delete_secret_version("MY_KEY", 2)
