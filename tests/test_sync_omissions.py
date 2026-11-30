"""What the client does when the server stops delivering a value.

The server leaves out a secret that has no value and a config whose secret reference does not
resolve, and reports both in a top-level ``errors`` array.
"""

from __future__ import annotations

import pytest

from westyx_nexus import NexusClient, NexusConfig, NexusSecretNotFoundError

_OMISSIONS = {
    "synced_at": "2026-10-03T08:01:00Z",
    "key_type": "sk",
    "service_kind": "backend",
    "errors": [
        {
            "code": "config_unresolved_secret",
            "resource_type": "config",
            "key": "database.url",
            "secret": "DB_PASSWORD",
            "detail": "not delivered",
        },
        {"code": "secret_not_set", "resource_type": "secret", "key": "DB_PASSWORD", "detail": "no value yet"},
    ],
}


def test_omitted_values_are_dropped_and_the_errors_array_is_accepted(mock_server: str, mock_state) -> None:
    config = NexusConfig(base_url=mock_server, api_key="wxs_test", stream=False)
    with NexusClient.create(config) as client:
        assert client.get_secret("DB_PASSWORD") == "super-secret"
        assert client.get_config("database.url") == "postgres://localhost"

        mock_state.body_override = _OMISSIONS
        client.sync()

        with pytest.raises(NexusSecretNotFoundError):
            client.get_secret("DB_PASSWORD")
        assert client.get_config("database.url") is None
        assert client.get_config("database.url", default="fallback") == "fallback"
