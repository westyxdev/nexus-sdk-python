"""The clock seam, strict JSON and the version source."""

from __future__ import annotations

import importlib
import importlib.metadata

import pytest
from _clock import FakeClock, wait_background
from _scripted_server import scripted_server

import westyx_nexus
from westyx_nexus import NexusClient, NexusConfig
from westyx_nexus.errors import NexusResponseMalformedError


def test_version_comes_from_package_metadata(monkeypatch: pytest.MonkeyPatch) -> None:
    from westyx_nexus import _version

    monkeypatch.setattr(importlib.metadata, "version", lambda name: "9.8.7")
    reloaded = importlib.reload(_version)
    try:
        assert reloaded.VERSION == "9.8.7"
        assert reloaded.SDK_HEADER_VALUE == "python/9.8.7"
    finally:
        monkeypatch.undo()
        importlib.reload(_version)


def test_dunder_version_is_the_metadata_version() -> None:
    assert westyx_nexus.__version__ == importlib.metadata.version("westyx-nexus-sdk")


@pytest.mark.parametrize("text", ['{"a": NaN}', '{"a": Infinity}', '{"a": -Infinity}'])
def test_strict_json_refuses_non_standard_constants(text: str) -> None:
    from westyx_nexus import _jsonsafe

    with pytest.raises(NexusResponseMalformedError):
        _jsonsafe.loads(text)


def test_strict_json_keeps_large_integers() -> None:
    from westyx_nexus import _jsonsafe

    assert _jsonsafe.loads('{"v": 9007199254740993}') == {"v": 9007199254740993}


def test_ttl_follows_the_monotonic_clock_not_the_wall_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = FakeClock().install(monkeypatch)
    with scripted_server() as srv:
        client = NexusClient.create(NexusConfig(base_url=srv.url, api_key="wxs_k", stream=False, ttl_seconds=60))
        try:
            before = srv.count("/v1/sync")
            # An NTP step backwards must not freeze the TTL.
            clock.mono += 61
            clock.wall_now -= 3600
            client.get_config("greeting")
            wait_background(client)
            assert srv.count("/v1/sync") == before + 1
        finally:
            client.close()
