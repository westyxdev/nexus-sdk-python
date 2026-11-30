"""Construction refuses what cannot be meant (#183): endpoints, numbers, the API key, log lines."""

from __future__ import annotations

import logging

import pytest
from _leak import mask
from _scripted_server import Reply, scripted_server

from westyx_nexus import NexusClient, NexusConfig
from westyx_nexus.client import _normalise_base

_REFUSED_URLS = [
    "http://localhost:80@evil.com",
    "http://127.0.0.1:pass@evil.com",
    "https://user:pass@svc.westyx.dev",
    "https://user@svc.westyx.dev",
    "ftp://localhost",
    "file:///etc/passwd",
    "https://svc.westyx.dev/v1",
    "https://svc.westyx.dev?x=1",
    "https://svc.westyx.dev#frag",
    "https://svc.westyx.dev:99999",
    "https://svc.westyx.dev:port",
    "http://svc.westyx.dev",
    "https://",
]


@pytest.mark.parametrize("url", _REFUSED_URLS)
def test_an_endpoint_that_cannot_be_meant_is_refused(url: str) -> None:
    with pytest.raises(ValueError):
        _normalise_base(url)


@pytest.mark.parametrize("url", _REFUSED_URLS)
def test_a_refusal_never_echoes_the_endpoint(url: str) -> None:
    # Differential: the message for this URL must be the message for a same-shaped URL
    # whose every letter and digit is masked - so no part of the input reaches it.
    scheme, _, rest = url.partition("://")
    masked = scheme + "://" + "".join("x" if ch.isalpha() else ("9" if ch.isdigit() else ch) for ch in rest)
    with pytest.raises(ValueError) as real:
        _normalise_base(url)
    try:
        _normalise_base(masked)
    except ValueError as other:
        assert str(other) == str(real.value)


@pytest.mark.parametrize(
    ("url", "host"),
    [
        ("http://localhost:8080", "localhost:8080"),
        ("http://127.0.0.1:8080/", "127.0.0.1:8080"),
        ("http://[::1]:8080", "[::1]:8080"),
        ("https://Svc.Westyx.Dev", "svc.westyx.dev"),
        ("https://svc.westyx.dev:443", "svc.westyx.dev"),
    ],
)
def test_loopback_http_and_https_are_accepted(url: str, host: str) -> None:
    _, server_id = _normalise_base(url)
    assert server_id == host


def _config(**overrides: object) -> NexusConfig:
    base = {"base_url": "http://127.0.0.1:9", "api_key": "wxs_key", "stream": False}
    base.update(overrides)
    return NexusConfig(**base)  # type: ignore[arg-type]


@pytest.mark.parametrize("option", ["ttl_seconds", "timeout_seconds", "stream_idle_timeout"])
@pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf"), 0, -1, True, "5"])
def test_a_seconds_option_refuses_what_cannot_be_meant(option: str, value: object) -> None:
    config = _config(**{option: value})
    with pytest.raises(ValueError, match=option):
        NexusClient.create(config)


@pytest.mark.parametrize("value", [0, -3, [1, 0], [5, -1], [], True, [True]])
def test_the_reconnect_cooldown_refuses_non_positive_minutes(value: object) -> None:
    config = _config(sse_reconnect_cooldown=value)
    with pytest.raises(ValueError, match="sse_reconnect_cooldown"):
        NexusClient.create(config)


@pytest.mark.parametrize("key", [" wxs_key", "wxs_key ", "wxs_key\r\nX-Injected: 1", "wxs_k\x00ey", "wxs_kéy"])
def test_an_api_key_with_whitespace_or_control_characters_is_refused(key: str) -> None:
    def refusal(api_key: str) -> str:
        config = _config(api_key=api_key)
        with pytest.raises(ValueError, match="api_key") as caught:
            NexusClient.create(config)
        return str(caught.value)

    # Differential: the message for the key and for a same-shaped mask of it is the same.
    assert refusal(key) == refusal(mask(key, keep_prefix="wxs_"))


def test_a_server_supplied_sync_error_cannot_forge_a_log_line(caplog: pytest.LogCaptureFixture) -> None:
    body = {
        "key_type": "sk",
        "service_kind": "backend",
        "errors": [{
            "code": "secret_not_set",
            "resource_type": "secret",
            "key": "K\r\nnexus: FORGED line",
            "detail": "d\nmore",
        }],
    }
    with scripted_server() as srv:
        srv.reply("/v1/sync", Reply(200, body))
        caplog.set_level(logging.WARNING, logger="westyx_nexus")
        client = NexusClient.create(NexusConfig(base_url=srv.url, api_key="wxs_k", stream=False))
        client.close()
    messages = [r.getMessage() for r in caplog.records if "did not deliver" in r.getMessage()]
    assert len(messages) == 1
    assert "\r" not in messages[0]
    assert "\n" not in messages[0]
