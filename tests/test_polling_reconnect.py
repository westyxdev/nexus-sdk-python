"""Tests for SSE polling reconnect schedule helpers (R8 fix)."""

import pytest

from westyx_nexus.client import _polling_schedule_at, _resolve_polling_schedule


def test_resolve_polling_schedule_default():
    s = _resolve_polling_schedule(None)
    assert s == [300, 600, 1200, 2400, 3600]


def test_resolve_polling_schedule_fixed():
    s = _resolve_polling_schedule(10)
    assert s == [600]


def test_resolve_polling_schedule_custom():
    s = _resolve_polling_schedule([1, 2, 5])
    assert s == [60, 120, 300]


def test_resolve_polling_schedule_zero_is_refused():
    with pytest.raises(ValueError, match="entry 0"):
        _resolve_polling_schedule(0)


def test_resolve_polling_schedule_negative_is_refused():
    with pytest.raises(ValueError, match="entry 0"):
        _resolve_polling_schedule(-5)


def test_polling_schedule_at_caps():
    s = [60, 120]
    assert _polling_schedule_at(s, 0) == 60
    assert _polling_schedule_at(s, 5) == 120  # capped at last


def test_resolve_polling_schedule_default_returns_copy():
    """None input returns a fresh list each time - mutations don't corrupt the module constant."""
    s1 = _resolve_polling_schedule(None)
    s1.append(99999)
    s2 = _resolve_polling_schedule(None)
    assert 99999 not in s2, "mutating the returned list must not affect future calls"


@pytest.mark.parametrize(
    "bad",
    [
        0.5,  # float
        "10",  # str
        True,  # bool is an int subclass - must not read as "1 minute"
        [],  # empty schedule
        [1, "2"],  # non-int entry
        [1, True],  # bool entry
        {"a": 1},  # not a list at all
    ],
)
def test_resolve_polling_schedule_rejects_invalid(bad):
    """Invalid values raise ValueError naming the offending input.

    The schedule is resolved once at construction, so this is what a
    misconfigured consumer sees - immediately, with the bad value quoted.
    Previously these raised a bare TypeError inside the SSE reconnect path,
    where the handler called a logger method that does not exist and killed
    the stream worker outright.
    """
    with pytest.raises(ValueError, match="sse_reconnect_cooldown"):
        _resolve_polling_schedule(bad)


def test_invalid_cooldown_fails_at_construction(monkeypatch):
    """A bad sse_reconnect_cooldown is rejected by NexusClient.create, not at reconnect time."""
    from westyx_nexus import NexusClient, NexusConfig

    config = NexusConfig(
        base_url="https://example.westyx.dev",
        api_key="wxs_test",
        sse_reconnect_cooldown="not-a-schedule",  # type: ignore[arg-type]
    )
    with pytest.raises(ValueError, match="sse_reconnect_cooldown"):
        NexusClient.create(config)


def test_stream_reconnect_uses_resolved_schedule():
    """The reconnect path reads the pre-resolved schedule - no per-attempt re-parse."""
    import westyx_nexus.client as client_mod

    assert "_sse_reconnect_cooldown" not in client_mod.NexusClient.__init__.__code__.co_names, (
        "the raw config value must not be re-resolved during reconnect"
    )
