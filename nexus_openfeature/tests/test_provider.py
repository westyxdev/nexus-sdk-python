"""Tests for NexusProvider - the OpenFeature provider wrapping NexusClient."""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest
from openfeature.exception import ErrorCode
from openfeature.flag_evaluation import Reason

from nexus_openfeature import NexusProvider

# ── Helpers ───────────────────────────────────────────────────────────────────
from westyx_nexus import HaltReason
from westyx_nexus.errors import NexusEnvironmentDisabledError, NexusServiceLockedError

_HOLDS = {
    NexusEnvironmentDisabledError: HaltReason.ENVIRONMENT_DISABLED,
    NexusServiceLockedError: HaltReason.SERVICE_LOCKED,
}


def make_client(
    flags: dict | None = None,
    configs: dict | None = None,
    ab_results: dict | None = None,
    ab_error: Exception | None = None,
) -> MagicMock:
    """Return a MagicMock that mimics the NexusClient surface the provider uses.

    ``find_flag`` is what the boolean path reads: it returns ``None`` for a key
    the snapshot does not have, which is how "absent" stays distinguishable from
    "present and off".
    """
    snapshot = flags or {}
    client = MagicMock()
    client.find_flag.side_effect = snapshot.get
    client.get_flag.side_effect = lambda key, default=False: snapshot.get(key, default)
    client.get_config.side_effect = (configs or {}).get
    client.get_all_flags.side_effect = lambda: dict(snapshot)
    # The real client records a hold for these refusals; the provider reads it.
    client.halt_reason = None
    if ab_error is not None:
        hold = _HOLDS.get(type(ab_error))

        def refuse(keys, user_id, attributes):  # type: ignore[no-untyped-def]
            if hold is not None:
                client.halt_reason = hold
            raise ab_error

        client.evaluate_ab.side_effect = refuse
    else:
        client.evaluate_ab.side_effect = lambda keys, user_id, attributes: {
            k: (ab_results or {}).get(k, snapshot.get(k, False)) for k in keys
        }
    return client


# ── Metadata ──────────────────────────────────────────────────────────────────


def test_metadata_name():
    provider = NexusProvider(make_client())
    assert provider.get_metadata().name == "Nexus"


# ── Boolean ───────────────────────────────────────────────────────────────────


def test_resolve_boolean_found_true():
    provider = NexusProvider(make_client(flags={"dark-mode": True}))
    result = provider.resolve_boolean_details("dark-mode", False)
    assert result.value is True
    assert result.reason == Reason.STATIC
    assert result.variant == "true"
    assert result.error_code is None


def test_resolve_boolean_found_false():
    provider = NexusProvider(make_client(flags={"maintenance": False}))
    result = provider.resolve_boolean_details("maintenance", True)
    assert result.value is False
    assert result.reason == Reason.STATIC
    assert result.variant == "false"


def test_resolve_boolean_missing_returns_default_with_flag_not_found():
    provider = NexusProvider(make_client())
    result = provider.resolve_boolean_details("unknown-flag", True)
    # Absent is not off: the caller's default is returned, but the resolution
    # says why. Reporting STATIC here would make a mistyped flag key
    # indistinguishable from a flag deliberately turned off.
    assert result.value is True
    assert result.reason == Reason.DEFAULT
    assert result.error_code == ErrorCode.FLAG_NOT_FOUND


# ── String ────────────────────────────────────────────────────────────────────


def test_resolve_string_found():
    provider = NexusProvider(make_client(configs={"theme": "dark"}))
    result = provider.resolve_string_details("theme", "light")
    assert result.value == "dark"
    assert result.reason == Reason.STATIC
    assert result.variant == "dark"
    assert result.error_code is None


def test_resolve_string_missing():
    provider = NexusProvider(make_client())
    result = provider.resolve_string_details("missing", "default")
    assert result.value == "default"
    assert result.reason == Reason.DEFAULT
    assert result.error_code == ErrorCode.FLAG_NOT_FOUND
    assert "missing" in (result.error_message or "")


def test_resolve_string_type_mismatch():
    provider = NexusProvider(make_client(configs={"count": 42}))
    result = provider.resolve_string_details("count", "fallback")
    assert result.value == "fallback"
    assert result.reason == Reason.ERROR
    assert result.error_code == ErrorCode.TYPE_MISMATCH
    assert "count" in (result.error_message or "")


# ── Integer ───────────────────────────────────────────────────────────────────


def test_resolve_integer_found():
    provider = NexusProvider(make_client(configs={"max-retries": 3}))
    result = provider.resolve_integer_details("max-retries", 1)
    assert result.value == 3
    assert result.reason == Reason.STATIC
    assert result.variant == "3"
    assert result.error_code is None


def test_resolve_integer_from_float():
    # get_config may return float (JSON numbers) - should coerce cleanly
    provider = NexusProvider(make_client(configs={"timeout": 5.0}))
    result = provider.resolve_integer_details("timeout", 0)
    assert result.value == 5
    assert result.reason == Reason.STATIC


def test_resolve_integer_from_string_is_a_type_mismatch():
    # A string config asked for as an integer is a mismatch, not a conversion:
    # int("8080") would answer STATIC with a number the config does not hold.
    provider = NexusProvider(make_client(configs={"port": "8080"}))
    result = provider.resolve_integer_details("port", 0)
    assert result.value == 0
    assert result.reason == Reason.ERROR
    assert result.error_code == ErrorCode.TYPE_MISMATCH


def test_resolve_integer_from_bool_is_a_type_mismatch():
    # bool is a subclass of int, so int(True) is 1 - the trap this guards.
    provider = NexusProvider(make_client(configs={"enabled": True}))
    result = provider.resolve_integer_details("enabled", 0)
    assert result.value == 0
    assert result.reason == Reason.ERROR
    assert result.error_code == ErrorCode.TYPE_MISMATCH


def test_resolve_integer_from_fractional_float_is_a_type_mismatch():
    provider = NexusProvider(make_client(configs={"ratio": 2.5}))
    result = provider.resolve_integer_details("ratio", 0)
    assert result.value == 0
    assert result.reason == Reason.ERROR
    assert result.error_code == ErrorCode.TYPE_MISMATCH


def test_resolve_integer_missing():
    provider = NexusProvider(make_client())
    result = provider.resolve_integer_details("missing", 99)
    assert result.value == 99
    assert result.reason == Reason.DEFAULT
    assert result.error_code == ErrorCode.FLAG_NOT_FOUND


def test_resolve_integer_type_mismatch():
    provider = NexusProvider(make_client(configs={"label": "hello"}))
    result = provider.resolve_integer_details("label", 0)
    assert result.value == 0
    assert result.reason == Reason.ERROR
    assert result.error_code == ErrorCode.TYPE_MISMATCH


# ── Float ─────────────────────────────────────────────────────────────────────


def test_resolve_float_found():
    provider = NexusProvider(make_client(configs={"threshold": 0.75}))
    result = provider.resolve_float_details("threshold", 0.0)
    assert result.value == pytest.approx(0.75)
    assert result.reason == Reason.STATIC
    assert result.error_code is None


def test_resolve_float_from_int():
    provider = NexusProvider(make_client(configs={"rate": 10}))
    result = provider.resolve_float_details("rate", 0.0)
    assert result.value == pytest.approx(10.0)
    assert result.reason == Reason.STATIC


def test_resolve_float_missing():
    provider = NexusProvider(make_client())
    result = provider.resolve_float_details("missing", 1.5)
    assert result.value == pytest.approx(1.5)
    assert result.reason == Reason.DEFAULT
    assert result.error_code == ErrorCode.FLAG_NOT_FOUND


def test_resolve_float_type_mismatch():
    provider = NexusProvider(make_client(configs={"tag": "abc"}))
    result = provider.resolve_float_details("tag", 0.0)
    assert result.value == pytest.approx(0.0)
    assert result.reason == Reason.ERROR
    assert result.error_code == ErrorCode.TYPE_MISMATCH


def test_resolve_float_from_bool_is_a_type_mismatch():
    provider = NexusProvider(make_client(configs={"enabled": False}))
    result = provider.resolve_float_details("enabled", 1.5)
    assert result.value == pytest.approx(1.5)
    assert result.reason == Reason.ERROR
    assert result.error_code == ErrorCode.TYPE_MISMATCH


def test_resolve_float_from_numeric_string_is_a_type_mismatch():
    provider = NexusProvider(make_client(configs={"rate": "0.5"}))
    result = provider.resolve_float_details("rate", 0.0)
    assert result.value == pytest.approx(0.0)
    assert result.reason == Reason.ERROR
    assert result.error_code == ErrorCode.TYPE_MISMATCH


# ── Object ────────────────────────────────────────────────────────────────────


def test_resolve_object_dict():
    config = {"color": "red", "size": 42}
    provider = NexusProvider(make_client(configs={"ui-settings": config}))
    result = provider.resolve_object_details("ui-settings", {})
    assert result.value == config
    assert result.reason == Reason.STATIC
    assert result.error_code is None


def test_resolve_object_list():
    config = ["a", "b", "c"]
    provider = NexusProvider(make_client(configs={"allowed-origins": config}))
    result = provider.resolve_object_details("allowed-origins", [])
    assert result.value == config
    assert result.reason == Reason.STATIC


def test_resolve_object_missing():
    provider = NexusProvider(make_client())
    result = provider.resolve_object_details("missing", {"default": True})
    assert result.value == {"default": True}
    assert result.reason == Reason.DEFAULT
    assert result.error_code == ErrorCode.FLAG_NOT_FOUND


def test_resolve_object_type_mismatch():
    provider = NexusProvider(make_client(configs={"label": "not-an-object"}))
    result = provider.resolve_object_details("label", {})
    assert result.value == {}
    assert result.reason == Reason.ERROR
    assert result.error_code == ErrorCode.TYPE_MISMATCH


# ── EvaluationContext without a targeting key ────────────────────────────────


def test_context_without_targeting_key_reads_the_snapshot():
    """A context carrying only attributes is not an identity, so no call is made."""
    from openfeature.evaluation_context import EvaluationContext

    ctx = EvaluationContext(attributes={"env": "prod"})
    client = make_client(flags={"beta": True})
    provider = NexusProvider(client)
    result = provider.resolve_boolean_details("beta", False, evaluation_context=ctx)
    assert result.value is True
    assert result.reason == Reason.STATIC
    client.evaluate_ab.assert_not_called()
