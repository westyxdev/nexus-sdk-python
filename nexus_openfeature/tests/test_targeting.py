"""Per-user targeting in NexusProvider - the E8 contract.

Every reason in the contract is pinned here, because the reason is what a
consumer switches on: TARGETING_MATCH after a call, CACHED from the memo,
STATIC without an identity or when the add-on is absent, STALE on a transport
failure, and DEFAULT + FLAG_NOT_FOUND for a key the snapshot does not have.
"""

from __future__ import annotations

import threading
import time

import pytest
from openfeature.evaluation_context import EvaluationContext
from openfeature.exception import ErrorCode
from openfeature.flag_evaluation import Reason

from nexus_openfeature import (
    NexusProvider,
    NexusProviderOptions,
    NexusProviderOptionsError,
)
from westyx_nexus.errors import (
    NexusAbAddonNotAvailableError,
    NexusEnvironmentDisabledError,
    NexusError,
    NexusServiceLockedError,
)

from .test_provider import make_client

CTX = EvaluationContext(targeting_key="user-1", attributes={"plan": "pro"})


# ── The call, and what it reports ────────────────────────────────────────────


def test_targeted_evaluation_calls_the_endpoint_and_reports_targeting_match():
    client = make_client(flags={"beta": False}, ab_results={"beta": True})
    provider = NexusProvider(client)

    result = provider.resolve_boolean_details("beta", False, evaluation_context=CTX)

    assert result.value is True
    assert result.reason == Reason.TARGETING_MATCH
    assert result.variant == "true"
    assert result.error_code is None
    keys, user_id, attributes = client.evaluate_ab.call_args[0]
    assert keys == ["beta"]
    assert user_id == "user-1"
    assert attributes == {"plan": "pro"}


def test_a_key_absent_from_the_snapshot_is_never_sent():
    client = make_client(flags={"beta": True})
    provider = NexusProvider(client)

    result = provider.resolve_boolean_details("no-such-flag", True, evaluation_context=CTX)

    # Sending it would come back false - the endpoint answers false for a key it
    # does not know - and that would override the caller's true default while
    # claiming a successful targeted evaluation.
    assert result.value is True
    assert result.reason == Reason.DEFAULT
    assert result.error_code == ErrorCode.FLAG_NOT_FOUND
    client.evaluate_ab.assert_not_called()


def test_one_request_serves_every_known_flag_and_the_rest_are_memoised():
    client = make_client(
        flags={"a": False, "b": False, "c": False},
        ab_results={"a": True, "b": True, "c": False},
    )
    provider = NexusProvider(client)

    first = provider.resolve_boolean_details("a", False, evaluation_context=CTX)
    second = provider.resolve_boolean_details("b", False, evaluation_context=CTX)

    assert first.reason == Reason.TARGETING_MATCH
    assert second.value is True
    assert second.reason == Reason.CACHED
    assert client.evaluate_ab.call_count == 1


def test_the_memo_expires():
    client = make_client(flags={"beta": False}, ab_results={"beta": True})
    provider = NexusProvider(client, NexusProviderOptions(targeting_ttl=0.05))

    provider.resolve_boolean_details("beta", False, evaluation_context=CTX)
    time.sleep(0.08)
    provider.resolve_boolean_details("beta", False, evaluation_context=CTX)

    assert client.evaluate_ab.call_count == 2


def test_a_flag_set_over_the_cap_is_chunked():
    flags = {f"flag_{i:03d}": False for i in range(450)}
    client = make_client(flags=flags)
    provider = NexusProvider(client)

    provider.resolve_boolean_details("flag_000", False, evaluation_context=CTX)

    # 450 keys against the endpoint's 200-key limit: 200 + 200 + 50.
    assert client.evaluate_ab.call_count == 3
    assert [len(call[0][0]) for call in client.evaluate_ab.call_args_list] == [200, 200, 50]


def test_an_empty_flag_set_makes_no_call():
    client = make_client(flags={})
    provider = NexusProvider(client)

    result = provider.resolve_boolean_details("anything", True, evaluation_context=CTX)

    assert result.reason == Reason.DEFAULT
    client.evaluate_ab.assert_not_called()


# ── Failure modes ────────────────────────────────────────────────────────────


def test_a_transport_failure_serves_the_snapshot_as_stale_without_an_error():
    client = make_client(flags={"beta": True}, ab_error=NexusError("boom"))
    provider = NexusProvider(client)

    result = provider.resolve_boolean_details("beta", False, evaluation_context=CTX)

    # The specification makes an error resolution return the caller's default,
    # which would report false for a flag that is genuinely on.
    assert result.value is True
    assert result.reason == Reason.STALE
    assert result.error_code is None
    assert result.error_message is None


def test_the_addon_403_reports_static_and_stops_calling_for_the_window():
    client = make_client(flags={"beta": True}, ab_error=NexusAbAddonNotAvailableError())
    provider = NexusProvider(client)

    first = provider.resolve_boolean_details("beta", False, evaluation_context=CTX)
    second = provider.resolve_boolean_details("beta", False, evaluation_context=CTX)

    # For a project without the add-on the snapshot is authoritative, so this is
    # a normal static resolution rather than a degraded one.
    assert first.value is True
    assert first.reason == Reason.STATIC
    assert second.reason == Reason.STATIC
    assert client.evaluate_ab.call_count == 1, "the second evaluation must be suppressed"


def test_a_switched_off_environment_serves_stale_and_stops_calling_for_the_window():
    client = make_client(flags={"beta": True}, ab_error=NexusEnvironmentDisabledError("evaluate_ab"))
    provider = NexusProvider(client)

    first = provider.resolve_boolean_details("beta", False, evaluation_context=CTX)
    second = provider.resolve_boolean_details(
        "beta", False, evaluation_context=EvaluationContext(targeting_key="user-2")
    )

    # Not a missing add-on: the targeted answer is unavailable, so the snapshot is stale.
    assert first.value is True
    assert first.reason == Reason.STALE
    assert first.error_code is None
    assert second.reason == Reason.STALE
    assert client.evaluate_ab.call_count == 1, "a second identity must not call a switched-off environment"


def test_a_locked_service_serves_stale_and_stops_calling():
    client = make_client(flags={"beta": True}, ab_error=NexusServiceLockedError("evaluate_ab"))
    provider = NexusProvider(client)

    first = provider.resolve_boolean_details("beta", False, evaluation_context=CTX)
    second = provider.resolve_boolean_details(
        "beta", False, evaluation_context=EvaluationContext(targeting_key="user-2")
    )

    assert first.value is True
    assert first.reason == Reason.STALE
    assert first.error_code is None
    assert second.reason == Reason.STALE
    assert client.evaluate_ab.call_count == 1, "a second identity must not call a locked service"


def test_the_addon_suppression_expires_rather_than_latching():
    client = make_client(flags={"beta": True}, ab_error=NexusAbAddonNotAvailableError())
    provider = NexusProvider(client, NexusProviderOptions(addon_suppression=0.05))

    provider.resolve_boolean_details("beta", False, evaluation_context=CTX)
    time.sleep(0.08)
    provider.resolve_boolean_details("beta", False, evaluation_context=CTX)

    # Buying the add-on has to take effect without restarting the process.
    assert client.evaluate_ab.call_count == 2


# ── Attributes ───────────────────────────────────────────────────────────────


def test_a_non_string_context_attribute_is_dropped_not_stringified():
    client = make_client(flags={"beta": False}, ab_results={"beta": True})
    provider = NexusProvider(client)
    ctx = EvaluationContext(
        targeting_key="user-1",
        attributes={"plan": "pro", "age": 30, "beta": True},
    )

    provider.resolve_boolean_details("beta", False, evaluation_context=ctx)

    _, _, attributes = client.evaluate_ab.call_args[0]
    # No conversion is lossless, and a coerced value that matches no cohort rule
    # is harder to diagnose than an absent one.
    assert attributes == {"plan": "pro"}


def test_the_targeting_key_is_not_also_sent_as_an_attribute():
    client = make_client(flags={"beta": False})
    provider = NexusProvider(client)
    ctx = EvaluationContext(targeting_key="user-1", attributes={"targetingKey": "user-1"})

    provider.resolve_boolean_details("beta", False, evaluation_context=ctx)

    _, user_id, attributes = client.evaluate_ab.call_args[0]
    assert user_id == "user-1"
    assert attributes == {}


# ── Coalescing ───────────────────────────────────────────────────────────────


def test_concurrent_misses_for_one_identity_make_one_request():
    barrier = threading.Barrier(8)
    call_count = 0
    lock = threading.Lock()

    def slow_evaluate(keys, user_id, attributes):
        nonlocal call_count
        with lock:
            call_count += 1
        time.sleep(0.1)
        return {k: True for k in keys}

    client = make_client(flags={"beta": False})
    client.evaluate_ab.side_effect = slow_evaluate
    provider = NexusProvider(client)

    results: list[bool] = []

    def evaluate() -> None:
        barrier.wait()
        results.append(provider.resolve_boolean_details("beta", False, evaluation_context=CTX).value)

    threads = [threading.Thread(target=evaluate) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert call_count == 1, "eight concurrent evaluations must coalesce into one request"
    assert results == [True] * 8


# ── Options ──────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("kwargs", "named"),
    [
        ({"targeting_ttl": 0}, "targeting_ttl"),
        ({"targeting_ttl": -1}, "targeting_ttl"),
        ({"max_targeting_keys": 0}, "max_targeting_keys"),
        ({"addon_suppression": -1}, "addon_suppression"),
    ],
)
def test_an_option_that_cannot_work_is_rejected_by_name(kwargs, named):
    with pytest.raises(NexusProviderOptionsError) as excinfo:
        NexusProviderOptions(**kwargs)
    assert named in str(excinfo.value)


def test_the_targeting_key_cap_evicts_rather_than_growing():
    client = make_client(flags={"beta": False}, ab_results={"beta": True})
    provider = NexusProvider(client, NexusProviderOptions(max_targeting_keys=2))

    for user in ("u1", "u2", "u3"):
        provider.resolve_boolean_details(
            "beta", False, evaluation_context=EvaluationContext(targeting_key=user)
        )

    # u1 was evicted when u3 arrived, so asking for it again costs a request.
    before = client.evaluate_ab.call_count
    provider.resolve_boolean_details(
        "beta", False, evaluation_context=EvaluationContext(targeting_key="u1")
    )
    assert client.evaluate_ab.call_count == before + 1
