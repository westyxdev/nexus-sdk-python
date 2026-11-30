"""OpenFeature provider hardening (#186)."""

from __future__ import annotations

import asyncio
import threading
import time
from unittest.mock import MagicMock

import pytest
from nexus_openfeature.targeting import TargetingMemo
from openfeature.evaluation_context import EvaluationContext
from openfeature.exception import ErrorCode
from openfeature.flag_evaluation import Reason

from nexus_openfeature import NexusProvider, NexusProviderOptions, NexusProviderOptionsError
from westyx_nexus import HaltReason

from .test_provider import make_client


def _ctx(key: str = "user-1", **attributes: str) -> EvaluationContext:
    return EvaluationContext(targeting_key=key, attributes=attributes)


def _listening(client: MagicMock) -> tuple[list, MagicMock]:
    listeners: list = []
    unsubscribe = MagicMock()

    def on_change(callback):  # type: ignore[no-untyped-def]
        listeners.append(callback)
        return unsubscribe

    client.on_change.side_effect = on_change
    return listeners, unsubscribe


# ── Attributes are part of the identity ─────────────────────────────────────


def test_attributes_are_part_of_the_memoised_identity() -> None:
    client = make_client(flags={"beta": False})
    client.evaluate_ab.side_effect = lambda keys, user_id, attributes: {
        k: attributes.get("plan") == "pro" for k in keys
    }
    provider = NexusProvider(client)
    pro = provider.resolve_boolean_details("beta", False, evaluation_context=_ctx(plan="pro"))
    free = provider.resolve_boolean_details("beta", False, evaluation_context=_ctx(plan="free"))
    assert (pro.value, free.value) == (True, False)
    assert client.evaluate_ab.call_count == 2


def test_concurrent_misses_with_different_attributes_are_not_coalesced() -> None:
    barrier = threading.Barrier(2)
    client = make_client(flags={"beta": False})

    def slow(keys, user_id, attributes):  # type: ignore[no-untyped-def]
        time.sleep(0.05)
        return {k: attributes.get("plan") == "pro" for k in keys}

    client.evaluate_ab.side_effect = slow
    provider = NexusProvider(client)
    results: dict[str, bool] = {}

    def run(plan: str) -> None:
        barrier.wait()
        results[plan] = provider.resolve_boolean_details("beta", False, evaluation_context=_ctx(plan=plan)).value

    threads = [threading.Thread(target=run, args=(p,)) for p in ("pro", "free")]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results == {"pro": True, "free": False}


# ── Eviction cost does not grow with the cap ────────────────────────────────


def _insert_cost(cap: int, inserts: int) -> float:
    memo = TargetingMemo(NexusProviderOptions(max_targeting_keys=cap))
    for i in range(cap):
        memo.put(f"warm-{i}", {"f": True})
    start = time.perf_counter()
    for i in range(inserts):
        memo.put(f"k-{i}", {"f": True})
    return (time.perf_counter() - start) / inserts


def test_eviction_cost_per_insert_does_not_grow_with_the_cap() -> None:
    small = _insert_cost(500, 3000)
    large = _insert_cost(10_000, 3000)
    # A ratio, not a time bound: O(1) eviction keeps it near 1, a sort per insert makes it ~20x.
    assert large / small < 4


# ── Options ──────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "kwargs",
    [
        {"targeting_ttl": float("nan")},
        {"targeting_ttl": float("inf")},
        {"targeting_ttl": True},
        {"max_targeting_keys": True},
        {"max_targeting_keys": 2.5},
        {"addon_suppression": float("nan")},
        {"addon_suppression": float("inf")},
        {"addon_suppression": False},
    ],
)
def test_an_option_that_cannot_be_meant_is_refused(kwargs: dict) -> None:
    with pytest.raises(NexusProviderOptionsError):
        NexusProviderOptions(**kwargs)


# ── Snapshot changes ─────────────────────────────────────────────────────────


def test_a_change_invalidates_the_memo_emits_configuration_changed_and_shutdown_unsubscribes() -> None:
    client = make_client(flags={"beta": False}, ab_results={"beta": True})
    listeners, unsubscribe = _listening(client)
    provider = NexusProvider(client)
    provider.emit_provider_configuration_changed = MagicMock()  # type: ignore[method-assign]
    provider.initialize(EvaluationContext())
    provider.initialize(EvaluationContext())
    assert len(listeners) == 1, "subscribed once"

    provider.resolve_boolean_details("beta", False, evaluation_context=_ctx())
    listeners[0]()
    provider.emit_provider_configuration_changed.assert_called_once()
    provider.resolve_boolean_details("beta", False, evaluation_context=_ctx())
    assert client.evaluate_ab.call_count == 2, "the change dropped the memoised answer"

    provider.shutdown()
    unsubscribe.assert_called_once()


def test_an_answer_fetched_before_a_change_is_never_memoised() -> None:
    client = make_client(flags={"beta": False})
    listeners, _ = _listening(client)
    provider = NexusProvider(client)
    provider.initialize(EvaluationContext())

    def answer_then_change(keys, user_id, attributes):  # type: ignore[no-untyped-def]
        listeners[0]()  # the snapshot changes while the request is in flight
        return {k: True for k in keys}

    client.evaluate_ab.side_effect = answer_then_change
    provider.resolve_boolean_details("beta", False, evaluation_context=_ctx())
    client.evaluate_ab.side_effect = lambda keys, user_id, attributes: {k: False for k in keys}
    second = provider.resolve_boolean_details("beta", True, evaluation_context=_ctx())
    assert second.reason == Reason.TARGETING_MATCH
    assert second.value is False


def test_a_client_hold_serves_the_snapshot_as_stale_without_a_request() -> None:
    client = make_client(flags={"beta": True})
    client.halt_reason = HaltReason.QUARANTINED
    provider = NexusProvider(client)
    result = provider.resolve_boolean_details("beta", False, evaluation_context=_ctx())
    assert (result.value, result.reason) == (True, Reason.STALE)
    client.evaluate_ab.assert_not_called()


def test_a_flag_set_that_emptied_between_reads_is_static_not_targeted() -> None:
    client = make_client(flags={"beta": True})
    client.get_all_flags.side_effect = dict
    provider = NexusProvider(client)
    result = provider.resolve_boolean_details("beta", False, evaluation_context=_ctx())
    assert result.reason == Reason.STATIC
    client.evaluate_ab.assert_not_called()


# ── Numbers ──────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("raw", [10**400, float("nan"), float("inf"), 2**53 + 1, -(2**53) - 1])
def test_a_float_that_cannot_be_represented_is_a_type_mismatch(raw: object) -> None:
    provider = NexusProvider(make_client(configs={"n": raw}))
    result = provider.resolve_float_details("n", 1.5)
    assert result.error_code == ErrorCode.TYPE_MISMATCH
    assert result.value == 1.5


def test_a_float_at_the_exact_integer_bound_resolves() -> None:
    provider = NexusProvider(make_client(configs={"n": 2**53}))
    assert provider.resolve_float_details("n", 0.0).value == float(2**53)


# ── Async ────────────────────────────────────────────────────────────────────


async def test_a_targeted_async_evaluation_runs_off_the_event_loop() -> None:
    loop_thread = threading.get_ident()
    seen: list[int] = []
    client = make_client(flags={"beta": False})

    def record(keys, user_id, attributes):  # type: ignore[no-untyped-def]
        seen.append(threading.get_ident())
        return {k: True for k in keys}

    client.evaluate_ab.side_effect = record
    provider = NexusProvider(client)
    result = await provider.resolve_boolean_details_async("beta", False, evaluation_context=_ctx())
    assert result.value is True
    assert seen
    assert seen[0] != loop_thread
    await asyncio.sleep(0)


async def test_an_untargeted_async_evaluation_stays_inline() -> None:
    client = make_client(flags={"beta": True})
    provider = NexusProvider(client)
    result = await provider.resolve_boolean_details_async("beta", False)
    assert (result.value, result.reason) == (True, Reason.STATIC)


def test_a_large_integer_survives_integer_and_object_resolution() -> None:
    big = 9007199254740993
    provider = NexusProvider(make_client(configs={"n": big, "o": {"n": big, "list": [big]}}))
    assert provider.resolve_integer_details("n", 0).value == big
    assert provider.resolve_object_details("o", {}).value == {"n": big, "list": [big]}
