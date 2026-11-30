"""Westyx Nexus provider for the OpenFeature Python SDK.

Wraps an already-initialized :class:`~westyx_nexus.NexusClient`. Config and
non-boolean lookups are served from the client's in-memory cache and perform no
I/O.

**Boolean evaluations honour the evaluation context.** With a targeting key the
flag is resolved through the AB Testing add-on, so its rollout percentage and
cohort rules apply to that identity; one request serves every flag the snapshot
knows for that identity and the results are memoised. Without a targeting key the
snapshot value is returned exactly as before, so a consumer that passes no
identity is unaffected.
"""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import logging
import math
from collections.abc import Callable, Mapping, Sequence
from typing import TypeVar, cast

from openfeature.evaluation_context import EvaluationContext
from openfeature.event import ProviderEventDetails
from openfeature.exception import ErrorCode
from openfeature.flag_evaluation import FlagResolutionDetails, FlagValueType, Reason
from openfeature.provider import AbstractProvider, Metadata

from westyx_nexus import AsyncNexusClient, NexusClient
from westyx_nexus.errors import NexusAbAddonNotAvailableError, NexusError

from .targeting import NexusProviderOptions, TargetingMemo, identity

#: The endpoint accepts at most 200 keys per request.
_MAX_KEYS_PER_REQUEST = 200
T = TypeVar("T")
#: A float holds every integer up to 2^53 exactly; beyond it a resolution would be a different number.
_FLOAT_EXACT_INT = 2**53
#: No flags to evaluate: the snapshot answers, statically.
_NO_FLAGS: dict[str, bool] = {}


class NexusProvider(AbstractProvider):
    """OpenFeature :class:`~openfeature.provider.AbstractProvider` backed by a
    :class:`~westyx_nexus.NexusClient`.

    The client must already be initialized (``NexusClient.__init__`` returned
    without error) before passing it here. The provider does not own or close
    the client.
    """

    def __init__(
        self,
        client: NexusClient | AsyncNexusClient,
        options: NexusProviderOptions | None = None,
        logger: logging.Logger | None = None,
    ) -> None:
        super().__init__()
        self._client = client
        self._is_async = isinstance(client, AsyncNexusClient) or inspect.iscoroutinefunction(
            getattr(client, "evaluate_ab", None)
        )
        self._options = options or NexusProviderOptions()
        self._memo = TargetingMemo(self._options)
        self._async_inflight: dict[str, asyncio.Event] = {}
        self._warned_sync_on_async = False
        # A dropped context attribute and a failed targeted request are both
        # worth saying out loud, and neither is an evaluation error - so they go
        # to a logger rather than into the resolution.
        self._log = logger or logging.getLogger("nexus_openfeature")
        self._unsubscribe: Callable[[], None] | None = None

    # ── Lifecycle ─────────────────────────────────────────────────────────────

    def initialize(self, evaluation_context: EvaluationContext) -> None:
        """Follow the client's snapshot: a change drops the memo and emits ``PROVIDER_CONFIGURATION_CHANGED``."""
        if self._unsubscribe is None:
            self._unsubscribe = self._client.on_change(self._on_change)

    def shutdown(self) -> None:
        unsubscribe, self._unsubscribe = self._unsubscribe, None
        if unsubscribe is not None:
            unsubscribe()

    def _on_change(self) -> None:
        self._memo.invalidate()
        self.emit_provider_configuration_changed(ProviderEventDetails())

    # ── Metadata ──────────────────────────────────────────────────────────────

    def get_metadata(self) -> Metadata:
        return Metadata(name="Nexus")

    # ── Boolean ───────────────────────────────────────────────────────────────

    def resolve_boolean_details(
        self,
        flag_key: str,
        default_value: bool,
        evaluation_context: EvaluationContext | None = None,
    ) -> FlagResolutionDetails[bool]:
        snapshot = self._client.find_flag(flag_key)
        if snapshot is None:
            # Absent, not off. Sending an unknown key to evaluate-ab would come
            # back false - the endpoint answers false for a key it does not
            # know - which would override a caller's `true` default while
            # reporting a successful targeted evaluation.
            return _not_found(flag_key, default_value)

        targeting_key = self._targeting_key(evaluation_context)
        if targeting_key is None:
            return self._static(snapshot)

        attributes = self._attributes(evaluation_context)
        key = identity(targeting_key, attributes)
        memoised = self._memo.get(key, flag_key)
        if memoised is not None:
            return FlagResolutionDetails(
                value=memoised,
                reason=Reason.CACHED,
                variant=str(memoised).lower(),
            )

        if self._memo.addon_suppressed():
            # For a project without the add-on the snapshot IS authoritative, so
            # this is a normal static resolution rather than a degraded one.
            return self._static(snapshot)
        if self._client.halt_reason is not None:
            # The client is holding (quarantine, lockdown, switched-off environment, ...):
            # a request cannot succeed until the hold ends.
            return self._stale(snapshot)

        if self._is_async:
            if not self._warned_sync_on_async:
                self._warned_sync_on_async = True
                self._log.warning(
                    "nexus: targeted evaluation requires resolve_boolean_details_async() "
                    "when using AsyncNexusClient; serving snapshot"
                )
            return self._stale(snapshot)

        results = self._evaluate_targeted(key, targeting_key, attributes)
        return self._finish_targeted_boolean(flag_key, snapshot, results)

    async def resolve_boolean_details_async(
        self,
        flag_key: str,
        default_value: bool,
        evaluation_context: EvaluationContext | None = None,
    ) -> FlagResolutionDetails[bool]:
        """Resolve a boolean flag asynchronously, awaiting AsyncNexusClient natively when backed by one."""
        if not self._is_async:
            if self._needs_network(flag_key, evaluation_context):
                return await asyncio.to_thread(
                    self.resolve_boolean_details, flag_key, default_value, evaluation_context
                )
            return self.resolve_boolean_details(flag_key, default_value, evaluation_context)

        snapshot = self._client.find_flag(flag_key)
        if snapshot is None:
            return _not_found(flag_key, default_value)

        targeting_key = self._targeting_key(evaluation_context)
        if targeting_key is None:
            return self._static(snapshot)

        attributes = self._attributes(evaluation_context)
        key = identity(targeting_key, attributes)
        memoised = self._memo.get(key, flag_key)
        if memoised is not None:
            return FlagResolutionDetails(
                value=memoised,
                reason=Reason.CACHED,
                variant=str(memoised).lower(),
            )

        if self._memo.addon_suppressed():
            return self._static(snapshot)
        if self._client.halt_reason is not None:
            return self._stale(snapshot)

        results = await self._evaluate_targeted_async(key, targeting_key, attributes)
        return self._finish_targeted_boolean(flag_key, snapshot, results)

    def _finish_targeted_boolean(
        self,
        flag_key: str,
        snapshot: bool,
        results: dict[str, bool] | None,
    ) -> FlagResolutionDetails[bool]:
        if results is _NO_FLAGS:
            return self._static(snapshot)
        if results is None:
            if self._memo.addon_suppressed():
                return self._static(snapshot)
            return self._stale(snapshot)

        value = results.get(flag_key, snapshot)
        return FlagResolutionDetails(
            value=value,
            reason=Reason.TARGETING_MATCH,
            variant=str(value).lower(),
        )

    def _needs_network(self, flag_key: str, context: EvaluationContext | None) -> bool:
        targeting_key = self._targeting_key(context)
        if targeting_key is None or self._memo.addon_suppressed() or self._client.halt_reason is not None:
            return False
        return self._memo.get(identity(targeting_key, self._attributes(context)), flag_key) is None

    @staticmethod
    def _stale(value: bool) -> FlagResolutionDetails[bool]:
        return FlagResolutionDetails(value=value, reason=Reason.STALE, variant=str(value).lower())

    @staticmethod
    def _static(value: bool) -> FlagResolutionDetails[bool]:
        return FlagResolutionDetails(
            value=value,
            reason=Reason.STATIC,
            variant=str(value).lower(),
        )

    @staticmethod
    def _targeting_key(context: EvaluationContext | None) -> str | None:
        if context is None:
            return None
        key = context.targeting_key
        return key or None

    def _attributes(self, context: EvaluationContext | None) -> dict[str, str]:
        """Cohort attributes from the context, string values only.

        A non-string attribute is dropped and named in the log rather than
        stringified: no conversion is lossless, and a coerced value that matches
        no rule is harder to diagnose than an absent one.
        """
        if context is None or not context.attributes:
            return {}
        attributes: dict[str, str] = {}
        for name in sorted(context.attributes):
            value = context.attributes[name]
            # targetingKey travels in its own request field; the OpenFeature
            # context also exposes it as an attribute in some SDK versions, and
            # sending it twice would make it look like a cohort attribute.
            if name == "targetingKey":
                continue
            if isinstance(value, str):
                attributes[name] = value
            else:
                self._log.debug(
                    "nexus: evaluation context attribute %r is a %s, not a str - "
                    "dropped, because cohort rules compare attributes as strings",
                    name,
                    type(value).__name__,
                )
        return attributes

    def _evaluate_targeted(
        self,
        key: str,
        targeting_key: str,
        attributes: dict[str, str],
    ) -> dict[str, bool] | None:
        """Resolve every known flag for one identity, coalescing concurrent misses.

        Returns ``None`` when the request failed, which the caller answers with
        a STALE snapshot value, and :data:`_NO_FLAGS` when there is nothing to ask.
        """
        inflight = self._memo.begin_fetch(key)
        if inflight is not None:
            # Someone else is already asking for this identity. Wait for their
            # answer instead of making the same request again.
            inflight.wait(timeout=self._options.targeting_ttl)
            return self._memo.get_all(key)

        generation = self._memo.generation()
        try:
            keys = sorted(self._client.get_all_flags())
            if not keys:
                return _NO_FLAGS
            results: dict[str, bool] = {}
            for start in range(0, len(keys), _MAX_KEYS_PER_REQUEST):
                chunk = keys[start : start + _MAX_KEYS_PER_REQUEST]
                sync_client = cast(NexusClient, self._client)
                results.update(sync_client.evaluate_ab(chunk, targeting_key, attributes))
            self._memo.clear_suppression()
            # Not stored when the snapshot changed while the request was in flight.
            self._memo.put(key, results, generation)
            return results
        except NexusAbAddonNotAvailableError:
            self._memo.suppress_addon()
            return None
        except NexusError as ex:
            self._log.debug("nexus: targeted evaluation failed, serving the snapshot: %s", ex)
            return None
        finally:
            self._memo.end_fetch(key)

    async def _evaluate_targeted_async(
        self,
        key: str,
        targeting_key: str,
        attributes: dict[str, str],
    ) -> dict[str, bool] | None:
        """Async equivalent of :meth:`_evaluate_targeted` for :class:`AsyncNexusClient`."""
        existing = self._async_inflight.get(key)
        if existing is not None:
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(existing.wait(), timeout=self._options.targeting_ttl)
            return self._memo.get_all(key)

        inflight = asyncio.Event()
        self._async_inflight[key] = inflight
        generation = self._memo.generation()
        try:
            keys = sorted(self._client.get_all_flags())
            if not keys:
                return _NO_FLAGS
            results: dict[str, bool] = {}
            async_client = cast(AsyncNexusClient, self._client)
            for start in range(0, len(keys), _MAX_KEYS_PER_REQUEST):
                chunk = keys[start : start + _MAX_KEYS_PER_REQUEST]
                results.update(await async_client.evaluate_ab(chunk, targeting_key, attributes))
            self._memo.clear_suppression()
            self._memo.put(key, results, generation)
            return results
        except NexusAbAddonNotAvailableError:
            self._memo.suppress_addon()
            return None
        except NexusError as ex:
            self._log.debug("nexus: targeted evaluation failed, serving the snapshot: %s", ex)
            return None
        finally:
            self._async_inflight.pop(key, None)
            inflight.set()

    # ── String ────────────────────────────────────────────────────────────────

    def resolve_string_details(
        self,
        flag_key: str,
        default_value: str,
        evaluation_context: EvaluationContext | None = None,
    ) -> FlagResolutionDetails[str]:
        raw = self._client.get_config(flag_key)
        if raw is None:
            return _not_found(flag_key, default_value)
        if not isinstance(raw, str):
            return _type_mismatch(flag_key, default_value, "is not a string")
        return FlagResolutionDetails(value=raw, reason=Reason.STATIC, variant=raw)

    # ── Integer ───────────────────────────────────────────────────────────────

    def resolve_integer_details(
        self,
        flag_key: str,
        default_value: int,
        evaluation_context: EvaluationContext | None = None,
    ) -> FlagResolutionDetails[int]:
        raw = self._client.get_config(flag_key)
        if raw is None:
            return _not_found(flag_key, default_value)
        # No string coercion: int("7") is 7, so converting would answer STATIC
        # with a confident wrong type where the specification wants
        # TYPE_MISMATCH. bool is excluded explicitly because it is a subclass of
        # int, so int(True) would otherwise resolve as 1. JSON has a single
        # number type, so an integral float (5.0) IS an integer value and is
        # accepted; 5.5 is not.
        if isinstance(raw, bool):
            num: int | None = None
        elif isinstance(raw, int):
            num = raw
        elif isinstance(raw, float) and raw.is_integer():
            num = int(raw)
        else:
            num = None

        if num is None:
            return _type_mismatch(flag_key, default_value, "is not an integer")
        return FlagResolutionDetails(
            value=num,
            reason=Reason.STATIC,
            variant=str(num),
        )

    # ── Float ─────────────────────────────────────────────────────────────────

    def resolve_float_details(
        self,
        flag_key: str,
        default_value: float,
        evaluation_context: EvaluationContext | None = None,
    ) -> FlagResolutionDetails[float]:
        raw = self._client.get_config(flag_key)
        if raw is None:
            return _not_found(flag_key, default_value)
        # A JSON integer is a legitimate float value, so int is accepted and
        # converted; a bool or a numeric string is not, because float(True) is
        # 1.0 and float("7") is 7.0 - both confident wrong answers where the
        # specification wants TYPE_MISMATCH.
        num = _as_float(raw)
        if num is None:
            return _type_mismatch(flag_key, default_value, "is not a number a float can hold exactly")
        return FlagResolutionDetails(
            value=num,
            reason=Reason.STATIC,
            variant=str(num),
        )

    # ── Object ────────────────────────────────────────────────────────────────

    def resolve_object_details(
        self,
        flag_key: str,
        default_value: Sequence[FlagValueType] | Mapping[str, FlagValueType],
        evaluation_context: EvaluationContext | None = None,
    ) -> FlagResolutionDetails[Sequence[FlagValueType] | Mapping[str, FlagValueType]]:
        raw = self._client.get_config(flag_key)
        if raw is None:
            return _not_found(flag_key, default_value)
        if not isinstance(raw, (dict, list)):
            return _type_mismatch(flag_key, default_value, "is not an object")
        return FlagResolutionDetails(value=raw, reason=Reason.STATIC)


def _as_float(raw: object) -> float | None:
    """``raw`` as a float, or ``None`` when it is not a finite number a float holds exactly."""
    if isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        return float(raw) if -_FLOAT_EXACT_INT <= raw <= _FLOAT_EXACT_INT else None
    if isinstance(raw, float):
        return raw if math.isfinite(raw) else None
    return None


def _not_found(flag_key: str, default_value: T) -> FlagResolutionDetails[T]:
    return FlagResolutionDetails(
        value=default_value,
        reason=Reason.DEFAULT,
        error_code=ErrorCode.FLAG_NOT_FOUND,
        error_message=f"Flag '{flag_key}' not found",
    )


def _type_mismatch(flag_key: str, default_value: T, what: str) -> FlagResolutionDetails[T]:
    return FlagResolutionDetails(
        value=default_value,
        reason=Reason.ERROR,
        error_code=ErrorCode.TYPE_MISMATCH,
        error_message=f"Config '{flag_key}' {what}",
    )
