"""Per-user targeting for the Nexus OpenFeature provider.

A boolean evaluation carrying a targeting key is resolved by the AB Testing
add-on, which means a network call - while
``AbstractProvider.resolve_boolean_details`` is synchronous and is called on
every evaluation. The memo here is what makes that affordable: one
``evaluate-ab`` request serves every flag the snapshot knows for one identity,
and the results are reused for a short TTL.

An identity is the targeting key *and* the attributes sent with it, so a
changed role or plan is never answered from another context's results.
"""

from __future__ import annotations

import hashlib
import math
import threading
from collections import OrderedDict
from collections.abc import Mapping
from dataclasses import dataclass

from westyx_nexus import _clock


class NexusProviderOptionsError(ValueError):
    """An option value that cannot work, named at construction."""


def _seconds(name: str, value: object, *, allow_zero: bool) -> None:
    if isinstance(value, bool) or not isinstance(value, int | float) or not math.isfinite(value):
        raise NexusProviderOptionsError(f"{name} must be a finite number of seconds, got {value!r}")
    if value < 0 or (value == 0 and not allow_zero):
        bound = "must not be negative" if allow_zero else "must be greater than 0"
        raise NexusProviderOptionsError(
            f"{name} {bound}, got {value!r}"
            + ("" if allow_zero else ": a non-positive TTL would make every evaluation call the network")
        )


@dataclass(frozen=True)
class NexusProviderOptions:
    """Tunables for :class:`~nexus_openfeature.NexusProvider`.

    Every value is validated on construction rather than at first use: a
    ``targeting_ttl`` of 0 accepted quietly would turn every evaluation into a
    network call, which is exactly the failure the memo exists to prevent.
    """

    #: How long one identity's results stay usable.
    targeting_ttl: float = 30.0
    #: Upper bound on memoised identities; the least recently used is evicted.
    max_targeting_keys: int = 10_000
    #: How long to stop calling the endpoint after a 403 (add-on not active).
    addon_suppression: float = 300.0

    def __post_init__(self) -> None:
        _seconds("targeting_ttl", self.targeting_ttl, allow_zero=False)
        _seconds("addon_suppression", self.addon_suppression, allow_zero=True)
        keys = self.max_targeting_keys
        if isinstance(keys, bool) or not isinstance(keys, int) or keys <= 0:
            raise NexusProviderOptionsError(f"max_targeting_keys must be an int greater than 0, got {keys!r}")


def identity(targeting_key: str, attributes: Mapping[str, str]) -> str:
    """The memo key: the targeting key plus a digest of the attributes (length-prefixed, sorted)."""
    digest = hashlib.sha256()
    for name in sorted(attributes):
        for part in (name, attributes[name]):
            encoded = part.encode("utf-8")
            digest.update(len(encoded).to_bytes(8, "big"))
            digest.update(encoded)
    return f"{len(targeting_key)}:{targeting_key}:{digest.hexdigest()}"


@dataclass
class _Entry:
    results: dict[str, bool]
    expires_at: float


class TargetingMemo:
    """Per-identity result cache with in-flight coalescing.

    Concurrent evaluations for one identity - the normal shape when a request
    handler resolves several flags - collapse into a single ``evaluate-ab``
    request: the first caller fetches while the others wait on the same event
    and then read what it stored. A snapshot change bumps the generation, so an
    answer fetched before it is never stored.
    """

    def __init__(self, options: NexusProviderOptions) -> None:
        self._options = options
        self._lock = threading.Lock()
        self._entries: OrderedDict[str, _Entry] = OrderedDict()
        self._inflight: dict[str, threading.Event] = {}
        self._generation = 0
        self._suppressed_until = 0.0

    # ── Add-on suppression ───────────────────────────────────────────────────

    def addon_suppressed(self) -> bool:
        """True while a 403 is still being honoured."""
        with self._lock:
            return _clock.monotonic() < self._suppressed_until

    def suppress_addon(self) -> None:
        """Stop calling the endpoint for ``addon_suppression`` seconds.

        A throttle, not a latch: it expires on its own and any success clears
        it, so buying the add-on takes effect without restarting anything.
        """
        with self._lock:
            self._suppressed_until = _clock.monotonic() + self._options.addon_suppression

    def clear_suppression(self) -> None:
        with self._lock:
            self._suppressed_until = 0.0

    # ── Reads and writes ─────────────────────────────────────────────────────

    def get(self, key: str, flag_key: str) -> bool | None:
        """Return a live memoised result, or ``None`` on a miss."""
        results = self.get_all(key)
        return results.get(flag_key) if results is not None else None

    def get_all(self, key: str) -> dict[str, bool] | None:
        """Return one identity's whole live result set, or ``None`` on a miss."""
        with self._lock:
            entry = self._entries.get(key)
            if entry is None or entry.expires_at <= _clock.monotonic():
                return None
            self._entries.move_to_end(key)
            return dict(entry.results)

    def generation(self) -> int:
        with self._lock:
            return self._generation

    def put(self, key: str, results: dict[str, bool], generation: int | None = None) -> None:
        """Store ``results`` unless the snapshot changed since ``generation`` was read. O(1)."""
        with self._lock:
            if generation is not None and generation != self._generation:
                return
            self._entries[key] = _Entry(
                results=dict(results), expires_at=_clock.monotonic() + self._options.targeting_ttl
            )
            self._entries.move_to_end(key)
            while len(self._entries) > self._options.max_targeting_keys:
                self._entries.popitem(last=False)

    def invalidate(self) -> None:
        """The snapshot changed: drop every answer and refuse any fetched before now."""
        with self._lock:
            self._generation += 1
            self._entries.clear()

    # ── Coalescing ───────────────────────────────────────────────────────────

    def begin_fetch(self, key: str) -> threading.Event | None:
        """Claim the fetch for ``key``.

        Returns ``None`` when this caller owns the fetch and must call
        :meth:`end_fetch` when done. Returns the in-flight event when another
        caller is already fetching, which the caller should wait on before
        reading the memo again.
        """
        with self._lock:
            existing = self._inflight.get(key)
            if existing is not None:
                return existing
            self._inflight[key] = threading.Event()
            return None

    def end_fetch(self, key: str) -> None:
        """Release the fetch claim and wake everyone waiting on it."""
        with self._lock:
            event = self._inflight.pop(key, None)
        if event is not None:
            event.set()
