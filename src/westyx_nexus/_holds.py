"""Why background work has stopped, and until when - one model for every endpoint."""

from __future__ import annotations

import random
import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum

from . import _clock
from .errors import (
    NexusBillingError,
    NexusEnvironmentDisabledError,
    NexusError,
    NexusNotFoundError,
    NexusQuarantinedError,
    NexusRateLimitedError,
    NexusServiceLockedError,
    NexusSessionExpiredError,
    NexusTenantDeletedError,
    NexusUnauthorizedError,
)


class HaltReason(StrEnum):
    """Why the client has stopped background work, as ``client.halt_reason`` reports it."""

    QUARANTINED = "quarantined"
    SERVICE_LOCKED = "service_locked"
    ENVIRONMENT_DISABLED = "environment_disabled"
    BILLING = "billing"
    UNAUTHORIZED = "unauthorized"
    NOT_FOUND = "not_found"
    TENANT_DELETED = "tenant_deleted"


HOLD_S = 300.0
_RATE_LIMIT_DEFAULT_S = 30.0
_BACKOFF_FIRST_S = 1.0
_BACKOFF_MAX_S = 300.0
_MIN_QUARANTINE_S = 5.0
_CAUSE_DEPTH = 4
_OUTRANKING = frozenset({HaltReason.QUARANTINED, HaltReason.SERVICE_LOCKED, HaltReason.TENANT_DELETED})
# On a secret delete a 404 means the key or version is absent, not that the service is gone.
_NOT_FOUND_SCOPES = frozenset({"sync", "stream", "evaluate_ab", "token-exchange"})
WRITE_SCOPES = frozenset({"set_secret", "delete_secret", "delete_secret_version"})

_SIMPLE_HOLDS: tuple[tuple[type[NexusError], HaltReason], ...] = (
    (NexusTenantDeletedError, HaltReason.TENANT_DELETED),
    (NexusEnvironmentDisabledError, HaltReason.ENVIRONMENT_DISABLED),
    (NexusBillingError, HaltReason.BILLING),
    (NexusUnauthorizedError, HaltReason.UNAUTHORIZED),
    (NexusSessionExpiredError, HaltReason.UNAUTHORIZED),
)

_jitter = random.SystemRandom()


def equal_jitter(delay: float) -> float:
    """``delay`` scaled into [0.5, 1.0] x itself: spreads clients, never a 0 ms retry."""
    return delay * _jitter.uniform(0.5, 1.0)


@dataclass(frozen=True, slots=True)
class _Hold:
    reason: HaltReason
    until: float
    #: What an explicit call raises during this hold; ``None`` lets explicit calls through.
    refusal: Callable[[], NexusError] | None = None


def _quarantine_hold(err: NexusQuarantinedError) -> _Hold:
    remaining = (err.expires_at - datetime.now(UTC)).total_seconds()
    until = _clock.monotonic() + max(remaining, _MIN_QUARANTINE_S)
    return _Hold(HaltReason.QUARANTINED, until, lambda: NexusQuarantinedError(err.reason, err.expires_at))


def _hold_for(err: BaseException, scope: str) -> _Hold | None:
    if isinstance(err, NexusQuarantinedError):
        return _quarantine_hold(err)
    until = _clock.monotonic() + HOLD_S
    if isinstance(err, NexusServiceLockedError):
        op = err.operation
        return _Hold(HaltReason.SERVICE_LOCKED, until, lambda: NexusServiceLockedError(op))
    for kind, reason in _SIMPLE_HOLDS:
        if isinstance(err, kind):
            return _Hold(reason, until)
    if isinstance(err, NexusNotFoundError) and scope in _NOT_FOUND_SCOPES:
        return _Hold(HaltReason.NOT_FOUND, until)
    return None


def holds_for(err: BaseException, scope: str) -> bool:
    """Whether ``err`` (as raised from ``scope``) arms a background hold."""
    return _hold_for(err, scope) is not None


def _causes(err: BaseException) -> list[BaseException]:
    chain: list[BaseException] = []
    current: BaseException | None = err
    while current is not None and len(chain) < _CAUSE_DEPTH:
        chain.append(current)
        current = current.__cause__
    return chain


def _outlasts(new: _Hold, current: _Hold | None) -> bool:
    if current is None or _clock.monotonic() >= current.until:
        return True
    if (new.reason in _OUTRANKING) != (current.reason in _OUTRANKING):
        return new.reason in _OUTRANKING
    return new.until >= current.until


class Holds:
    """Every refusal's background hold behind one lock, on the monotonic clock."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._hold: _Hold | None = None
        self._backoff_until = 0.0
        self._backoff_s = 0.0
        self._failing = False

    def reset_after_fork(self) -> None:
        self._lock = threading.Lock()

    def record(self, err: BaseException, scope: str) -> HaltReason | None:
        """Apply the hold ``err`` (or an error it wraps) carries; return the reason when a new hold began."""
        for candidate in _causes(err):
            if isinstance(candidate, NexusRateLimitedError):
                if scope not in WRITE_SCOPES:
                    self._back_off(candidate.retry_after or _RATE_LIMIT_DEFAULT_S)
                return None
            hold = _hold_for(candidate, scope)
            if hold is not None:
                return self._install(hold)
        return None

    def _install(self, hold: _Hold) -> HaltReason | None:
        with self._lock:
            if not _outlasts(hold, self._hold):
                return None
            began = self._hold is None or self._hold.reason != hold.reason
            self._hold = hold
            return hold.reason if began else None

    def _back_off(self, seconds: float) -> None:
        with self._lock:
            self._backoff_until = max(self._backoff_until, _clock.monotonic() + seconds)

    def failure(self) -> None:
        """A 5xx or transport failure of background work: back off exponentially with jitter."""
        with self._lock:
            self._failing = True
            self._backoff_s = min(max(self._backoff_s * 2, _BACKOFF_FIRST_S), _BACKOFF_MAX_S)
            self._backoff_until = max(self._backoff_until, _clock.monotonic() + equal_jitter(self._backoff_s))

    def clear(self) -> bool:
        """A successful sync: drop every hold and backoff; True when one was running."""
        with self._lock:
            held = self._hold is not None or self._failing
            self._hold = None
            self._backoff_until = 0.0
            self._backoff_s = 0.0
            self._failing = False
            return held

    def wait_s(self) -> float:
        """Seconds until background work may run again (0 when it may run now)."""
        with self._lock:
            until = max(self._backoff_until, self._hold.until if self._hold else 0.0)
        return max(0.0, until - _clock.monotonic())

    def background_allowed(self) -> bool:
        return self.wait_s() <= 0.0

    def refuse_explicit(self) -> NexusError | None:
        """During a quarantine or a lockdown an explicit call is refused without a request."""
        with self._lock:
            hold = self._hold
        if hold is None or hold.refusal is None or _clock.monotonic() >= hold.until:
            return None
        return hold.refusal()

    @property
    def reason(self) -> HaltReason | None:
        hold = self._hold
        return hold.reason if hold is not None else None

    @property
    def degraded(self) -> bool:
        return self._hold is not None or self._failing
