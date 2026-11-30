"""Stream observer Protocol - opt-in structured callbacks for SSE lifecycle.

The observer is the canonical source of SSE state for ops dashboards,
custom telemetry, and load-test tooling. It is independent of
:class:`~westyx_nexus.NexusLogger`: the logger carries human-readable text,
the observer carries structured metrics. A consumer can set both, neither,
or just one.

The observer is **opt-in**. When :attr:`NexusConfig.stream_observer` is
``None`` the SDK uses :data:`NOOP_STREAM_OBSERVER` at zero overhead.

# Contract

The SDK calls observer methods synchronously from its own thread / asyncio
task. They MUST return promptly - the SDK does not protect against blocking
observers. If your observer needs to do anything substantial, copy the
argument and dispatch the work to your own thread / task before returning.
"""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING, Protocol, runtime_checkable

if TYPE_CHECKING:
    from .logger import NexusLogger


@runtime_checkable
class StreamObserver(Protocol):
    """Structural interface for stream observers.

    Any object with the matching method signatures qualifies - explicit
    inheritance is not required. Methods are looked up via ``getattr``;
    consumers may omit any method they don't care about (the SDK handles
    the missing-attribute case gracefully).
    """

    def on_connected(self) -> None: ...
    def on_disconnected(self, cause: BaseException | None) -> None: ...
    def on_event(self, name: str) -> None: ...
    def on_reconnect_attempt(self, attempt: int) -> None: ...
    def on_fallback(self, reason: str) -> None: ...
    def on_quarantined(self, reason: str, expires_at: datetime) -> None: ...


class _NoopStreamObserver:
    """No-op observer used when ``NexusConfig.stream_observer`` is ``None``."""

    def on_connected(self) -> None: ...

    def on_disconnected(self, cause: BaseException | None) -> None: ...

    def on_event(self, name: str) -> None: ...

    def on_reconnect_attempt(self, attempt: int) -> None: ...

    def on_fallback(self, reason: str) -> None: ...

    def on_quarantined(self, reason: str, expires_at: datetime) -> None: ...


NOOP_STREAM_OBSERVER: StreamObserver = _NoopStreamObserver()

# Reason values passed to ``on_fallback``.
FALLBACK_REASON_MAX_ERRORS = "max-errors"
FALLBACK_REASON_RATE_LIMITED = "rate-limited"
#: The project switched the environment off; the stream retries on the cooldown schedule.
FALLBACK_REASON_ENVIRONMENT_DISABLED = "environment-disabled"
FALLBACK_REASON_SERVICE_LOCKED = "service-locked"


def _safe_call(
    observer: object,
    method: str,
    *args: object,
    logger: NexusLogger | None = None,
) -> None:
    """Call ``observer.method(*args)`` if the attribute exists, absorbing any
    fault so a consumer's observer cannot break the SDK.

    A missing attribute is not an error: the observer protocol is partial by
    design, and a consumer may implement only the hooks they care about.

    An observer that *raises*, however, is reported. The OpenTelemetry
    error-handling specification is the relevant precedent for SDK callback
    handling and states both halves: "API methods that accept external
    callbacks MUST handle all errors", and "whenever the library suppresses an
    error that would otherwise have been exposed to the user, the library
    SHOULD log the error using language-specific conventions". Absorbing the
    fault silently satisfies the first and fails the second - a consumer whose
    callback throws on every event sees no evidence of it anywhere.
    """
    fn = getattr(observer, method, None)
    if fn is None:
        return
    try:
        fn(*args)
    except Exception as ex:  # noqa: BLE001 - an observer fault must not break the SDK
        if logger is not None:
            logger.error(f"nexus: stream observer {method}() raised - ignoring", ex)
