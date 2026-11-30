"""Configuration container for the Westyx Nexus Python SDK."""

from __future__ import annotations

import os
from dataclasses import dataclass, field

from .logger import NexusLogger
from .observer import StreamObserver
from .wif import WIFConfig

SERVICE_ENDPOINT_ENV = "WESTYX_SERVICE_ENDPOINT"
"""Read for the endpoint when :attr:`NexusConfig.base_url` is empty; ``westyx dev run`` sets it."""


def service_endpoint_from_env() -> str:
    """Return the trimmed ``WESTYX_SERVICE_ENDPOINT``, or ``""`` when it is unset or blank."""
    return os.environ.get(SERVICE_ENDPOINT_ENV, "").strip()


@dataclass(frozen=True, slots=True)
class NexusConfig:
    """Holds every value needed to construct a :class:`~westyx_nexus.NexusClient`.

    Use either the constructor or the convenience builder pattern:

    .. code-block:: python

        config = NexusConfig(
            base_url="https://blue-ocean-a5rx7.westyx.dev",
            api_key="wxs_...",
        )

    Either ``api_key`` or ``wif`` (with ``enabled=True``) must be provided.
    ``base_url`` may be omitted when ``WESTYX_SERVICE_ENDPOINT`` is set.
    When both are set, ``wif`` takes precedence and the SDK uses
    ``Authorization: Bearer`` instead of ``X-Nexus-API-Key`` on calls.
    """

    #: Full service endpoint URL, e.g. ``https://<slug>.westyx.dev``. When
    #: ``None`` or empty, ``create()`` reads ``WESTYX_SERVICE_ENDPOINT``.
    base_url: str | None = None

    #: Service-specific API key (``wxs_…`` or ``wxp_…``). Optional
    #: when :attr:`wif` is enabled. Excluded from ``__repr__``: a traceback
    #: rendered with frame locals (Sentry, Flask's debug page, Django's
    #: technical 500) calls ``repr()`` on every local.
    api_key: str = field(default="", repr=False)

    #: Local cache TTL in seconds. Defaults to 60 when ``None``. Zero or
    #: negative raises ``ValueError`` at ``create()``, naming the option.
    ttl_seconds: float | None = None

    #: Optional logger. ``None`` logs through the stdlib ``westyx_nexus`` logger,
    #: which is silent until the application configures logging.
    logger: NexusLogger | None = None

    #: Optional fixed HTTP timeout in seconds. Defaults to 10. The SSE stream
    #: applies this to connect, write and pool acquisition; its read deadline
    #: is :attr:`stream_idle_timeout`.
    timeout_seconds: float = 10.0

    #: SSE liveness deadline in seconds: the longest silence (no events, no
    #: keepalives) before the connection is declared dead and reconnected.
    #: Every received line resets it. Defaults to 90 when ``None`` - two
    #: missed 30 s server keepalives.
    stream_idle_timeout: float | None = None

    #: Whether to start the SSE live-update stream automatically. Defaults to ``True``.
    stream: bool = True

    #: Optional Workload Identity Federation configuration. When set with
    #: ``enabled=True``, the SDK exchanges an OIDC token for a Nexus session
    #: JWT and uses bearer auth on subsequent calls.
    wif: WIFConfig | None = None

    #: Optional structured-callback observer for SSE lifecycle events.
    #: When ``None`` the SDK uses an internal no-op observer at zero overhead.
    stream_observer: StreamObserver | None = None

    #: Schedule for reconnecting the SSE stream after falling back to TTL polling.
    #: Unit: minutes.
    #: - ``None`` (default): ``[5, 10, 20, 40, 60]`` minutes (exponential)
    #: - ``int`` e.g. ``10``: fixed 10-minute interval
    #: - ``list[int]`` e.g. ``[1, 2, 5]``: custom schedule; stays at last value
    sse_reconnect_cooldown: int | list[int] | None = None

    #: Log, as a warning, each resource the server reports it did not deliver -
    #: once, when it first appears. :attr:`NexusClient.sync_errors` lists them either way.
    log_sync_errors: bool = True
