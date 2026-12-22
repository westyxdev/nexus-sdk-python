"""Westyx Nexus - Python SDK.

Public API surface. Backend code can use :class:`NexusClient` for blocking
calls or :class:`AsyncNexusClient` for asyncio-based calls. Framework adapters
live in :mod:`westyx_nexus.django`, :mod:`westyx_nexus.fastapi`, and
:mod:`westyx_nexus.flask` and require the corresponding extras.

Both clients share the same in-memory cache shape, ETag/304 protocol, and
SSE live-update behaviour - only the I/O concurrency model differs.
"""

from __future__ import annotations

from ._holds import HaltReason
from ._snapshot import SyncError
from ._version import VERSION
from .async_client import AsyncNexusClient
from .client import NexusClient
from .config import (
    CA_CERT_ENV,
    CLOSED_NETWORK_ENV,
    DEFAULT_PROXY_PORT,
    PROXY_PORT_ENV,
    PROXY_URL_ENV,
    SERVICE_ENDPOINT_ENV,
    NexusConfig,
)
from .errors import (
    NexusAbAddonNotAvailableError,
    NexusApiError,
    NexusBillingError,
    NexusClosedError,
    NexusEnvironmentDisabledError,
    NexusError,
    NexusInitError,
    NexusNotFoundError,
    NexusPublicKeyError,
    NexusQuarantinedError,
    NexusRateLimitedError,
    NexusResponseMalformedError,
    NexusResponseTooLargeError,
    NexusSecretNotFoundError,
    NexusServiceKindMismatchError,
    NexusServiceLockedError,
    NexusSessionExpiredError,
    NexusTenantDeletedError,
    NexusUnauthorizedError,
    NexusWIFNotConfiguredError,
    NexusWIFTokenExchangeFailedError,
)
from .logger import LOG_STARTUP_ENV, LOGGER_NAME, NexusLogger, StdlibNexusLogger
from .observer import (
    FALLBACK_REASON_ENVIRONMENT_DISABLED,
    FALLBACK_REASON_MAX_ERRORS,
    FALLBACK_REASON_RATE_LIMITED,
    FALLBACK_REASON_SERVICE_LOCKED,
    NOOP_STREAM_OBSERVER,
    StreamObserver,
)
from .wif import (
    WIF_PROVIDER_AUTO,
    WIF_PROVIDER_AWS,
    WIF_PROVIDER_AWS_IAM,
    WIF_PROVIDER_AZURE,
    WIF_PROVIDER_DEVELOPER,
    WIF_PROVIDER_GCP,
    WIF_PROVIDER_KUBERNETES,
    ExchangeContext,
    ExchangePayloadResult,
    ExchangePayloadSource,
    ExchangeSource,
    TokenSource,
    TokenSourceResult,
    WIFConfig,
    WIFProvider,
    WIFProviderLike,
    WIFProviderLiteral,
)

__version__ = VERSION

__all__ = [
    "CA_CERT_ENV",
    "CLOSED_NETWORK_ENV",
    "DEFAULT_PROXY_PORT",
    "FALLBACK_REASON_ENVIRONMENT_DISABLED",
    "FALLBACK_REASON_MAX_ERRORS",
    "FALLBACK_REASON_RATE_LIMITED",
    "FALLBACK_REASON_SERVICE_LOCKED",
    "LOGGER_NAME",
    "LOG_STARTUP_ENV",
    "NOOP_STREAM_OBSERVER",
    "PROXY_PORT_ENV",
    "PROXY_URL_ENV",
    "SERVICE_ENDPOINT_ENV",
    "WIF_PROVIDER_AUTO",
    "WIF_PROVIDER_AWS",
    "WIF_PROVIDER_AWS_IAM",
    "WIF_PROVIDER_AZURE",
    "WIF_PROVIDER_DEVELOPER",
    "WIF_PROVIDER_GCP",
    "WIF_PROVIDER_KUBERNETES",
    "AsyncNexusClient",
    "ExchangeContext",
    "ExchangePayloadResult",
    "ExchangePayloadSource",
    "ExchangeSource",
    "HaltReason",
    "NexusAbAddonNotAvailableError",
    "NexusApiError",
    "NexusBillingError",
    "NexusClient",
    "NexusClosedError",
    "NexusConfig",
    "NexusEnvironmentDisabledError",
    "NexusError",
    "NexusInitError",
    "NexusLogger",
    "NexusNotFoundError",
    "NexusPublicKeyError",
    "NexusQuarantinedError",
    "NexusRateLimitedError",
    "NexusResponseMalformedError",
    "NexusResponseTooLargeError",
    "NexusSecretNotFoundError",
    "NexusServiceKindMismatchError",
    "NexusServiceLockedError",
    "NexusSessionExpiredError",
    "NexusTenantDeletedError",
    "NexusUnauthorizedError",
    "NexusWIFNotConfiguredError",
    "NexusWIFTokenExchangeFailedError",
    "StdlibNexusLogger",
    "StreamObserver",
    "SyncError",
    "TokenSource",
    "TokenSourceResult",
    "WIFConfig",
    "WIFProvider",
    "WIFProviderLike",
    "WIFProviderLiteral",
    "__version__",
]
