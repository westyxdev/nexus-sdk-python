"""Exception hierarchy for the Westyx Nexus Python SDK.

Catch :class:`NexusError` to handle every SDK-thrown exception in one place.
"""

from __future__ import annotations

from datetime import datetime


class NexusError(Exception):
    """Base class for all SDK-thrown exceptions."""


class NexusInitError(NexusError):
    """The blocking initial sync in ``NexusClient.create()`` failed.

    The original exception is attached as :attr:`__cause__`.
    """


class NexusUnauthorizedError(NexusError):
    """Server returned HTTP 401 - invalid API key or slug/key mismatch."""

    def __init__(self, message: str = "Unauthorized - invalid API key or endpoint mismatch.") -> None:
        super().__init__(message)


class NexusNotFoundError(NexusError):
    """Server returned HTTP 404 - unknown subdomain or resource."""

    def __init__(self, message: str = "Resource not found on the Nexus backend.") -> None:
        super().__init__(message)


class NexusPublicKeyError(NexusError):
    """``get_secret`` was called on a client initialised with a ``wxp_`` key.

    Secrets are never returned in public-key sync responses.
    """

    def __init__(self) -> None:
        super().__init__(
            "Secrets are not accessible with a public (wxp_) key."
        )


class NexusSecretNotFoundError(NexusError):
    """Requested secret key is absent from the local cache."""

    def __init__(self, key: str) -> None:
        super().__init__(f"Secret '{key[:128]}' not found in cache.")
        self.key = key


class NexusBillingError(NexusError):
    """Server returned HTTP 402 - the tenant has at least one invoice overdue
    by more than 14 days. The background refresh slows to one attempt every
    five minutes and the last cached snapshot keeps serving; any successful
    sync clears it.
    """

    def __init__(self) -> None:
        super().__init__(
            "Payment required - tenant has overdue invoices."
        )


class NexusServiceKindMismatchError(NexusError):
    """``get_secret`` was called on a service whose ``kind`` is ``"frontend"``.

    Frontend services are public by design and must not hold secrets,
    regardless of the configured key type.
    """

    def __init__(self) -> None:
        super().__init__(
            "Operation not allowed: secrets are not available on frontend services."
        )


class NexusWIFNotConfiguredError(NexusError):
    """``WIFConfig.enabled`` is ``True`` but no usable workload-identity
    provider matched the running environment, or an explicit
    ``token_source`` returned an empty token.
    """

    def __init__(self, message: str = "Workload identity federation is not configured for this environment.") -> None:
        super().__init__(message)


class NexusWIFTokenExchangeFailedError(NexusError):
    """``POST /v1/auth/token-exchange`` returned a non-2xx response, or
    the response body could not be decoded.
    """

    def __init__(self, message: str) -> None:
        super().__init__(message)


class NexusSessionExpiredError(NexusError):
    """The WIF session cannot authenticate the request and no static ``api_key``
    is configured: the server rejected it (401), or it expired and refreshing it
    failed - then the refresh error is the ``__cause__``.

    Not raised for the ``developer`` provider, which has its own renewal
    message (:class:`NexusUnauthorizedError`, "run westyx dev setup").
    """

    def __init__(
        self, message: str = "WIF session was rejected and no api_key fallback is configured."
    ) -> None:
        super().__init__(message)


class NexusAbAddonNotAvailableError(NexusError):
    """Server returned HTTP 403 on ``POST /v1/flags/evaluate-ab``.

    The AB Testing add-on is not active for this tenant/service. Activate
    the add-on in the Nexus dashboard or fall back to plain
    ``get_flag`` / ``POST /v1/flags/evaluate``.
    """

    def __init__(self) -> None:
        super().__init__(
            "AB Testing add-on is not active for this service."
        )


class NexusQuarantinedError(NexusError):
    """Server returned 429 with quarantine body - sync paused until ``expires_at``."""

    def __init__(self, reason: str, expires_at: datetime) -> None:
        super().__init__(
            f"Service is quarantined until {expires_at.isoformat()} (reason: {reason})."
        )
        self.reason = reason
        self.expires_at = expires_at


class NexusRateLimitedError(NexusError):
    """Server returned HTTP 429 without a quarantine body - too many requests.

    ``retry_after`` is the server's ``Retry-After`` in seconds (delta-seconds or
    an HTTP-date), clamped to [5, 300], or ``None`` when it sent none.
    """

    def __init__(self, retry_after: float | None = None) -> None:
        super().__init__("Rate limit exceeded.")
        self.retry_after = retry_after


class NexusResponseMalformedError(NexusError):
    """A Nexus response did not have the documented shape. The last snapshot keeps serving."""


class NexusResponseTooLargeError(NexusError):
    """A Nexus response exceeded the SDK's size limit for that endpoint and was not read further."""


class NexusClosedError(NexusError):
    """The client was closed (or inherited across ``fork()`` by an async client)."""

    def __init__(self, message: str = "The Nexus client is closed.") -> None:
        super().__init__(message)


ENVIRONMENT_DISABLED_CODE = "environment_disabled"
"""The ``error`` code the data plane answers a switched-off environment with."""

SERVICE_LOCKED_CODE = "service_locked"
"""The ``error`` code the data plane answers a locked-down service with."""

TENANT_DELETED_CODE = "tenant_deleted"
"""The ``error`` code (HTTP 410) the data plane answers a deleted tenant with."""

AB_ADDON_NOT_ACTIVE_CODE = "ab_testing add-on not active"
"""The ``error`` code of the 403 ``evaluate-ab`` returns without the AB Testing add-on."""

PUBLIC_KEY_SECRETS_CODE = "secrets_not_available_with_pk_key"
"""The ``error`` code of the 403 a secret operation gets with a public key."""


class NexusApiError(NexusError):
    """An API response no more specific exception describes.

    ``status_code`` is the HTTP status and ``code`` the response's ``error`` field
    (``None`` when it had none); ``operation`` names the call. The message never
    carries the response body.
    """

    def __init__(self, operation: str, status_code: int, code: str | None) -> None:
        suffix = f" ({code})" if code else ""
        super().__init__(f"{operation}: HTTP {status_code}{suffix}")
        self.operation = operation
        self.status_code = status_code
        self.code = code


class NexusEnvironmentDisabledError(NexusApiError):
    """The project has switched the service's environment off: HTTP 403 with
    ``{"error": "environment_disabled"}``. The cache keeps serving; the
    background refresh and the stream wait five minutes between attempts, and
    the first successful sync clears it.
    """

    def __init__(self, operation: str) -> None:
        super().__init__(operation, 403, ENVIRONMENT_DISABLED_CODE)


class NexusServiceLockedError(NexusApiError):
    """The service is under emergency lockdown: HTTP 423 with
    ``{"error": "service_locked"}``. The cache keeps serving; background
    refresh and stream reconnects stop until the lockdown is lifted.
    """

    def __init__(self, operation: str) -> None:
        super().__init__(operation, 423, SERVICE_LOCKED_CODE)


class NexusTenantDeletedError(NexusApiError):
    """The tenant was deleted: HTTP 410 with ``{"error": "tenant_deleted"}``. The cache
    keeps serving; background refresh and the stream wait five minutes between attempts.
    """

    def __init__(self, operation: str) -> None:
        super().__init__(operation, 410, TENANT_DELETED_CODE)
