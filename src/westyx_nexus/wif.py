"""Workload Identity Federation - config, provider auto-detection, and the
token-exchange payload builders.

When :attr:`NexusConfig.wif` is set with ``enabled=True``, the SDK exchanges a
workload credential for a Nexus session JWT at ``POST /v1/auth/token-exchange``
and uses ``Authorization: Bearer`` on subsequent calls.

Three credential shapes exist:

* **OIDC providers** (``kubernetes``, ``aws`` IRSA, ``gcp``, ``azure``, and a
  custom ``token_source``) send ``{"oidc_token": "<jwt>"}``.
* The **``aws_iam``** provider SigV4-signs an STS ``GetCallerIdentity`` request
  with the workload's IAM credentials (never sent to AWS) and sends
  ``{"provider": "aws_iam", "aws_sts_request": {"headers": {...}, "body": ...}}``.
  Nexus replays the signed request against a pinned STS endpoint to prove the
  caller's IAM role. This is the WIF path for AWS compute that has IAM
  credentials but no OIDC token (ECS/Fargate, Lambda, plain EC2).
* The **``developer``** provider yields an already-issued Nexus session token
  from the Westyx CLI's credentials file (or ``$WESTYX_DEV_TOKEN``) and performs
  **no exchange at all** - the token is used directly as the bearer.

When ``wif`` is ``None`` or ``enabled=False`` the SDK falls back to the static
API-key flow.
"""

from __future__ import annotations

import contextlib
import errno
import inspect
import json
import math
import os
import re
import stat
import sys
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal, Protocol, TypeGuard, assert_never
from urllib.parse import SplitResult, urlencode, urlsplit

import httpx

from . import _clock, _transport
from .errors import NexusError, NexusWIFNotConfiguredError, NexusWIFTokenExchangeFailedError

# ── Provider constants ───────────────────────────────────────────────────────


class WIFProvider(StrEnum):
    """The closed set of WIF providers.

    Members are ``str`` subclasses: ``WIFProvider.AWS == "aws"`` is ``True``,
    ``json.dumps`` emits ``"aws"``, and an f-string renders ``aws``.
    """

    KUBERNETES = "kubernetes"
    AWS = "aws"
    AWS_IAM = "aws_iam"
    GCP = "gcp"
    AZURE = "azure"
    DEVELOPER = "developer"
    AUTO = "auto"


# The literal spelling of the same set. A type checker cannot derive a Literal
# from an enum, so this duplication is required; test_wif_provider_literal_parity
# guards it.
WIFProviderLiteral = Literal[
    "kubernetes", "aws", "aws_iam", "gcp", "azure", "developer", "auto"
]

WIFProviderLike = WIFProvider | WIFProviderLiteral

WIF_PROVIDER_KUBERNETES = WIFProvider.KUBERNETES
WIF_PROVIDER_AWS = WIFProvider.AWS
WIF_PROVIDER_AWS_IAM = WIFProvider.AWS_IAM
WIF_PROVIDER_GCP = WIFProvider.GCP
WIF_PROVIDER_AZURE = WIFProvider.AZURE
WIF_PROVIDER_DEVELOPER = WIFProvider.DEVELOPER
WIF_PROVIDER_AUTO = WIFProvider.AUTO

# The three below name *where* a token lives (a filesystem path, two env-var
# names); none is a credential value.
K8S_TOKEN_PATH = "/var/run/secrets/kubernetes.io/serviceaccount/token"  # noqa: S105  # nosec B105
AWS_TOKEN_ENV = "AWS_WEB_IDENTITY_TOKEN_FILE"  # noqa: S105  # nosec B105
AZURE_FEDERATED_TOKEN_ENV = "AZURE_FEDERATED_TOKEN_FILE"  # noqa: S105  # nosec B105
AZURE_CLIENT_ID_ENV = "AZURE_CLIENT_ID"
AZURE_TENANT_ID_ENV = "AZURE_TENANT_ID"
AZURE_AUTHORITY_HOST_ENV = "AZURE_AUTHORITY_HOST"
ENTRA_CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
ENTRA_TOKEN_TIMEOUT_S = 10.0

DEV_TOKEN_ENV = "WESTYX_DEV_TOKEN"  # noqa: S105  # nosec B105
DEV_CREDENTIALS_FILENAME = "dev-credentials.json"
# $WESTYX_DEV_TOKEN carries no expiry the SDK can read, so the session is given
# a short nominal life and the source is re-read on each refresh.
DEV_ENV_TOKEN_NOMINAL_TTL_S = 300.0

# Both clients refresh pre-emptively this far ahead of expiry. It lives here
# because the developer credential must refuse an entry that would already be
# inside the window: accepting one means a file read and a full refresh per
# request until it truly expires.
SESSION_REFRESH_WINDOW_S = 60.0

GCP_IDENTITY_URL = (
    "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity"
)
GCP_METADATA_PROBE_URL = "http://metadata.google.internal/computeMetadata/v1/"
# Link-local IMDS address; keep these URLs literal so the http clear-text rule stays exempt.
AZURE_IDENTITY_URL = "http://169.254.169.254/metadata/identity/oauth2/token"  # NOSONAR(S1313)
AZURE_METADATA_PROBE_URL = "http://169.254.169.254/metadata/instance?api-version=2018-02-01"  # NOSONAR(S1313)

DEFAULT_AUDIENCE = "westyx-nexus"
IMDS_TIMEOUT_S = 2.0
# Short timeout for the auto-detect metadata reachability probe (finding D).
IMDS_PROBE_TIMEOUT_S = 1.0

# Bounded reads (finding F): metadata/IMDS bodies are tiny (a JWT), so a 64 KiB
# cap defends against a rogue/spoofed metadata responder streaming an oversized
# body. STS request bodies are constant and small.
METADATA_MAX_BYTES = 64 * 1024
TOKEN_FILE_MAX_BYTES = 64 * 1024
DEV_CREDENTIALS_MAX_BYTES = 1024 * 1024
EC2_IMDS_BASE = "http://169.254.169.254"  # NOSONAR(S1313) link-local IMDS
# Commercial AWS regions only: the backend replays the request against sts.<region>.amazonaws.com.
_AWS_REGION = re.compile(r"[a-z]{2}(?:-[a-z]+)+-\d{1,2}")
_REFUSED_AWS_PARTITIONS = ("cn-", "us-iso", "eusc-")
AZURE_AUDIENCE_PREFIX = "api://"
_AZURE_TENANT_ID_RE = re.compile(r"^[A-Za-z0-9.-]+$")
_UTF8 = "utf-8"
_CUSTOM_PROVIDER = "custom"

# The aws_iam server-id header. Its value is the SDK's own BaseURL host, signed
# into the SigV4 signature so a captured request is valid for this one service.
AWS_IAM_SERVER_ID_HEADER = "X-Nexus-Server-ID"
AWS_STS_BODY = "Action=GetCallerIdentity&Version=2011-06-15"


# ── Public types ─────────────────────────────────────────────────────────────


# A token source returns an OIDC token. May be sync (str) or async
# (Awaitable[str]). The SDK awaits the result if it's a coroutine.
TokenSourceResult = str | Awaitable[str]


class TokenSource(Protocol):
    """Callable that produces an OIDC token. The SDK calls it once per
    session refresh, not per API call.
    """

    def __call__(self) -> TokenSourceResult: ...


# An exchange source produces the full JSON body for the token-exchange call.
# May be sync (dict) or async (Awaitable[dict]); the client awaits a coroutine
# and, in the async client, offloads a blocking sync source to a thread so the
# event loop is never blocked on metadata/IMDS/STS I/O.
ExchangePayloadResult = dict[str, Any] | Awaitable[dict[str, Any]]


class ExchangeSource(Protocol):
    """Callable that produces the ``POST /v1/auth/token-exchange`` request
    body. Invoked once per session refresh, not per API call.
    """

    def __call__(self) -> ExchangePayloadResult: ...


@dataclass(frozen=True, slots=True)
class ExchangeContext:
    """What the SDK knows when it asks for an exchange payload.

    ``server_id`` is the authority the SDK's own requests carry in their ``Host``
    header; a provider that binds a signed request to this deployment (as
    ``aws_iam`` does via ``X-Nexus-Server-ID``) must use it, or the request is
    replayable against another Nexus deployment.
    """

    server_id: str
    base_url: str
    audience: str


class ExchangePayloadSource(Protocol):
    """Callable producing the full ``POST /v1/auth/token-exchange`` body.

    Called once per session refresh, not per API call. May return a dict or an
    awaitable of one; ``AsyncNexusClient`` runs a synchronous implementation in
    a worker thread, so blocking I/O inside it is safe.
    """

    def __call__(self, ctx: ExchangeContext, /) -> ExchangePayloadResult: ...


@dataclass(frozen=True, slots=True)
class DeveloperSession:
    """An already-issued Nexus session token, plus where it came from."""

    token: str = field(repr=False)
    expires_at: float  # wall-clock epoch seconds; converted to a monotonic deadline on adoption
    origin: str  # "$WESTYX_DEV_TOKEN" or the credentials-file path


class SessionSource(Protocol):
    """Callable yielding an already-issued session token - no exchange."""

    def __call__(self) -> DeveloperSession: ...


@dataclass(frozen=True, slots=True)
class ExchangeCredential:
    """Proof of workload identity, exchanged at /v1/auth/token-exchange."""

    provider: str
    source: ExchangeSource


@dataclass(frozen=True, slots=True)
class SessionCredential:
    """A session token used directly as the Bearer - no exchange is performed."""

    provider: str
    source: SessionSource


WIFCredential = ExchangeCredential | SessionCredential


@dataclass(frozen=True, slots=True, kw_only=True)
class WIFConfig:
    """Workload Identity Federation configuration.

    Constructed with keyword arguments only.

    :param enabled: Master switch. ``True`` activates WIF.
    :param provider: One of :class:`WIFProvider` - or the equivalent string.
        ``None`` (the default) means ``"auto"``: probe the environment.
        ``"aws_iam"`` is never auto-detected and must be selected explicitly.
    :param exchange_payload: Build the whole token-exchange body yourself.
        Receives an :class:`ExchangeContext` and returns the request body, so a
        credential that is not an OIDC token can be expressed. Takes precedence
        over ``token_source`` and ``provider``.
    :param token_source: Produce an OIDC token; the SDK wraps it in the standard
        body. The short path when your credential *is* a JWT. Takes precedence
        over ``provider``, except for ``provider="aws_iam"``, which has no OIDC
        token and rejects the combination.
    :param audience: Audience claim requested from GCP / Azure IMDS. The Azure
        IMDS path REQUIRES your app registration's Application ID URI
        (``"api://<client-id>"``); the generic default is refused.
    :param aws_region: Region for the ``aws_iam`` STS endpoint
        (``sts.<region>.amazonaws.com``). When empty the region comes from the
        standard AWS chain (env, shared config, EC2 IMDS).
    """

    enabled: bool = False
    provider: WIFProviderLike | None = None
    exchange_payload: ExchangePayloadSource | None = None
    token_source: TokenSource | None = None
    audience: str | None = None
    aws_region: str | None = None

    def __post_init__(self) -> None:
        # Closed-set membership only: pure, and it fails at the WIFConfig(...)
        # line where the typo is. Everything environment-dependent (no
        # credential material, missing botocore, the Azure audience guard)
        # stays in the resolver, where the environment is actually known.
        if self.provider is None:
            return
        try:
            member = WIFProvider(self.provider)
        except ValueError:
            valid = ", ".join(repr(m.value) for m in WIFProvider)
            raise ValueError(
                f"WIFConfig.provider must be one of {valid}; got {self.provider!r}"
            ) from None
        object.__setattr__(self, "provider", member)
        if member is WIFProvider.AWS_IAM and self.token_source is not None:
            # aws_iam proves identity with a signed STS request and has no OIDC
            # token, so the two cannot both be honoured. Rejecting the pair is
            # what stops a bearer body from going out under an aws_iam label.
            raise ValueError(
                "WIFConfig: provider='aws_iam' has no OIDC token, so it cannot be "
                "combined with token_source. Drop token_source, or supply the whole "
                "body with exchange_payload."
            )


@dataclass(frozen=True, slots=True)
class Session:
    """Internal - the current Nexus session JWT.

    ``token`` is excluded from the generated ``__repr__``: a traceback rendered
    with frame locals (Sentry, Flask's debug page, Django's technical 500) calls
    ``repr()`` on every local.
    """

    token: str = field(repr=False)
    expires_at: float  # monotonic deadline (_clock.monotonic() + remaining lifetime)
    service_kind: str
    wif_provider: str

    def expiring_soon(self, window_s: float) -> bool:
        return _clock.monotonic() + window_s >= self.expires_at


# ── Credential resolution ────────────────────────────────────────────────────


def resolve_credential(
    cfg: WIFConfig | None, *, base_url: str, base_host: str
) -> WIFCredential | None:
    """Resolve a :class:`WIFConfig` to a concrete credential, of either shape.

    Returns ``None`` when WIF is not enabled. Precedence is
    ``exchange_payload`` > ``token_source`` > ``provider``; ``provider="aws_iam"``
    is answered before the ``token_source`` shortcut, because it has no OIDC
    token (the pair is refused at :class:`WIFConfig` construction).

    ``base_host`` is signed into ``X-Nexus-Server-ID`` by ``aws_iam`` so the
    request is valid for this one deployment; ``base_url`` selects the matching
    ``developer`` credential entry.
    """
    if cfg is None or not cfg.enabled:
        return None

    audience = cfg.audience or DEFAULT_AUDIENCE

    if cfg.exchange_payload is not None:
        ctx = ExchangeContext(server_id=base_host, base_url=base_url, audience=audience)
        payload_source = cfg.exchange_payload

        def build() -> ExchangePayloadResult:
            return payload_source(ctx)

        # The label stays 'custom' on both override paths: aws_iam has its own
        # branch below, so an override really is a caller-supplied credential,
        # and reporting the named provider would log a provider never contacted.
        return ExchangeCredential(provider=_CUSTOM_PROVIDER, source=build)

    if cfg.provider is not None and WIFProvider(cfg.provider) is WIFProvider.AWS_IAM:
        return ExchangeCredential(WIFProvider.AWS_IAM, _aws_iam_source(cfg, base_host))

    if cfg.token_source is not None:
        return ExchangeCredential(provider=_CUSTOM_PROVIDER, source=_oidc_exchange(cfg.token_source))

    # Bind a locally-typed enum: matching on the declared WIFProviderLike union
    # would leave the string literals unnarrowed and break assert_never.
    provider: WIFProvider = (
        WIFProvider(cfg.provider) if cfg.provider is not None else WIFProvider.AUTO
    )
    match provider:
        case WIFProvider.KUBERNETES:
            return ExchangeCredential(provider, _oidc_exchange(_kubernetes_source()))
        case WIFProvider.AWS:
            return ExchangeCredential(provider, _oidc_exchange(_aws_source()))
        case WIFProvider.AWS_IAM:
            return ExchangeCredential(provider, _aws_iam_source(cfg, base_host))
        case WIFProvider.GCP:
            return ExchangeCredential(provider, _oidc_exchange(_gcp_source(audience)))
        case WIFProvider.AZURE:
            return ExchangeCredential(provider, _azure_exchange_source(cfg))
        case WIFProvider.DEVELOPER:
            return SessionCredential(provider, lambda: _developer_session(base_url))
        case WIFProvider.AUTO:
            return _auto_detect(cfg, audience, base_url)
        case _ as unreachable:
            assert_never(unreachable)


def resolve_exchange_source(
    cfg: WIFConfig | None, base_host: str
) -> tuple[ExchangeSource | None, str]:
    """Exchange-shaped view of :func:`resolve_credential`.

    Returns ``(None, "")`` when WIF is not enabled. The ``developer`` provider
    yields an already-issued session rather than an exchange payload, so it is
    not resolvable here - the error says so instead of returning something of
    the wrong shape.
    """
    credential = resolve_credential(cfg, base_url="", base_host=base_host)
    if credential is None:
        return None, ""
    if isinstance(credential, SessionCredential):
        raise NexusWIFNotConfiguredError(
            "the 'developer' provider yields an already-issued session token, "
            "not an exchange payload; use resolve_credential()."
        )
    return credential.source, credential.provider


# aws_iam and developer have no plain OIDC token, so resolve_token_source rejects them.
_NON_OIDC_TOKEN_MSG: dict[str, str] = {
    WIF_PROVIDER_AWS_IAM: (
        "The aws_iam provider produces a signed STS request, not an OIDC "
        "token; it cannot be resolved via resolve_token_source."
    ),
    WIF_PROVIDER_DEVELOPER: (
        "The developer provider yields an already-issued Nexus session "
        "token, not an OIDC token; it cannot be resolved via "
        "resolve_token_source."
    ),
}


def _oidc_source_for(provider: str, cfg: WIFConfig, audience: str) -> TokenSource | None:
    if provider == WIF_PROVIDER_KUBERNETES:
        return _kubernetes_source()
    if provider == WIF_PROVIDER_AWS:
        return _aws_source()
    if provider == WIF_PROVIDER_GCP:
        return _gcp_source(audience)
    if provider == WIF_PROVIDER_AZURE:
        return _azure_source_for_token(cfg)
    return None


def _detect_oidc_provider(cfg: WIFConfig) -> str:
    credential = resolve_credential(cfg, base_url="", base_host="")
    if credential is None or isinstance(credential, SessionCredential):
        raise NexusWIFNotConfiguredError("WIF auto-detect found no matching provider")
    return credential.provider


def resolve_token_source(cfg: WIFConfig | None) -> tuple[TokenSource | None, str]:
    """Backwards-compatible resolver that returns the raw OIDC token source.

    Retained for API compatibility; the ``aws_iam`` provider has no plain OIDC
    token and is not resolvable here - use :func:`resolve_exchange_source`. This
    helper raises for ``aws_iam`` to make the misuse explicit.
    """
    if cfg is None or not cfg.enabled:
        return None, ""
    if cfg.token_source is not None:
        return cfg.token_source, _CUSTOM_PROVIDER

    audience = cfg.audience or DEFAULT_AUDIENCE
    provider: str = cfg.provider or WIF_PROVIDER_AUTO
    if provider in _NON_OIDC_TOKEN_MSG:
        raise NexusWIFNotConfiguredError(_NON_OIDC_TOKEN_MSG[provider])
    if provider == WIF_PROVIDER_AUTO:
        provider = _detect_oidc_provider(cfg)
    source = _oidc_source_for(provider, cfg, audience)
    if source is None:
        raise NexusWIFNotConfiguredError(f"Unknown WIF provider: {provider!r}")
    return source, provider


def valid_token(value: object, what: str) -> str:
    """A credential as it can travel in a header: a str, trimmed, non-empty, visible ASCII only."""
    if not isinstance(value, str):
        raise NexusWIFTokenExchangeFailedError(f"{what} was not a string")
    token = value.strip()
    if not token or not all("!" <= ch <= "~" for ch in token):
        raise NexusWIFTokenExchangeFailedError(f"{what} was empty or contained whitespace or control characters")
    return token


def _oidc_exchange(source: TokenSource) -> ExchangeSource:
    """Adapt a raw OIDC token source into an exchange source that wraps the
    token in the standard ``{"oidc_token": ...}`` body.

    Preserves sync/async: a sync token source yields a dict directly; an async
    one yields a coroutine the caller awaits.
    """

    def build() -> ExchangePayloadResult:
        value = source()
        if _is_awaitable(value):
            # Bind the narrowed value to its own name: mypy does not carry a
            # TypeGuard narrowing of an enclosing-scope variable into a nested
            # function, but it does use this name's declared (narrowed) type.
            pending: Awaitable[Any] = value

            async def _await() -> dict[str, Any]:
                return {"oidc_token": valid_token(await pending, "WIF token-source value")}

            return _await()
        return {"oidc_token": valid_token(value, "WIF token-source value")}

    return build


def _auto_detect(cfg: WIFConfig, audience: str, base_url: str) -> WIFCredential:
    """Probe the environment and pick the first provider whose credential
    material is actually present (finding D). Order mirrors the Go reference:

    1. AWS IRSA web-identity token file (env set AND the file exists)
    2. Azure Workload Identity projected token file (env set AND the file exists)
    3. Kubernetes projected service-account token file
    4. GCE metadata server (live reachability probe)
    5. Azure IMDS (live reachability probe; requires an api://<client-id> audience)
    6. developer credentials - ALWAYS last, so a real cloud identity wins

    ``aws_iam`` is deliberately NOT auto-detected: resolvable AWS credentials
    alone (e.g. a developer laptop's ``~/.aws/credentials``) are too weak a
    signal. Select ``provider="aws_iam"`` explicitly.
    """
    aws_path = os.environ.get(AWS_TOKEN_ENV)
    if aws_path and os.path.exists(aws_path):
        return ExchangeCredential(WIFProvider.AWS, _oidc_exchange(_aws_source()))
    azure_path = os.environ.get(AZURE_FEDERATED_TOKEN_ENV)
    if azure_path and os.path.exists(azure_path):
        return ExchangeCredential(WIFProvider.AZURE, _azure_exchange_source(cfg))
    if os.path.exists(K8S_TOKEN_PATH):
        return ExchangeCredential(WIFProvider.KUBERNETES, _oidc_exchange(_kubernetes_source()))
    if _probe_metadata(GCP_METADATA_PROBE_URL, {"Metadata-Flavor": "Google"}):
        return ExchangeCredential(WIFProvider.GCP, _oidc_exchange(_gcp_source(audience)))
    if _probe_metadata(AZURE_METADATA_PROBE_URL, {"Metadata": "true"}):
        return ExchangeCredential(WIFProvider.AZURE, _azure_exchange_source(cfg))
    if _developer_available(base_url):
        return SessionCredential(WIFProvider.DEVELOPER, lambda: _developer_session(base_url))
    raise NexusWIFNotConfiguredError(
        "WIF auto-detect found no matching provider "
        "(probed: AWS_WEB_IDENTITY_TOKEN_FILE, AZURE_FEDERATED_TOKEN_FILE, "
        "kubernetes service-account file, GCP metadata server, Azure IMDS, developer "
        "credentials). Supply exchange_payload or token_source, or set provider "
        "explicitly."
    )


def _azure_exchange_source(
    cfg: WIFConfig,
    *,
    allow_loopback_http: bool = False,
    entra_client: httpx.Client | None = None,
) -> ExchangeSource:
    """Pick the Azure credential path:
    - AKS Workload Identity ($AZURE_FEDERATED_TOKEN_FILE) with an api:// audience:
      exchange the projected JWT at Entra ID's v2.0 token endpoint.
    - AKS Workload Identity without an api:// audience: send the projected JWT
      directly (backward-compatible path).
    - Otherwise: Azure IMDS managed-identity endpoint (requires api://<client-id>).
    """
    return _oidc_exchange(
        _azure_source_for_token(
            cfg,
            allow_loopback_http=allow_loopback_http,
            entra_client=entra_client,
        )
    )


def _is_valid_azure_api_audience(audience: str) -> bool:
    """Return True if audience is a well-formed Entra ID Application ID URI (api://<client-id>)."""
    if not audience.startswith(AZURE_AUDIENCE_PREFIX):
        return False
    if any(ch.isspace() or ord(ch) < 0x21 or ord(ch) > 0x7E for ch in audience):
        return False
    if "?" in audience or "#" in audience:
        return False
    app_id = audience[len(AZURE_AUDIENCE_PREFIX):].rstrip("/")
    return bool(app_id)


def _validate_azure_client_id(raw: str) -> str:
    client_id = raw.strip()
    if not client_id:
        raise NexusWIFNotConfiguredError(f"{AZURE_CLIENT_ID_ENV} is not set")
    if len(client_id) > 255 or any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in client_id):
        raise NexusWIFNotConfiguredError(f"invalid {AZURE_CLIENT_ID_ENV}")
    return client_id


def _validate_azure_tenant_id(raw: str) -> str:
    tenant = raw.strip()
    if not tenant:
        raise NexusWIFNotConfiguredError(f"{AZURE_TENANT_ID_ENV} is not set")
    if (
        len(tenant) > 255
        or tenant.startswith(".")
        or tenant.endswith(".")
        or ".." in tenant
        or not _AZURE_TENANT_ID_RE.fullmatch(tenant)
    ):
        raise NexusWIFNotConfiguredError(f"invalid {AZURE_TENANT_ID_ENV}")
    return tenant


def _parse_azure_authority_parts(trimmed: str) -> SplitResult:
    if any(ch.isspace() or ord(ch) < 0x21 or ord(ch) > 0x7E for ch in trimmed):
        raise NexusWIFNotConfiguredError(f"invalid {AZURE_AUTHORITY_HOST_ENV}: it does not parse as a URL")
    try:
        parts = urlsplit(trimmed)
    except ValueError as exc:
        raise NexusWIFNotConfiguredError(f"invalid {AZURE_AUTHORITY_HOST_ENV}: it does not parse as a URL") from exc
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise NexusWIFNotConfiguredError(
            f"invalid {AZURE_AUTHORITY_HOST_ENV}: credentials in the URL are not allowed"
        )
    if parts.query or "?" in trimmed:
        raise NexusWIFNotConfiguredError(f"invalid {AZURE_AUTHORITY_HOST_ENV}: a query string is not allowed")
    if parts.fragment or "#" in trimmed:
        raise NexusWIFNotConfiguredError(f"invalid {AZURE_AUTHORITY_HOST_ENV}: a fragment is not allowed")
    return parts


def _validate_azure_authority_host(raw: str, *, allow_loopback_http: bool = False) -> str:
    trimmed = raw.strip()
    if not trimmed:
        raise NexusWIFNotConfiguredError(f"{AZURE_AUTHORITY_HOST_ENV} is not set")
    parts = _parse_azure_authority_parts(trimmed)
    if not parts.netloc or not parts.hostname:
        raise NexusWIFNotConfiguredError(f"invalid {AZURE_AUTHORITY_HOST_ENV}: missing host")
    try:
        _ = parts.port
    except ValueError as exc:
        raise NexusWIFNotConfiguredError(f"invalid {AZURE_AUTHORITY_HOST_ENV}: invalid port") from exc
    if parts.path not in ("", "/"):
        raise NexusWIFNotConfiguredError(f"invalid {AZURE_AUTHORITY_HOST_ENV}: a path is not allowed")
    scheme = parts.scheme.lower()
    if scheme != "https" and not (
        scheme == "http" and allow_loopback_http and _transport.is_loopback_host(parts.hostname)
    ):
        raise NexusWIFNotConfiguredError(f"{AZURE_AUTHORITY_HOST_ENV} must use https")
    return f"{scheme}://{parts.netloc}"


def _azure_source_for_token(
    cfg: WIFConfig,
    *,
    allow_loopback_http: bool = False,
    entra_client: httpx.Client | None = None,
) -> TokenSource:
    path = os.environ.get(AZURE_FEDERATED_TOKEN_ENV)
    if path:
        audience = cfg.audience or ""
        if audience.strip().startswith(AZURE_AUDIENCE_PREFIX):
            if not _is_valid_azure_api_audience(audience):
                raise NexusWIFNotConfiguredError(
                    "The AKS Entra ID path requires WIFConfig.audience set to your app "
                    "registration's Application ID URI in the form api://<client-id>."
                )
            client_id = _validate_azure_client_id(os.environ.get(AZURE_CLIENT_ID_ENV, ""))
            tenant_id = _validate_azure_tenant_id(os.environ.get(AZURE_TENANT_ID_ENV, ""))
            authority_host = _validate_azure_authority_host(
                os.environ.get(AZURE_AUTHORITY_HOST_ENV, ""),
                allow_loopback_http=allow_loopback_http,
            )
            return _azure_entra_source(
                authority_host=authority_host,
                tenant_id=tenant_id,
                client_id=client_id,
                audience=audience,
                http_client=entra_client,
            )
        # Backward-compatible path: projected federated JWT without an api:// audience.
        return _azure_federated_source()
    audience = cfg.audience or ""
    # No trimming: a padded value is a configuration mistake, not something to repair.
    if not _is_valid_azure_api_audience(audience):
        raise NexusWIFNotConfiguredError(
            "The Azure IMDS path requires WIFConfig.audience set to your app "
            "registration's Application ID URI in the form api://<client-id>; "
            "any other resource would make IMDS mint a token for a different audience."
        )
    return _azure_source(audience)


# ── OIDC token sources ───────────────────────────────────────────────────────


def read_token_file(
    path: str, what: str, *, max_bytes: int = TOKEN_FILE_MAX_BYTES, private: bool = False
) -> str:
    """Read a credential file through one bounded, non-blocking handle.

    ``O_NONBLOCK`` keeps a FIFO from hanging the open; the handle is ``fstat``-ed
    so the checks and the read are on the same file. ``private`` (developer
    credentials) also refuses a symlink, another user's file and any group or
    other permission bit. Projected tokens are symlinks by design, so they are followed.
    """
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    if private:
        flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise NexusWIFNotConfiguredError(f"{path} is a symlink; refusing to read {what} through one.") from exc
        raise NexusWIFNotConfiguredError(f"Reading {what} at {path}: {exc.strerror}") from exc
    try:
        info = os.fstat(fd)
        _check_token_file(info, path, what, max_bytes=max_bytes, private=private)
        return _read_all(fd, max_bytes, path, what).decode(_UTF8)
    except UnicodeDecodeError as exc:
        raise NexusWIFNotConfiguredError(f"{what} at {path} is not UTF-8") from exc
    finally:
        os.close(fd)


def _check_token_file(info: os.stat_result, path: str, what: str, *, max_bytes: int, private: bool) -> None:
    if not stat.S_ISREG(info.st_mode):
        raise NexusWIFNotConfiguredError(f"{what} at {path} is not a regular file")
    if info.st_size > max_bytes:
        raise NexusWIFNotConfiguredError(f"{what} at {path} exceeds the size limit of {max_bytes} bytes")
    if not private or os.name == "nt":
        return
    if info.st_mode & 0o077:
        raise NexusWIFNotConfiguredError(
            f"{path} is readable by other users (mode {info.st_mode & 0o777:o}); "
            "expected 0600. Re-run 'westyx dev setup' or chmod 600 the file."
        )
    if info.st_uid != os.getuid():
        raise NexusWIFNotConfiguredError(f"{path} belongs to another user; refusing to read {what} from it.")


def _read_all(fd: int, max_bytes: int, path: str, what: str) -> bytes:
    data = bytearray()
    while chunk := os.read(fd, 65536):
        data += chunk
        if len(data) > max_bytes:
            raise NexusWIFNotConfiguredError(f"{what} at {path} exceeds the size limit of {max_bytes} bytes")
    return bytes(data)


def _kubernetes_source() -> Callable[[], str]:
    def get_token() -> str:
        return read_token_file(K8S_TOKEN_PATH, "the kubernetes service-account token").strip()

    return get_token


def _aws_source() -> Callable[[], str]:
    def get_token() -> str:
        path = os.environ.get(AWS_TOKEN_ENV)
        if not path:
            raise NexusWIFNotConfiguredError(f"{AWS_TOKEN_ENV} is not set")
        return read_token_file(path, "the AWS web-identity token").strip()

    return get_token


def _entra_client() -> httpx.Client:
    # Refuse redirects so client_assertion is never forwarded to another host,
    # keep no cookies, and bound every request to ENTRA_TOKEN_TIMEOUT_S.
    return httpx.Client(
        timeout=ENTRA_TOKEN_TIMEOUT_S,
        follow_redirects=False,
        cookies=_transport.no_cookies(),
    )


def _azure_entra_source(
    *,
    authority_host: str,
    tenant_id: str,
    client_id: str,
    audience: str,
    http_client: httpx.Client | None = None,
) -> Callable[[], str]:
    """Exchange the AKS Workload Identity projected JWT from
    ``$AZURE_FEDERATED_TOKEN_FILE`` at Entra ID's v2.0 token endpoint for an
    Entra ID access token scoped to ``<audience>/.default``.
    """
    endpoint = f"{authority_host}/{tenant_id}/oauth2/v2.0/token"
    scope = f"{audience.rstrip('/')}/.default"
    read_federated = _azure_federated_source()

    def get_token() -> str:
        assertion = valid_token(read_federated(), "Azure federated token")
        form_body = urlencode(
            {
                "grant_type": "client_credentials",
                "client_id": client_id,
                "client_assertion_type": ENTRA_CLIENT_ASSERTION_TYPE,
                "client_assertion": assertion,
                "scope": scope,
            }
        ).encode("ascii")
        headers = {
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
            "Accept-Encoding": "identity",
        }
        deadline = _clock.monotonic() + 2 * ENTRA_TOKEN_TIMEOUT_S
        client_cm = contextlib.nullcontext(http_client) if http_client is not None else _entra_client()
        try:
            with (
                client_cm as client,
                client.stream("POST", endpoint, headers=headers, content=form_body) as resp,
            ):
                if 300 <= resp.status_code < 400:
                    raise NexusWIFTokenExchangeFailedError(
                        f"Azure Entra ID token endpoint returned redirect HTTP {resp.status_code} - refusing to follow"
                    )
                if resp.status_code != 200:
                    raise NexusWIFTokenExchangeFailedError(
                        f"Azure Entra ID token endpoint returned HTTP {resp.status_code}"
                    )
                try:
                    _transport.require_identity(resp.headers)
                    body = _transport.read_bounded(
                        _transport.raw_chunks(resp),
                        limit=METADATA_MAX_BYTES,
                        deadline=deadline,
                    )
                except NexusError as exc:
                    raise NexusWIFTokenExchangeFailedError("Azure Entra ID token response refused") from exc
        except httpx.HTTPError as exc:
            raise NexusWIFTokenExchangeFailedError("Azure Entra ID token exchange failed") from exc
        try:
            data = json.loads(body)
        except ValueError as exc:
            raise NexusWIFTokenExchangeFailedError("Azure Entra ID token response was not valid JSON") from exc
        raw = data.get("access_token") if isinstance(data, dict) else None
        return valid_token(raw, "Azure Entra ID access_token")

    return get_token


def _azure_federated_source() -> Callable[[], str]:
    """Read the AKS Workload Identity projected token from the path in
    ``$AZURE_FEDERATED_TOKEN_FILE`` (kubelet rotates it; re-read every refresh).
    """

    def get_token() -> str:
        path = os.environ.get(AZURE_FEDERATED_TOKEN_ENV)
        if not path:
            raise NexusWIFNotConfiguredError(f"{AZURE_FEDERATED_TOKEN_ENV} is not set")
        return read_token_file(path, "the Azure federated token").strip()

    return get_token


def _gcp_source(audience: str) -> Callable[[], str]:
    def get_token() -> str:
        try:
            body = _metadata_get(
                GCP_IDENTITY_URL,
                params={"audience": audience},
                headers={"Metadata-Flavor": "Google"},
            )
        except httpx.HTTPError as exc:
            raise NexusWIFNotConfiguredError(f"GCP metadata: {exc}") from exc
        # GCP returns the identity token as a plain-text body.
        return body.decode(_UTF8, "strict").strip()

    return get_token


def _azure_source(audience: str) -> Callable[[], str]:
    def get_token() -> str:
        try:
            body = _metadata_get(
                AZURE_IDENTITY_URL,
                params={"api-version": "2018-02-01", "resource": audience},
                headers={"Metadata": "true"},
            )
        except httpx.HTTPError as exc:
            raise NexusWIFNotConfiguredError(f"Azure IMDS: {exc}") from exc
        try:
            data = json.loads(body)
        except ValueError as exc:
            raise NexusWIFNotConfiguredError("Azure IMDS response was not valid JSON") from exc
        raw = data.get("access_token") if isinstance(data, dict) else None
        try:
            return valid_token(raw, "Azure IMDS access_token")
        except NexusWIFTokenExchangeFailedError as exc:
            raise NexusWIFNotConfiguredError("Azure IMDS returned no usable access_token") from exc

    return get_token


def _metadata_client(timeout: float) -> httpx.Client:
    # Never proxied, never redirected, no cookies: the answer must come from the link-local service itself.
    return httpx.Client(timeout=timeout, trust_env=False, follow_redirects=False, cookies=_transport.no_cookies())


def _metadata_request(
    method: str, url: str, *, headers: dict[str, str], params: dict[str, str] | None = None,
    timeout: float = IMDS_TIMEOUT_S,
) -> _transport.Reply:
    """One metadata/IMDS exchange: identity encoding, raw bounded read, one deadline. No SDK header."""
    deadline = _clock.monotonic() + 2 * timeout
    with (
        _metadata_client(timeout) as client,
        client.stream(method, url, params=params, headers={**headers, "Accept-Encoding": "identity"}) as resp,
    ):
        try:
            _transport.require_identity(resp.headers)
            body = _transport.read_bounded(
                _transport.raw_chunks(resp), limit=METADATA_MAX_BYTES, deadline=deadline
            )
        except NexusError as exc:
            raise NexusWIFNotConfiguredError(f"metadata response refused: {exc}") from exc
        return _transport.Reply(resp.status_code, resp.headers, body)


def _metadata_get(url: str, *, params: dict[str, str], headers: dict[str, str]) -> bytes:
    """GET a metadata/IMDS endpoint and return its body; a non-2xx answer is an ``httpx.HTTPStatusError``."""
    reply = _metadata_request("GET", url, headers=headers, params=params)
    if not 200 <= reply.status < 300:
        request = httpx.Request("GET", url)
        response = httpx.Response(reply.status, request=request)
        raise httpx.HTTPStatusError(f"metadata answered HTTP {reply.status}", request=request, response=response)
    return reply.body


def _probe_metadata(url: str, headers: dict[str, str]) -> bool:
    """Auto-detect probe: ``True`` when the metadata server answers 200.

    No connection (the normal answer off that cloud) and a 4xx mean "not this
    provider". A server that answers but fails (5xx, 429) raises instead: falling
    through to the next provider - ultimately an ambient developer credential -
    because a real metadata service is having a bad moment would be fail-open.
    """
    try:
        with _metadata_client(IMDS_PROBE_TIMEOUT_S) as client, client.stream("GET", url, headers=headers) as resp:
            status = resp.status_code
    except httpx.HTTPError:
        return False
    if status == 429 or status >= 500:
        raise NexusWIFNotConfiguredError(
            f"WIF auto-detect: the metadata server answered HTTP {status}; refusing to fall through to "
            "another provider. Retry, or set WIFConfig.provider explicitly."
        )
    return status == 200


# ── developer: an already-issued session, no exchange ────────────────────────


def _user_config_dir() -> str | None:
    """Mirror Go's ``os.UserConfigDir()`` - the CLI writes the credentials file
    under ``<that>/westyx``, so the two must agree exactly or macOS misses it.
    """
    if sys.platform == "win32":
        # os.environ upper-cases its keys on Windows, so this is the spelling
        # that resolves there; Go reads the same variable.
        return os.environ.get("APPDATA") or None
    if sys.platform == "darwin":
        home = os.environ.get("HOME")
        return f"{home}/Library/Application Support" if home else None
    xdg = os.environ.get("XDG_CONFIG_HOME")
    if xdg:
        return xdg
    home = os.environ.get("HOME")
    return f"{home}/.config" if home else None


def _dev_credentials_path() -> str | None:
    base = _user_config_dir()
    if not base:
        return None
    return os.path.join(base, "westyx", DEV_CREDENTIALS_FILENAME)


def _endpoint_key(url: str) -> str:
    """Normalise an endpoint to ``host:port`` for entry matching.

    ``urlsplit`` normalises nothing: ``https://x:443`` keeps its port and
    ``netloc`` keeps its case. So the port is defaulted from the scheme - which
    makes ``https://x`` and ``https://x:443`` the same service and keeps
    ``:8443`` and ``:9443`` apart - and the host comes from ``hostname``, which
    is already lowercased.
    """
    trimmed = url.strip()
    parts = urlsplit(trimmed)
    host = (parts.hostname or "").lower()
    if not host:
        return trimmed.rstrip("/").lower()
    try:
        port = parts.port
    except ValueError:  # a non-numeric port; nothing sane to compare
        return trimmed.rstrip("/").lower()
    scheme = parts.scheme.lower()
    if port is None:
        port = 80 if scheme == "http" else 443
    # The origin, scheme included: an entry for https://x:443 must never serve http://x:443.
    return f"{scheme}://{host}:{port}"


def _load_dev_entries(path: str) -> list[dict[str, Any]]:
    """Read and validate dev-credentials.json. Returns [] when absent."""
    if not os.path.lexists(path):
        return []
    text = read_token_file(path, "developer credentials", max_bytes=DEV_CREDENTIALS_MAX_BYTES, private=True)
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise NexusWIFNotConfiguredError(f"reading {path}: not valid JSON") from exc
    if not isinstance(data, dict):
        return []
    raw = data.get("credentials")
    if not isinstance(raw, list):
        return []
    return [e for e in raw if isinstance(e, dict)]


def _entry_expires_at(entry: Mapping[str, Any]) -> float:
    """Epoch seconds for an entry's expires_at; 0.0 when unreadable (= expired).

    The CLI writes Go's RFC 3339 Nano, which keeps the writer's offset and may
    carry nanoseconds - so ``Z``, ``+02:00`` and a 9-digit fraction all arrive.
    ``fromisoformat`` accepts all three on 3.11, the oldest supported version.
    """
    value = entry.get("expires_at")
    if not isinstance(value, str):
        return 0.0
    try:
        moment = datetime.fromisoformat(value.strip())
    except ValueError:
        return 0.0
    # The CLI always writes an offset, but a hand-edited file may omit one, and
    # a naive datetime would be read in local time and mis-date the expiry.
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    return moment.timestamp()


def _developer_session(base_url: str) -> DeveloperSession:
    """Resolve an already-issued Nexus session token. Raises when none is usable.

    $WESTYX_DEV_TOKEN wins over the credentials file. Only 'token' and
    'expires_at' are ever read from an entry - never any Keycloak credential.

    An entry already inside the client's pre-emptive refresh window is refused:
    accepting one would install a session the next request immediately refreshes,
    re-reading the file on every call until it truly expires.
    """
    env_value = os.environ.get(DEV_TOKEN_ENV) or ""
    if env_value.strip():
        try:
            env_token = valid_token(env_value, f"${DEV_TOKEN_ENV}")
        except NexusWIFTokenExchangeFailedError as exc:
            raise NexusWIFNotConfiguredError(f"${DEV_TOKEN_ENV} is not a usable token: {exc}") from exc
        # No expiry is available for an env-supplied token, so it is given a
        # short nominal life; each refresh re-reads the variable, and a genuinely
        # expired token surfaces as the server's 401.
        return DeveloperSession(
            token=env_token,
            expires_at=_clock.wall() + DEV_ENV_TOKEN_NOMINAL_TTL_S,
            origin=f"${DEV_TOKEN_ENV}",
        )

    path = _dev_credentials_path()
    if not path:
        raise NexusWIFNotConfiguredError(
            "developer WIF: no user config directory; set "
            f"${DEV_TOKEN_ENV} or run 'westyx dev setup --service=<name>'."
        )
    entries = _load_dev_entries(path)
    wanted = _endpoint_key(base_url)
    matching = [e for e in entries if _endpoint_key(str(e.get("endpoint", ""))) == wanted]
    if not matching:
        raise NexusWIFNotConfiguredError(
            f"developer WIF: no credential in {path} for {wanted}. "
            "Run 'westyx dev setup --service=<name>'."
        )
    usable_from = _clock.wall() + SESSION_REFRESH_WINDOW_S
    fresh = [
        e for e in matching if _entry_expires_at(e) > usable_from and str(e.get("token", ""))
    ]
    if not fresh:
        name = str(matching[0].get("service_name", "")) or "<name>"
        raise NexusWIFNotConfiguredError(
            f"developer WIF credentials for {wanted} have expired. "
            f"Run 'westyx dev setup --service={name}' to renew."
        )
    best = max(fresh, key=_entry_expires_at)
    try:
        token = valid_token(best["token"], "developer credential token")
    except NexusWIFTokenExchangeFailedError as exc:
        raise NexusWIFNotConfiguredError(f"developer WIF credentials in {path} carry an invalid token") from exc
    return DeveloperSession(
        token=token,
        expires_at=_entry_expires_at(best),
        origin=path,
    )


def _developer_available(base_url: str) -> bool:
    """Auto-detect probe: is a usable developer credential present?

    Never raises - auto-detect must fall through to its own summary error, not
    to a provider-specific one. An explicit provider="developer" goes through
    _developer_session and does get the specific message.
    """
    try:
        _developer_session(base_url)
    except NexusWIFNotConfiguredError:
        return False
    return True


# ── aws_iam: signed STS GetCallerIdentity ────────────────────────────────────


def _aws_iam_source(cfg: WIFConfig, base_host: str) -> ExchangeSource:
    """Build the exchange source for the ``aws_iam`` provider.

    Resolves the AWS credential + region chain via botocore once (the session
    caches and auto-refreshes rotating credentials), then returns a source that
    signs a FRESH STS GetCallerIdentity request on every refresh so the SigV4
    timestamp stays inside STS's ~15-minute validity window. The request is
    never sent to AWS - Nexus replays it.

    botocore is an optional dependency (the ``aws-iam`` extra). When it is
    missing we raise an actionable error naming the exact install command.
    """
    server_id = (base_host or "").strip()
    if not server_id:
        raise NexusWIFNotConfiguredError(
            "The aws_iam provider could not derive the server-id from the "
            "BaseURL host."
        )

    try:
        from botocore.session import get_session
    except ImportError as exc:
        raise NexusWIFNotConfiguredError(
            "The aws_iam WIF provider requires botocore. Install it with: "
            "pip install 'westyx-nexus-sdk[aws-iam]'"
        ) from exc

    session = get_session()

    # Region resolution, in AWS's documented precedence:
    #   1. explicit WIFConfig.aws_region
    #   2. AWS_REGION env var (botocore's get_config_variable reads only
    #      AWS_DEFAULT_REGION, so AWS_REGION is checked explicitly first)
    #   3. the standard botocore chain (AWS_DEFAULT_REGION, shared config)
    #   4. the EC2 IMDS instance region (plain EC2 does not export AWS_REGION)
    region = (cfg.aws_region or "").strip()
    if not region:
        region = (os.environ.get("AWS_REGION") or "").strip()
    if not region:
        region = (session.get_config_variable("region") or "").strip()
    if not region:
        region = _ec2_imds_region()
    if not region:
        raise NexusWIFNotConfiguredError(
            "No AWS region configured for aws_iam - set WIFConfig.aws_region or "
            "the standard AWS region configuration (AWS_REGION / shared config / "
            "instance metadata)."
        )
    _require_commercial_region(region)

    credentials = session.get_credentials()
    if credentials is None:
        raise NexusWIFNotConfiguredError(
            "No AWS credentials available for aws_iam - configure the standard "
            "AWS credential chain (env, shared config, task role, or instance "
            "profile)."
        )

    def build() -> dict[str, Any]:
        return _sign_aws_iam_payload(credentials, region, server_id)

    return build


def _require_commercial_region(region: str) -> None:
    """Whatever source produced it, the region must name a commercial AWS region."""
    if not _AWS_REGION.fullmatch(region) or region.startswith(_REFUSED_AWS_PARTITIONS):
        raise NexusWIFNotConfiguredError(
            "aws_region must be a commercial AWS region such as 'eu-central-1'; "
            "China, ISO and EU Sovereign partitions are not supported"
        )


def _ec2_imds_region() -> str:
    """Best-effort EC2 IMDS region lookup (IMDSv2). Plain EC2 does not export
    AWS_REGION; the instance's own region is available from the metadata
    service. Returns "" when IMDS is unreachable (i.e. not on EC2).
    """
    try:
        token = _metadata_request(
            "PUT", f"{EC2_IMDS_BASE}/latest/api/token",
            headers={"X-aws-ec2-metadata-token-ttl-seconds": "60"}, timeout=IMDS_PROBE_TIMEOUT_S,
        )
        # IMDSv2 only: no unauthenticated v1 fallback when the session token is refused.
        if token.status != 200 or not token.body:
            return ""
        resp = _metadata_request(
            "GET", f"{EC2_IMDS_BASE}/latest/meta-data/placement/region",
            headers={"X-aws-ec2-metadata-token": token.body.decode("ascii", "replace").strip()},
            timeout=IMDS_PROBE_TIMEOUT_S,
        )
    except (httpx.HTTPError, NexusWIFNotConfiguredError):
        return ""
    return resp.body.decode("ascii", "replace").strip()[:64] if resp.status == 200 else ""


def _sign_aws_iam_payload(credentials: Any, region: str, server_id: str) -> dict[str, Any]:
    """SigV4-sign a GetCallerIdentity request bound to ``server_id`` and return
    the token-exchange body. Retrieves the current (possibly rotated)
    credentials, signs with botocore's ``SigV4Auth``, and copies the signed
    header set into the payload. Never sends the request to AWS.
    """
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest

    frozen = credentials.get_frozen_credentials()
    host = f"sts.{region}.amazonaws.com"
    body_bytes = AWS_STS_BODY.encode(_UTF8)

    # The server-id header is set BEFORE signing so it is inside the SigV4
    # signature - a captured request cannot be replayed against a different
    # Nexus deployment. Host + Content-Length are signed too (botocore includes
    # them in SignedHeaders); the backend replays every header we send.
    headers = {
        "Content-Type": "application/x-www-form-urlencoded",
        "Content-Length": str(len(body_bytes)),
        "Host": host,
        AWS_IAM_SERVER_ID_HEADER: server_id,
    }
    request = AWSRequest(method="POST", url=f"https://{host}/", data=body_bytes, headers=headers)
    try:
        SigV4Auth(frozen, "sts", region).add_auth(request)
    except Exception as exc:  # botocore may raise on malformed credentials
        raise NexusWIFTokenExchangeFailedError("signing STS request failed") from exc

    # net/http-style stacks carry Host out-of-band; here httpx would too, so the
    # backend-required Host key is copied into the JSON map explicitly.
    signed_headers = dict(request.headers)
    signed_headers.setdefault("Host", host)

    return {
        "provider": WIF_PROVIDER_AWS_IAM,
        "aws_sts_request": {
            "headers": signed_headers,
            "body": AWS_STS_BODY,
        },
    }


# ── expires_in clamping (finding E) ──────────────────────────────────────────

# A missing/zero/negative expires_in in the token-exchange response would set
# expires_at = now, so every subsequent call re-exchanges (a refresh storm). We
# floor to a sane minimum and clamp absurd values. The floor is set above the
# pre-emptive refresh window (SESSION_REFRESH_WINDOW_S) so a floored
# session is not immediately "expiring soon" - otherwise the storm would just
# throttle to once per window instead of being eliminated.
MIN_EXPIRES_IN_S = 120.0
MAX_EXPIRES_IN_S = 24.0 * 60.0 * 60.0  # 24 hours


def clamp_expires_in(raw: object) -> float:
    """Clamp a token-exchange ``expires_in`` (seconds) into a sane range.

    Missing/zero/negative/non-numeric values floor to :data:`MIN_EXPIRES_IN_S`;
    absurdly large values are capped at :data:`MAX_EXPIRES_IN_S`. This prevents
    a refresh storm from a malformed response.
    """
    if isinstance(raw, bool):
        return MIN_EXPIRES_IN_S
    try:
        value = float(raw)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        value = 0.0
    if not math.isfinite(value) or value <= 0:
        return MIN_EXPIRES_IN_S
    if value < MIN_EXPIRES_IN_S:
        return MIN_EXPIRES_IN_S
    if value > MAX_EXPIRES_IN_S:
        return MAX_EXPIRES_IN_S
    return value


def _is_awaitable(value: object) -> TypeGuard[Awaitable[Any]]:
    return inspect.isawaitable(value)
