"""One bounded way to talk to Nexus: size caps, an end-to-end deadline, no compression,
no cookies, the SDK header, and one status-to-exception mapping.
"""

from __future__ import annotations

import asyncio
import contextlib
import importlib
import ipaddress
import os
import re
import ssl
import stat
from collections.abc import AsyncIterator, Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from http.cookiejar import CookieJar, DefaultCookiePolicy

import httpx

from . import _clock, _jsonsafe
from ._version import SDK_HEADER, SDK_HEADER_VALUE
from .errors import (
    AB_ADDON_NOT_ACTIVE_CODE,
    ENVIRONMENT_DISABLED_CODE,
    PUBLIC_KEY_SECRETS_CODE,
    SERVICE_LOCKED_CODE,
    TENANT_DELETED_CODE,
    NexusAbAddonNotAvailableError,
    NexusApiError,
    NexusBillingError,
    NexusEnvironmentDisabledError,
    NexusError,
    NexusNotFoundError,
    NexusPublicKeyError,
    NexusQuarantinedError,
    NexusRateLimitedError,
    NexusResponseMalformedError,
    NexusResponseTooLargeError,
    NexusServiceLockedError,
    NexusSessionExpiredError,
    NexusTenantDeletedError,
    NexusUnauthorizedError,
)

SYNC_MAX_BYTES = 16 * 1024 * 1024
EXCHANGE_MAX_BYTES = 1024 * 1024
EVALUATE_MAX_BYTES = 1024 * 1024
WRITE_MAX_BYTES = 64 * 1024
ERROR_BODY_BYTES = 4096
MAX_CA_CERT_BYTES = 10 * 1024 * 1024
_PEM_CERT_MARKER = b"-----BEGIN CERTIFICATE-----"
_QUARANTINE_MAX_S = 24 * 60 * 60.0
_QUARANTINE_MIN_S = 5.0
_RETRY_AFTER_MIN_S = 5.0
_RETRY_AFTER_MAX_S = 300.0
_MAX_REASON = 256
_IDENTITY = "identity"
# The leading "error" member of a JSON object, for a body cut at ERROR_BODY_BYTES.
_ERROR_PREFIX = re.compile(r'^\s*\{\s*"error"\s*:\s*("(?:[^"\\]|\\.){1,128}")')


class DeadlineExceeded(httpx.TimeoutException):
    """The whole exchange - headers and body - outlived its end-to-end deadline."""

    def __init__(self) -> None:
        super().__init__("nexus: request exceeded its end-to-end deadline")


@dataclass(frozen=True, slots=True)
class Reply:
    status: int
    headers: httpx.Headers
    body: bytes


def is_loopback_host(hostname: str) -> bool:
    """Return ``True`` for a loopback hostname, where plain http is allowed in dev/tests.

    Takes ``SplitResult.hostname`` (lowercased, no port, no IPv6 brackets) - never
    the raw ``netloc``, whose userinfo would otherwise decide the answer.
    Covers ``localhost``, IPv4 loopback (``127.0.0.0/8``), and IPv6 ``::1``.
    """
    if hostname == "localhost":
        return True
    try:
        return ipaddress.ip_address(hostname).is_loopback
    except ValueError:
        return False


def sdk_headers(extra: Mapping[str, str] | None = None) -> dict[str, str]:
    """Headers every Nexus request carries, plus ``extra``."""
    return {SDK_HEADER: SDK_HEADER_VALUE, "Accept-Encoding": _IDENTITY, **(extra or {})}


def no_cookies() -> CookieJar:
    """A jar whose policy stores nothing and returns nothing."""
    return CookieJar(policy=DefaultCookiePolicy(allowed_domains=[]))


def _read_ca_cert_checked(ca_cert_file: str, source: str) -> bytes:
    """Open non-blockingly and verify a regular, bounded PEM file."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(ca_cert_file, flags)
    except OSError as ex:
        raise ValueError(f"{source} could not be read: {ex.strerror or 'I/O error'}") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f"{source} must be a regular file")
        if info.st_size > MAX_CA_CERT_BYTES:
            raise ValueError(f"{source} exceeds {MAX_CA_CERT_BYTES} bytes")
        buf = bytearray()
        while chunk := os.read(fd, 65536):
            buf += chunk
            if len(buf) > MAX_CA_CERT_BYTES:
                raise ValueError(f"{source} exceeds {MAX_CA_CERT_BYTES} bytes")
        return bytes(buf)
    except OSError as ex:
        raise ValueError(f"{source} could not be read: {ex.strerror or 'I/O error'}") from None
    finally:
        os.close(fd)


def _env_ssl_context() -> ssl.SSLContext | bool:
    """Preserve SSL_CERT_FILE / SSL_CERT_DIR when httpx trust_env is disabled."""
    env_cert_file = os.environ.get("SSL_CERT_FILE", "").strip()
    if env_cert_file:
        try:
            return ssl.create_default_context(cafile=env_cert_file)
        except (OSError, ssl.SSLError):
            raise ValueError("SSL_CERT_FILE could not be loaded") from None
    env_cert_dir = os.environ.get("SSL_CERT_DIR", "").strip()
    if env_cert_dir:
        try:
            return ssl.create_default_context(capath=env_cert_dir)
        except (OSError, ssl.SSLError):
            raise ValueError("SSL_CERT_DIR could not be loaded") from None
    return True


def build_ssl_context(
    ca_cert_file: str | None,
    *,
    source: str = "ca_cert_file",
    honor_env_certs: bool = False,
) -> ssl.SSLContext | bool:
    """Return an ``SSLContext`` augmenting default roots with ``ca_cert_file``, or ``True``."""
    if ca_cert_file is None:
        return _env_ssl_context() if honor_env_certs else True
    data = _read_ca_cert_checked(ca_cert_file, source)
    if _PEM_CERT_MARKER not in data:
        raise ValueError(f"{source} contains no PEM certificate")
    ctx = ssl.create_default_context()
    # Skip certifi when SSL_CERT_FILE / SSL_CERT_DIR is set so env trust configuration is not widened.
    if not os.environ.get("SSL_CERT_FILE", "").strip() and not os.environ.get("SSL_CERT_DIR", "").strip():
        with contextlib.suppress(ImportError, OSError, ssl.SSLError):
            certifi = importlib.import_module("certifi")
            where = getattr(certifi, "where", None)
            if callable(where):
                ca_bundle = where()
                if isinstance(ca_bundle, str) and ca_bundle:
                    ctx.load_verify_locations(cafile=ca_bundle)
    try:
        ctx.load_verify_locations(cafile=ca_cert_file)
    except (OSError, ssl.SSLError):
        raise ValueError(f"{source} contains invalid PEM certificate data") from None
    return ctx


def new_client(
    timeout: httpx.Timeout | float,
    *,
    proxy: str | None = None,
    verify: ssl.SSLContext | bool = True,
    trust_env: bool = True,
) -> httpx.Client:
    # follow_redirects stays off: a credential-bearing request must never replay its auth to another host.
    return httpx.Client(
        timeout=timeout,
        follow_redirects=False,
        cookies=no_cookies(),
        proxy=proxy,
        verify=verify,
        trust_env=trust_env,
    )


def new_async_client(
    timeout: httpx.Timeout | float,
    *,
    proxy: str | None = None,
    verify: ssl.SSLContext | bool = True,
    trust_env: bool = True,
) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        timeout=timeout,
        follow_redirects=False,
        cookies=no_cookies(),
        proxy=proxy,
        verify=verify,
        trust_env=trust_env,
    )


def require_identity(headers: httpx.Headers) -> None:
    """Refuse a compressed body: reading raw bytes keeps every size cap a real bound."""
    encodings = [e.strip().lower() for value in headers.get_list("content-encoding") for e in value.split(",")]
    if any(e and e != _IDENTITY for e in encodings):
        raise NexusResponseMalformedError("response used a Content-Encoding the SDK did not ask for")


def read_bounded(
    chunks: Iterable[bytes], *, limit: int, deadline: float, truncate: bool = False,
    now: Callable[[], float] | None = None,
) -> bytes:
    """At most ``limit`` bytes; past it raise (or stop, with ``truncate``); past ``deadline`` raise."""
    clock = now or _clock.monotonic
    buf = bytearray()
    for chunk in chunks:
        buf += chunk
        if len(buf) > limit:
            if truncate:
                return bytes(buf[:limit])
            raise NexusResponseTooLargeError(f"response exceeded {limit} bytes")
        if clock() > deadline:
            raise DeadlineExceeded()
    return bytes(buf)


async def read_bounded_async(chunks: AsyncIterator[bytes], *, limit: int, truncate: bool = False) -> bytes:
    buf = bytearray()
    async for chunk in chunks:
        buf += chunk
        if len(buf) > limit:
            if truncate:
                return bytes(buf[:limit])
            raise NexusResponseTooLargeError(f"response exceeded {limit} bytes")
    return bytes(buf)


def raw_chunks(resp: httpx.Response) -> Iterable[bytes]:
    """Undecoded body chunks (``require_identity`` has already refused compression)."""
    # A response built with its content already read (a mock transport) has no raw stream left.
    return [resp.content] if resp.is_stream_consumed else resp.iter_raw()


async def raw_chunks_async(resp: httpx.Response) -> AsyncIterator[bytes]:
    if resp.is_stream_consumed:
        yield resp.content
        return
    async for chunk in resp.aiter_raw():
        yield chunk


def _body_limit(status: int, cap: int) -> tuple[int, bool]:
    return (cap, False) if status < 300 else (ERROR_BODY_BYTES, True)


def send(
    http: httpx.Client, method: str, url: str, *, headers: Mapping[str, str],
    cap: int, timeout_s: float, json_body: object = None,
) -> Reply:
    """One request with a size cap and a ``2 x timeout_s`` deadline across headers and body."""
    deadline = _clock.monotonic() + 2 * timeout_s
    with http.stream(method, url, headers=sdk_headers(headers), json=json_body) as resp:
        require_identity(resp.headers)
        limit, truncate = _body_limit(resp.status_code, cap)
        body = read_bounded(raw_chunks(resp), limit=limit, deadline=deadline, truncate=truncate)
        return Reply(resp.status_code, resp.headers, body)


async def send_async(
    http: httpx.AsyncClient, method: str, url: str, *, headers: Mapping[str, str],
    cap: int, timeout_s: float, json_body: object = None,
) -> Reply:
    """The async twin of :func:`send`; the deadline is ``asyncio.timeout``."""
    try:
        async with (
            asyncio.timeout(2 * timeout_s),
            http.stream(method, url, headers=sdk_headers(headers), json=json_body) as resp,
        ):
            require_identity(resp.headers)
            limit, truncate = _body_limit(resp.status_code, cap)
            body = await read_bounded_async(raw_chunks_async(resp), limit=limit, truncate=truncate)
            return Reply(resp.status_code, resp.headers, body)
    except TimeoutError as ex:
        raise DeadlineExceeded() from ex


def json_object(body: bytes, what: str) -> Mapping[str, object]:
    data = _jsonsafe.loads(body or b"{}")
    if not isinstance(data, Mapping):
        raise NexusResponseMalformedError(f"{what} response root was not an object")
    return data


# ── Error mapping ────────────────────────────────────────────────────────────


def error_code(body: bytes) -> str | None:
    """The ``error`` field of a JSON error body (also from a body cut at the size cap)."""
    try:
        parsed = _jsonsafe.loads(body)
    except NexusError:
        parsed = _prefix_code(body)
    if isinstance(parsed, Mapping):
        parsed = parsed.get("error")
    return parsed if isinstance(parsed, str) and parsed else None


def _prefix_code(body: bytes) -> str | None:
    match = _ERROR_PREFIX.match(body.decode("utf-8", "replace"))
    if match is None:
        return None
    try:
        value = _jsonsafe.loads(match.group(1))
    except NexusError:
        return None
    return value if isinstance(value, str) else None


def parse_retry_after(header: str | None) -> float | None:
    """``Retry-After`` as delta-seconds or an RFC 9110 HTTP-date, clamped to [5, 300] s."""
    if not header:
        return None
    text = header.strip()
    if text.isascii() and text.isdigit():
        seconds = float(text)
    else:
        try:
            when = parsedate_to_datetime(text)
        except (TypeError, ValueError):
            return None
        if when.tzinfo is None:
            when = when.replace(tzinfo=UTC)
        seconds = (when - datetime.now(UTC)).total_seconds()
    if seconds <= 0:
        return None
    return max(_RETRY_AFTER_MIN_S, min(_RETRY_AFTER_MAX_S, seconds))


def clamp_quarantine_expiry(expires_at: datetime) -> datetime:
    """Keep a server-supplied quarantine deadline within [5 s, 24 h] from now."""
    now = datetime.now(UTC)
    return min(max(expires_at, now + timedelta(seconds=_QUARANTINE_MIN_S)), now + timedelta(seconds=_QUARANTINE_MAX_S))


def parse_quarantine_body(data: bytes) -> tuple[str, datetime] | None:
    """``(reason, expires_at)`` of a quarantine 429 body, or ``None`` for anything else."""
    try:
        body = _jsonsafe.loads(data[:ERROR_BODY_BYTES])
    except NexusError:
        return None
    if not isinstance(body, Mapping) or body.get("error") != "quarantined":
        return None
    reason, raw = body.get("reason"), body.get("expires_at")
    if not isinstance(reason, str) or not isinstance(raw, str):
        return None
    try:
        expires_at = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=UTC)
    return reason[:_MAX_REASON], clamp_quarantine_expiry(expires_at)


def _forbidden(op: str, code: str | None, *, ab_addon: bool) -> NexusError:
    if code == ENVIRONMENT_DISABLED_CODE:
        return NexusEnvironmentDisabledError(op)
    if code == PUBLIC_KEY_SECRETS_CODE:
        return NexusPublicKeyError()
    if ab_addon and code == AB_ADDON_NOT_ACTIVE_CODE:
        return NexusAbAddonNotAvailableError()
    return NexusApiError(op, 403, code)


def _too_many(reply: Reply) -> NexusError:
    quarantine = parse_quarantine_body(reply.body)
    if quarantine is not None:
        return NexusQuarantinedError(*quarantine)
    return NexusRateLimitedError(parse_retry_after(reply.headers.get("Retry-After")))


def api_error(
    op: str, reply: Reply, unauthorized: NexusUnauthorizedError | NexusSessionExpiredError,
    *, ab_addon: bool = False,
) -> NexusError:
    """One status-to-exception mapping for every endpoint; never carries the body."""
    status = reply.status
    code = error_code(reply.body)
    if status == 401:
        return unauthorized
    if status == 402:
        return NexusBillingError()
    if status == 403:
        return _forbidden(op, code, ab_addon=ab_addon)
    if status == 404:
        return NexusNotFoundError()
    if status == 410 and code == TENANT_DELETED_CODE:
        return NexusTenantDeletedError(op)
    if status == 423 and code == SERVICE_LOCKED_CODE:
        return NexusServiceLockedError(op)
    if status == 429:
        return _too_many(reply)
    return NexusApiError(op, status, code)
