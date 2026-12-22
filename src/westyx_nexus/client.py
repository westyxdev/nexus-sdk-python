"""Synchronous :class:`NexusClient` for the Westyx Nexus SDK.

Drop-in for any blocking Python application - Django views, Flask handlers,
CLI scripts, batch jobs. For asyncio code (FastAPI, aiohttp, asyncio scripts)
use :class:`~westyx_nexus.AsyncNexusClient` from ``westyx_nexus.async_client``.

Both clients share the same in-memory cache shape and SSE protocol; only the
I/O concurrency model differs.
"""

from __future__ import annotations

import atexit
import contextlib
import hashlib
import inspect
import math
import os
import secrets
import socket
import ssl
import stat
import tempfile
import threading
import weakref
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from types import TracebackType
from typing import Any, NoReturn, Protocol, Self, TypeVar, assert_never
from urllib.parse import SplitResult, quote, urlsplit, urlunsplit

import httpx

from . import _clock, _transport
from ._attributes import validated_attributes
from ._holds import HOLD_S, HaltReason, Holds, equal_jitter, holds_for
from ._snapshot import (
    _SSE_EVENT_TYPES,
    SecretEntry,
    SyncError,
    SyncSnapshot,
    new_sync_errors,
    parse_sync_errors,
    parse_sync_response,
)
from ._transport import ERROR_BODY_BYTES as _ERROR_BODY_BYTES
from ._transport import Reply
from .config import (
    CA_CERT_ENV,
    CLOSED_NETWORK_ENV,
    DEFAULT_PROXY_PORT,
    PROXY_PORT_ENV,
    PROXY_URL_ENV,
    SERVICE_ENDPOINT_ENV,
    NexusConfig,
    service_endpoint_from_env,
)
from .errors import (
    NexusClosedError,
    NexusError,
    NexusInitError,
    NexusPublicKeyError,
    NexusQuarantinedError,
    NexusRateLimitedError,
    NexusResponseMalformedError,
    NexusSecretNotFoundError,
    NexusServiceKindMismatchError,
    NexusSessionExpiredError,
    NexusUnauthorizedError,
    NexusWIFNotConfiguredError,
    NexusWIFTokenExchangeFailedError,
)
from .logger import (
    NexusLogger,
    StdlibNexusLogger,
    clean,
    contained_logger,
    report_startup,
    startup_summary,
)
from .observer import (
    FALLBACK_REASON_ENVIRONMENT_DISABLED,
    FALLBACK_REASON_MAX_ERRORS,
    FALLBACK_REASON_RATE_LIMITED,
    FALLBACK_REASON_SERVICE_LOCKED,
    NOOP_STREAM_OBSERVER,
    StreamObserver,
    _safe_call,
)
from .wif import (
    SESSION_REFRESH_WINDOW_S,
    ExchangeCredential,
    ExchangeSource,
    Session,
    SessionCredential,
    WIFCredential,
    WIFProvider,
    clamp_expires_in,
    resolve_credential,
    valid_token,
)

# ── Constants ────────────────────────────────────────────────────────────────

_SYNC_PATH = "/v1/sync"
_ON_FALLBACK = "on_fallback"
_ON_DISCONNECTED = "on_disconnected"
_UTF8 = "utf-8"
_EXCHANGE_SCOPE = "token-exchange"
_STREAM_SCOPE = "stream"
_STREAM_PATH = "/v1/stream"
_TOKEN_EXCHANGE_PATH = "/v1/auth/token-exchange"  # nosec B105  # noqa: S105
_EVALUATE_AB_PATH = "/v1/flags/evaluate-ab"
_SECRET_TYPE_FILE = "file"  # nosec B105  # noqa: S105
_CONTENT_TYPE_JSON = "application/json"
_FILE_SECRET_HASH_LEN = 16
_HEADER_API_KEY = "X-Nexus-API-Key"
_HEADER_AUTHORIZATION = "Authorization"
_HEADER_IF_NONE_MATCH = "If-None-Match"
_KEY_TYPE_SK = "sk"
_KEY_TYPE_PK = "pk"
_KIND_FRONTEND = "frontend"
_DEFAULT_TTL = 60.0
_DEFAULT_TIMEOUT_S = 10.0
_SSE_ACTIVE_TTL = 60.0
# SSE liveness deadline: 90 s tolerates two missed 30 s server keepalives.
_DEFAULT_STREAM_IDLE_TIMEOUT_S = 90.0
_MAX_STREAM_ERRORS = 3
# How long close() and disconnect_stream() wait for a stream or background worker to finish.
_CLOSE_JOIN_S = 5.0
_STREAM_STABLE_AFTER_S = 30.0
_SHUTTING_DOWN_CODE = "shutting_down"
_SHUTDOWN_DEFAULT_RETRY_S = 5.0
# auth_expiring renews the session at most this often, however many frames arrive.
_AUTH_EXPIRING_MIN_INTERVAL_S = 60.0
_BACKOFF_SECONDS = (1, 2, 4, 8, 16, 30)
_SSE_AUTH_EXPIRING = "auth_expiring"
# Defined in .wif, where the developer credential also needs it: an entry that
# would already be inside this window is refused rather than installed.
_SESSION_REFRESH_WINDOW_S = SESSION_REFRESH_WINDOW_S
_DEFAULT_POLLING_SCHEDULE_S = [5 * 60, 10 * 60, 20 * 60, 40 * 60, 60 * 60]
# Ceiling on a server-supplied quarantine deadline.
_QUARANTINE_MAX_S = 24 * 60 * 60.0
# Cap a single SSE line: httpx's line decoder has no bound, so a server that
# never emits a newline would buffer without limit. Event lines are tiny.
_MAX_SSE_LINE_BYTES = 256 * 1024

T = TypeVar("T")


def _resolve_polling_schedule(raw: int | list[int] | None) -> list[int]:
    """Resolve :attr:`NexusConfig.sse_reconnect_cooldown` to a schedule in seconds.

    Called once at construction, so a misconfigured value raises immediately
    with a message naming the offending input - rather than surfacing hours
    later inside the SSE reconnect path, where there is nothing useful the
    client can do about it.

    ``bool`` is rejected explicitly: it is a subclass of ``int``, so
    ``sse_reconnect_cooldown=True`` would otherwise be accepted as a
    one-minute interval.
    """
    if raw is None:
        return list(_DEFAULT_POLLING_SCHEDULE_S)  # return a copy
    if isinstance(raw, bool):
        raise ValueError(f"sse_reconnect_cooldown must be an int or list[int], got {raw!r}")
    entries = [raw] if isinstance(raw, int) else raw
    if not isinstance(entries, list) or not entries:
        raise ValueError(
            f"sse_reconnect_cooldown must be an int or a non-empty list[int], got {raw!r}"
        )
    for index, minutes in enumerate(entries):
        if isinstance(minutes, bool) or not isinstance(minutes, int) or minutes <= 0:
            raise ValueError(
                f"sse_reconnect_cooldown entry {index} must be a positive int of minutes, got {minutes!r}"
            )
    return [minutes * 60 for minutes in entries]


def _stream_timeout(timeout_seconds: float, idle_timeout_seconds: float) -> httpx.Timeout:
    """Timeout policy for the long-lived SSE client.

    ``read`` is a liveness deadline, not a cap on the stream's life: httpx
    applies it per read, so it measures the silence since the last byte and
    the server's keepalives reset it. ``read=None`` would let a connection
    reaped by a load balancer read as healthy forever. Firing raises
    ``httpx.ReadTimeout``, a transport error the reconnect loop handles. The
    other phases keep deadlines so a black-holed connect cannot hang.
    """
    return httpx.Timeout(
        connect=timeout_seconds,
        read=idle_timeout_seconds,
        write=timeout_seconds,
        pool=timeout_seconds,
    )


def _resolve_positive_seconds(option: str, value: float | None, default: float) -> float:
    """Resolve an optional seconds-valued option; reject what cannot be meant.

    ``None`` means "use the default". Zero, negatives, ``NaN``, infinities and
    ``bool`` (``True`` is an ``int``) raise ``ValueError`` naming the option.
    """
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise ValueError(f"{option} must be a positive number of seconds, got {value!r}")
    if not math.isfinite(value) or value <= 0:
        raise ValueError(f"{option} must be a positive, finite number of seconds, got {value!r}")
    return float(value)


def _validate_api_key(api_key: object) -> str:
    """Refuse a key no header can carry safely; the message never echoes it."""
    if not isinstance(api_key, str):
        raise ValueError("api_key must be a str")
    if api_key and not all("!" <= ch <= "~" for ch in api_key):
        raise ValueError(
            "api_key contains whitespace or a character outside visible ASCII - "
            "check how the key was copied into the configuration"
        )
    return api_key


def _polling_schedule_at(schedule: list[int], attempt: int) -> int:
    return schedule[min(attempt, len(schedule) - 1)]


def _file_secret_hash(value: str) -> str:
    """Stable short identifier for a ``file``-type secret value.

    Used as part of the on-disk filename so that distinct versions of the
    same secret produce distinct paths. The first 16 hex chars of a SHA-256
    digest is enough to avoid collisions in practice while keeping the path
    short.
    """
    return hashlib.sha256(value.encode(_UTF8)).hexdigest()[:_FILE_SECRET_HASH_LEN]


def _file_secret_name(key: str, value: str) -> str:
    """Hash-derived filename: neither key nor value is recoverable from a
    listing, and distinct values get distinct paths. Per-client isolation
    comes from the manager's directory, not the name.
    """
    key_hash = hashlib.sha256(key.encode(_UTF8)).hexdigest()[:_FILE_SECRET_HASH_LEN]
    return f"{key_hash}-{_file_secret_hash(value)}"


def _write_secret_file(path: Path, value: str) -> None:
    """Write a secret readable only by the owning user (0600), atomically.

    The value is staged under a random name with ``O_EXCL | O_NOFOLLOW`` - so the
    mode is a guarantee and a planted file or symlink is never written through -
    flushed to disk, then renamed over ``path``. A failed write removes its
    staged file and leaves whatever was at ``path`` untouched. ``O_NOFOLLOW`` is
    absent on Windows, where the file inherits the temp directory ACL.
    """
    staged = path.with_name(f".{path.name}.{secrets.token_hex(8)}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(staged, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(value.encode(_UTF8))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(staged, path)
    except BaseException:
        _safe_unlink(staged)
        raise


class _FileSecretManager:
    """Maintain on-disk copies of ``file``-type secrets.

    Each manager owns a private ``0700`` directory, created lazily on the
    first ``file``-typed secret (a client that never sees one leaves nothing
    on disk), so cross-client isolation is structural. After :meth:`cleanup`
    nothing is ever written again, and a manager inherited across ``fork()``
    never touches the parent's files. Thread-safe; shared by both clients.
    """

    def __init__(self) -> None:
        # key -> (value_hash, path)
        self._entries: dict[str, tuple[str, Path]] = {}
        self._lock = threading.Lock()
        self._dir: Path | None = None
        # (st_dev, st_ino) of the directory mkdtemp created: a path that vanished and came back is not ours.
        self._dir_identity: tuple[int, int] | None = None
        self._closed = False
        self._inherited = False

    def _ensure_dir_locked(self) -> Path:
        """Lazily create the private directory (``mkdtemp``: 0700, unguessable
        name); a directory a temp cleaner removed is created again. Caller holds the lock.
        """
        if self._dir is not None and not self._dir_is_ours_locked():
            # Removed by a temp cleaner, or replaced: drop every entry that pointed into it.
            self._dir = None
            self._entries.clear()
        if self._dir is None:
            self._dir = Path(tempfile.mkdtemp(prefix="nexus-"))
            info = os.lstat(self._dir)
            self._dir_identity = (info.st_dev, info.st_ino)
            _register_manager(self)
        return self._dir

    def _dir_is_ours_locked(self) -> bool:
        """The same real directory mkdtemp made: not a symlink, same inode, owner and 0700."""
        if self._dir is None:
            return False
        try:
            info = os.lstat(self._dir)
        except OSError:
            return False
        if not stat.S_ISDIR(info.st_mode) or (info.st_dev, info.st_ino) != self._dir_identity:
            return False
        return os.name == "nt" or (info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700)

    def update(self, entries: Mapping[str, SecretEntry]) -> None:
        """Sync the on-disk state to ``secrets``.

        Writes new/changed ``file``-type secrets (and any whose file has gone),
        removes any tracked entry whose key is no longer present (or whose type
        flipped away from ``file``). A write that fails keeps the previous file.
        """
        with self._lock:
            if self._closed or self._inherited:
                return
            seen: set[str] = set()
            for key, entry in entries.items():
                if entry.type == _SECRET_TYPE_FILE:
                    seen.add(key)
                    self._sync_entry_locked(key, entry.value)
            for key in self._entries.keys() - seen:
                _, path = self._entries.pop(key)
                _safe_unlink(path)

    def _sync_entry_locked(self, key: str, value: str) -> None:
        digest = _file_secret_hash(value)
        try:
            directory = self._ensure_dir_locked()
        except OSError:
            return
        prior = self._entries.get(key)
        if prior is not None and prior[0] == digest and prior[1].is_file():
            return
        try:
            new_path = directory / _file_secret_name(key, value)
            _write_secret_file(new_path, value)
        except OSError:
            return  # the previous file keeps serving; the next sync retries
        if prior is not None and prior[1] != new_path:
            _safe_unlink(prior[1])
        self._entries[key] = (digest, new_path)

    def path_for(self, key: str) -> str | None:
        with self._lock:
            entry = self._entries.get(key)
            return str(entry[1]) if entry is not None else None

    def cleanup(self) -> None:
        """Remove every materialised file and the directory, and write nothing afterwards. Idempotent."""
        with self._lock:
            self._closed = True
            if self._inherited:
                return
            if self._dir is not None and self._dir_is_ours_locked():
                for _, path in self._entries.values():
                    _safe_unlink(path)
            self._entries.clear()
            if self._dir is not None and self._dir_is_ours_locked():
                with contextlib.suppress(OSError):
                    for leftover in self._dir.iterdir():
                        _safe_unlink(leftover)
                    self._dir.rmdir()
                self._dir = None
                _deregister_manager(self)

    def disown_after_fork(self) -> None:
        """In a forked child: the files belong to the parent, so this manager never touches them."""
        self._lock = threading.Lock()
        self._inherited = True


# ── Process-exit backstop and fork safety ────────────────────────────────────
#
# One process-level atexit hook serves a weakly-held registry of live
# managers (it can never keep a client alive); close() cleans up, which
# deregisters. Deliberately NOT a signal handler: a library installing
# signal.signal(SIGINT/SIGTERM) would silently change how the application
# responds to Ctrl-C - a signal-terminated process may still leave files
# behind, and they are 0600 (persistence, not exposure). Across fork() the
# child disowns every inherited manager, so a worker exiting never removes
# the files its parent and siblings are serving.

_EXIT_LOCK = threading.Lock()
_LIVE_MANAGERS: weakref.WeakSet[_FileSecretManager] = weakref.WeakSet()
_LIVE_CLIENTS: weakref.WeakSet[Any] = weakref.WeakSet()
_exit_hook_installed = False


def _register_manager(manager: _FileSecretManager) -> None:
    global _exit_hook_installed  # noqa: PLW0603 -- module-level once-only atexit installation
    with _EXIT_LOCK:
        _LIVE_MANAGERS.add(manager)
        if not _exit_hook_installed:
            atexit.register(_cleanup_live_managers)
            _exit_hook_installed = True


def _deregister_manager(manager: _FileSecretManager) -> None:
    with _EXIT_LOCK:
        _LIVE_MANAGERS.discard(manager)


def _register_client(client: object) -> None:
    with _EXIT_LOCK:
        _LIVE_CLIENTS.add(client)


def _cleanup_live_managers() -> None:
    """atexit backstop: remove secrets a process left behind without close().

    Copies the registry first - cleanup() re-enters it to deregister.
    """
    with _EXIT_LOCK:
        managers = list(_LIVE_MANAGERS)
    for manager in managers:
        manager.cleanup()


def _before_fork() -> None:
    _EXIT_LOCK.acquire()  # no other thread may hold it across the fork


def _after_fork_in_parent() -> None:
    _EXIT_LOCK.release()


def _after_fork_in_child() -> None:
    """Only the forking thread exists here: replace the lock, disown inherited files, reset clients."""
    global _EXIT_LOCK  # noqa: PLW0603 -- the inherited lock may be held by a thread that no longer exists
    _EXIT_LOCK = threading.Lock()
    managers, clients = list(_LIVE_MANAGERS), list(_LIVE_CLIENTS)
    _LIVE_MANAGERS.clear()
    for manager in managers:
        manager.disown_after_fork()
    for client in clients:
        client._after_fork_in_child()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(before=_before_fork, after_in_parent=_after_fork_in_parent, after_in_child=_after_fork_in_child)


def _safe_unlink(path: Path) -> None:
    try:
        path.unlink()
    except FileNotFoundError:
        pass
    except OSError:
        # Best-effort cleanup; nothing actionable for the SDK.
        pass


_is_loopback_host = _transport.is_loopback_host


_ALLOWED_SCHEMES = frozenset({"http", "https"})


def _require_bare_origin(parts: SplitResult, source: str) -> str:
    """Return the hostname of an origin-only URL; refuse everything else, never echoing it."""
    if parts.scheme.lower() not in _ALLOWED_SCHEMES:
        raise ValueError(f"{source} must be an http:// or https:// URL")
    if not parts.hostname:
        raise ValueError(f"{source} has no host")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise ValueError(f"{source} must not carry credentials (user:password@)")
    if parts.path not in {"", "/"} or parts.query or parts.fragment:
        raise ValueError(f"{source} must be the service origin only - no path, query or fragment")
    try:
        _ = parts.port
    except ValueError:
        raise ValueError(f"{source} has an invalid port") from None
    return parts.hostname


def _resolve_base_url(value: object) -> tuple[str, str]:
    """Return the endpoint and the name of its source: the field, else the variable."""
    if value is not None and not isinstance(value, str):
        raise TypeError(f"base_url must be a str, got {type(value).__name__}")
    if value:
        return value, "base_url"
    from_env = service_endpoint_from_env()
    if from_env:
        return from_env, SERVICE_ENDPOINT_ENV
    raise ValueError(f"base_url is required - pass it in NexusConfig or set {SERVICE_ENDPOINT_ENV}")


def _normalise_base(base_url: str, source: str = "base_url") -> tuple[str, str]:
    parts = urlsplit(base_url)
    hostname = _require_bare_origin(parts, source)
    # Credentials travel on every request and must not go over cleartext: plain
    # http only for loopback (localhost / 127.0.0.0/8 / ::1) in dev.
    scheme = parts.scheme.lower()
    if scheme != "https" and not _is_loopback_host(hostname):
        raise ValueError(
            f"{source} must use https://; plain http "
            "is only allowed for loopback hosts (localhost / 127.0.0.0/8 / ::1)"
        )
    base = urlunsplit((scheme, parts.netloc.lower(), "", "", ""))
    # The server-id must be the authority this client's own requests carry in
    # their Host header, because that is what the backend compares the signed
    # X-Nexus-Server-ID against. httpx computes it: it drops the scheme's
    # default port and any userinfo, and keeps a real port.
    return base, httpx.URL(base).netloc.decode()


@dataclass(frozen=True, slots=True)
class _Endpoints:
    """The resolved per-deployment URLs and Host authority."""

    base_url: str
    sync_url: str
    stream_url: str
    token_exchange_url: str
    evaluate_ab_url: str
    host: str


def _build_endpoints(base_url: str, source: str) -> _Endpoints:
    base, host = _normalise_base(base_url, source)
    return _Endpoints(
        base_url=base,
        sync_url=base + _SYNC_PATH,
        stream_url=base + _STREAM_PATH,
        token_exchange_url=base + _TOKEN_EXCHANGE_PATH,
        evaluate_ab_url=base + _EVALUATE_AB_PATH,
        host=host,
    )


def _detect_key_type(api_key: str) -> str:
    return _KEY_TYPE_PK if api_key.startswith("wxp_") else _KEY_TYPE_SK


_ClientT = TypeVar("_ClientT")


_TRUE_VALUES = frozenset({"true", "1"})
_FALSE_VALUES = frozenset({"false", "0"})


def _resolve_proxy_port(value: object) -> int:
    if value is not None:
        if isinstance(value, bool) or not isinstance(value, int) or not (1 <= value <= 65535):
            raise ValueError("proxy_port must be an integer between 1 and 65535")
        return value
    raw = os.environ.get(PROXY_PORT_ENV, "").strip()
    if not raw:
        return DEFAULT_PROXY_PORT
    if not (raw.isascii() and raw.isdigit()):
        raise ValueError(f"{PROXY_PORT_ENV} must be an integer between 1 and 65535")
    port = int(raw)
    if not (1 <= port <= 65535):
        raise ValueError(f"{PROXY_PORT_ENV} must be an integer between 1 and 65535")
    return port


def _resolve_closed_network(value: object) -> bool:
    if value is not None:
        if not isinstance(value, bool):
            raise ValueError(f"closed_network must be a bool, got {value!r}")
        return value
    raw = os.environ.get(CLOSED_NETWORK_ENV, "").strip().lower()
    if not raw:
        return False
    if raw in _TRUE_VALUES:
        return True
    if raw in _FALSE_VALUES:
        return False
    raise ValueError(f"{CLOSED_NETWORK_ENV} must be a boolean")


def _normalise_proxy_url(raw: str, source: str) -> str:
    if any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in raw):
        raise ValueError(f"{source} contains invalid characters")
    try:
        parts = urlsplit(raw)
    except ValueError:
        raise ValueError(f"{source} is not a valid URL") from None
    if parts.scheme.lower() != "http":
        raise ValueError(f"{source} must use http://")
    if not parts.hostname:
        raise ValueError(f"{source} has no host")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise ValueError(f"{source} must not carry credentials (user:password@)")
    if parts.path not in {"", "/"} or parts.query or parts.fragment or "?" in raw or "#" in raw:
        raise ValueError(f"{source} must be an origin-only http:// URL - no path, query or fragment")
    try:
        port = parts.port
    except ValueError:
        raise ValueError(f"{source} has an invalid port") from None
    if port is not None and not (1 <= port <= 65535):
        raise ValueError(f"{source} has an invalid port")
    normalised = urlunsplit(("http", parts.netloc.lower(), "", "", ""))
    try:
        httpx.URL(normalised)
    except httpx.InvalidURL:
        raise ValueError(f"{source} is not a valid URL") from None
    return normalised


def _optional_trimmed_str(value: object, field_name: str) -> str:
    if value is not None and not isinstance(value, str):
        raise TypeError(f"{field_name} must be a str, got {type(value).__name__}")
    return value.strip() if value else ""


def _resolve_effective_proxy_url(
    config: NexusConfig,
    *,
    effective_closed: bool,
    effective_port: int,
) -> str | None:
    explicit_proxy_url = _optional_trimmed_str(config.proxy_url, "proxy_url")
    if explicit_proxy_url and config.closed_network is False:
        raise ValueError("proxy_url cannot be set when closed_network is False")
    if config.closed_network is False:
        return None
    if explicit_proxy_url:
        return _normalise_proxy_url(explicit_proxy_url, "proxy_url")
    env_proxy_url = os.environ.get(PROXY_URL_ENV, "").strip()
    if env_proxy_url:
        return _normalise_proxy_url(env_proxy_url, PROXY_URL_ENV)
    if effective_closed:
        return f"http://127.0.0.1:{effective_port}"
    return None


def _resolve_ca_cert_source(value: object) -> tuple[str | None, str]:
    explicit_ca = _optional_trimmed_str(value, "ca_cert_file")
    if explicit_ca:
        return explicit_ca, "ca_cert_file"
    env_ca = os.environ.get(CA_CERT_ENV, "").strip()
    return (env_ca or None), CA_CERT_ENV


def _resolve_network_settings(
    config: NexusConfig,
    *,
    base_url: str,
    endpoint_source: str,
) -> tuple[str | None, ssl.SSLContext | bool, bool]:
    # Always validate proxy_port even when proxy mode is disabled.
    effective_port = _resolve_proxy_port(config.proxy_port)
    effective_closed = _resolve_closed_network(config.closed_network)
    effective_proxy_url = _resolve_effective_proxy_url(
        config, effective_closed=effective_closed, effective_port=effective_port
    )
    if effective_proxy_url is not None and not base_url.startswith("https://"):
        raise ValueError(f"{endpoint_source} must use https:// when closed-network proxy mode is active")
    ca_path, ca_source = _resolve_ca_cert_source(config.ca_cert_file)
    # Disable trust_env only when Nexus proxy is active so ambient HTTPS_PROXY + WESTYX_CA_CERT keeps working.
    trust_env = effective_proxy_url is None
    verify = _transport.build_ssl_context(ca_path, source=ca_source, honor_env_certs=not trust_env)
    return effective_proxy_url, verify, trust_env


@dataclass(frozen=True, slots=True)
class _CreateContext:
    """Config resolved once, shared by the sync and async ``create``."""

    endpoints: _Endpoints
    key_type: str
    ttl: float
    timeout: float
    stream_idle: float
    logger: NexusLogger
    observer: StreamObserver
    credential: WIFCredential | None
    log_sync_errors: bool
    proxy_url: str | None
    verify: ssl.SSLContext | bool
    trust_env: bool


def _resolve_create_context(config: NexusConfig) -> _CreateContext:
    base_url, source = _resolve_base_url(config.base_url)
    _validate_api_key(config.api_key)
    wif_enabled = config.wif is not None and config.wif.enabled
    if not wif_enabled and not config.api_key:
        raise ValueError("api_key is required (or supply WIFConfig with enabled=True)")
    endpoints = _build_endpoints(base_url, source)
    if not isinstance(config.log_sync_errors, bool):
        raise ValueError(f"log_sync_errors must be a bool, got {config.log_sync_errors!r}")
    proxy_url, verify, trust_env = _resolve_network_settings(
        config, base_url=endpoints.base_url, endpoint_source=source
    )
    return _CreateContext(
        endpoints=endpoints,
        key_type=_detect_key_type(config.api_key) if config.api_key else _KEY_TYPE_SK,
        ttl=_resolve_positive_seconds("ttl_seconds", config.ttl_seconds, _DEFAULT_TTL),
        timeout=_resolve_positive_seconds("timeout_seconds", config.timeout_seconds, _DEFAULT_TIMEOUT_S),
        stream_idle=_resolve_positive_seconds(
            "stream_idle_timeout", config.stream_idle_timeout, _DEFAULT_STREAM_IDLE_TIMEOUT_S
        ),
        logger=contained_logger(config.logger or StdlibNexusLogger()),
        observer=config.stream_observer or NOOP_STREAM_OBSERVER,
        credential=resolve_credential(
            config.wif, base_url=endpoints.base_url, base_host=endpoints.host
        ),
        log_sync_errors=config.log_sync_errors,
        proxy_url=proxy_url,
        verify=verify,
        trust_env=trust_env,
    )


def _empty_snapshot() -> SyncSnapshot:
    return SyncSnapshot(
        key_type=_KEY_TYPE_SK,
        kind="",
        configs={},
        secrets={},
        flags={},
        synced_at=0.0,
        etag=None,
    )


def _construct_client(
    cls: Callable[..., _ClientT],
    *,
    config: NexusConfig,
    ctx: _CreateContext,
    sync_http: httpx.Client | httpx.AsyncClient,
    stream_http: httpx.Client | httpx.AsyncClient,
) -> _ClientT:
    """Build either client from the resolved context - the one call site both share."""
    return cls(
        endpoints=ctx.endpoints,
        api_key=config.api_key,
        key_type=ctx.key_type,
        ttl=ctx.ttl,
        timeout=ctx.timeout,
        sync_http=sync_http,
        stream_http=stream_http,
        logger=ctx.logger,
        observer=ctx.observer,
        credential=ctx.credential,
        sse_reconnect_cooldown=config.sse_reconnect_cooldown,
        log_sync_errors=ctx.log_sync_errors,
    )


class _BoundedLineBuffer:
    """Split a byte stream into text lines, bounding any single line.

    Handles LF, CRLF and lone CR (SSE separators), deferring a CR at a chunk
    boundary in case it is the CR of a CRLF split across chunks. A line whose
    unterminated length exceeds ``max_bytes`` raises, dropping the stream -
    the guard httpx's own unbounded line decoder lacks.
    """

    def __init__(self, max_bytes: int) -> None:
        self._max = max_bytes
        self._buf = bytearray()

    def push(self, chunk: bytes) -> list[str]:
        self._buf.extend(chunk)
        lines: list[str] = []
        start = 0
        i = 0
        n = len(self._buf)
        while i < n:
            b = self._buf[i]
            if b == 0x0A:  # LF
                lines.append(self._take_line(start, i))
                i += 1
                start = i
            elif b == 0x0D:  # CR - may be the first half of a CRLF split across chunks
                if i + 1 >= n:
                    break
                lines.append(self._take_line(start, i))
                i += 2 if self._buf[i + 1] == 0x0A else 1
                start = i
            else:
                i += 1
        del self._buf[:start]
        self._check_length(len(self._buf))
        return lines

    def _take_line(self, start: int, end: int) -> str:
        # Every line is bounded, including one that arrived whole in a single chunk.
        self._check_length(end - start)
        return self._buf[start:end].decode(_UTF8, "replace")

    def _check_length(self, length: int) -> None:
        if length > self._max:
            raise OSError(f"SSE line exceeded {self._max} bytes - dropping stream")


def _classify_sse_line(line: str, current_event: str) -> tuple[str, str]:
    """Map an SSE line to (action, next current_event); action is '', 'auth' or 'dispatch'."""
    if line == "":
        if current_event == _SSE_AUTH_EXPIRING:
            return "auth", ""
        if current_event in _SSE_EVENT_TYPES:
            return "dispatch", ""
        return "", ""
    if line.startswith("event:"):
        return "", line[6:].strip()
    return "", current_event


class _StreamReconnector(Protocol):
    """The stream state both clients expose to the shared reconnect helpers."""

    _stream_active: bool
    _stream_connected_at: float | None
    _stream_failures: int
    _stream_backoff_index: int
    _polling_attempts: int
    _polling_schedule: list[int]
    _logger: NexusLogger
    _observer: StreamObserver
    _holds: Holds


def _mark_stream_connected(client: _StreamReconnector) -> None:
    """A connection is live; its counters start over only once it has stayed up (see below)."""
    client._stream_active = True
    client._stream_connected_at = _clock.monotonic()


def _note_stream_alive(client: _StreamReconnector) -> None:
    """After 30 s up, the failure count, the backoff and the cooldown schedule start over.

    Resetting at the handshake instead would turn a server that drops every stream
    right after its headers into a 1 s reconnect loop.
    """
    since = client._stream_connected_at
    if since is not None and _clock.monotonic() - since >= _STREAM_STABLE_AFTER_S:
        client._stream_failures = 0
        client._stream_backoff_index = 0
        client._polling_attempts = 0
        client._stream_connected_at = None


def _cooldown_delay(client: _StreamReconnector, reason: str) -> float:
    """Move the stream to the cooldown schedule; return the delay before the next attempt."""
    client._stream_active = False
    client._stream_failures = 0
    client._stream_backoff_index = 0
    _safe_call(client._observer, _ON_FALLBACK, reason, logger=client._logger)
    delay = equal_jitter(_polling_schedule_at(client._polling_schedule, client._polling_attempts))
    client._polling_attempts += 1
    client._logger.info(f"nexus: SSE reconnect scheduled in {delay:.0f}s")
    return delay


def _transport_error_delay(client: _StreamReconnector, ex: BaseException) -> float:
    """Log a transport error; return the delay before the next reconnect."""
    _note_stream_alive(client)
    was_active = client._stream_active
    client._stream_active = False
    if was_active:
        _safe_call(client._observer, _ON_DISCONNECTED, ex, logger=client._logger)
    client._stream_failures += 1
    failures = client._stream_failures
    client._logger.error(
        f"nexus: SSE transport error (attempt {failures}/{_MAX_STREAM_ERRORS})", cause=ex
    )
    if failures >= _MAX_STREAM_ERRORS:
        client._logger.info("nexus: SSE 3 consecutive transport errors - falling back to TTL polling")
        return _cooldown_delay(client, FALLBACK_REASON_MAX_ERRORS)
    _safe_call(client._observer, "on_reconnect_attempt", failures, logger=client._logger)
    delay = _BACKOFF_SECONDS[min(client._stream_backoff_index, len(_BACKOFF_SECONDS) - 1)]
    client._stream_backoff_index += 1
    return equal_jitter(delay)


class _StreamHeld(Exception):
    """A stream refusal that armed a hold: the stream waits it out with the rest of the client."""

    def __init__(self, err: NexusError) -> None:
        super().__init__(str(err))
        self.err = err


class _StreamRetryAfter(Exception):
    """The server is shutting down (503 shutting_down): reconnect after Retry-After, no failure counted."""

    def __init__(self, retry_after: float) -> None:
        super().__init__(f"stream server shutting down; retry_after={retry_after}")
        self.retry_after = retry_after


class _StreamRenewed(Exception):
    """The session was renewed (auth_expiring): reconnect now with the new credential."""


_HELD_FALLBACK: dict[HaltReason, str] = {
    HaltReason.SERVICE_LOCKED: FALLBACK_REASON_SERVICE_LOCKED,
    HaltReason.ENVIRONMENT_DISABLED: FALLBACK_REASON_ENVIRONMENT_DISABLED,
}


def _on_stream_held(client: _StreamReconnector, ex: _StreamHeld) -> None:
    """Report a held stream; the loop then waits until the hold ends or a sync clears it."""
    was_active = client._stream_active
    client._stream_active = False
    reason = client._holds.reason
    fallback = _HELD_FALLBACK.get(reason) if reason is not None else None
    if fallback is not None:
        _safe_call(client._observer, _ON_FALLBACK, fallback, logger=client._logger)
    if reason is HaltReason.SERVICE_LOCKED or was_active:
        _safe_call(client._observer, _ON_DISCONNECTED, ex.err, logger=client._logger)
    client._logger.warning(f"nexus: SSE refused ({clean(ex)}) - the stream waits for the hold to end")


class _SyncCoalescer:
    """At most one event-triggered sync in flight and one queued behind it.

    The stream reader only calls :meth:`request`, so a slow sync never stops it
    reading, and a burst of events costs at most two syncs.
    """

    def __init__(self, run: Callable[[], None], spawn: Callable[[Callable[[], None], str], None]) -> None:
        self._run = run
        self._spawn = spawn
        self._lock = threading.Lock()
        self._running = False
        self._queued = False

    def request(self) -> None:
        with self._lock:
            if self._running:
                self._queued = True
                return
            self._running = True
        self._spawn(self._drain, "westyx-nexus-event-sync")

    def _drain(self) -> None:
        while True:
            self._run()
            with self._lock:
                if not self._queued:
                    self._running = False
                    return
                self._queued = False


@contextlib.contextmanager
def _exchange_refusals_held(client: _RefusalRecorder) -> Iterator[None]:
    """A refusal from the session refresh before a stream connect is a held stream, not a transport error.

    Only a refusal that armed a hold counts: a transient refresh failure (5xx,
    unreachable) - even wrapped as an expired session - takes the transport
    backoff, or the stream would retry it with no delay at all.
    """
    try:
        yield
    except NexusRateLimitedError as ex:
        raise _StreamTooManyRequests(retry_after=ex.retry_after) from ex
    except NexusError as ex:
        if client._holds.wait_s() > 0 and any(holds_for(c, _EXCHANGE_SCOPE) for c in _causes(ex)):
            raise _StreamHeld(ex) from ex
        raise


def _abort_stream_response(resp: httpx.Response | None) -> None:
    """Interrupt a blocking synchronous httpx SSE read by shutting down the underlying socket."""
    if resp is None:
        return
    obj: object = getattr(resp, "stream", None)
    for _ in range(10):
        if obj is None:
            break
        if isinstance(obj, socket.socket):
            with contextlib.suppress(OSError):
                obj.shutdown(socket.SHUT_RDWR)
            return
        nxt = (
            getattr(obj, "_stream", None)
            or getattr(obj, "_httpcore_stream", None)
            or getattr(obj, "_connection", None)
            or getattr(obj, "_network_stream", None)
            or getattr(obj, "_sock", None)
        )
        obj = nxt


def _require_event_stream(resp: httpx.Response) -> None:
    content_type = resp.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if content_type != "text/event-stream":
        raise OSError("stream answered 200 without a text/event-stream body")


def _stream_failure(
    client: _ErrorRaiser, reply: Reply
) -> _StreamRetryAfter | _StreamTooManyRequests | _StreamHeld | OSError:
    """The exception a non-200 stream handshake turns into; a refusal that holds is recorded."""
    if reply.status == 503 and _transport.error_code(reply.body) == _SHUTTING_DOWN_CODE:
        retry_after = _transport.parse_retry_after(reply.headers.get("Retry-After"))
        return _StreamRetryAfter(retry_after or _SHUTDOWN_DEFAULT_RETRY_S)
    err = _transport.api_error(_STREAM_SCOPE, reply, NexusUnauthorizedError())
    if isinstance(err, NexusRateLimitedError):
        return _StreamTooManyRequests(retry_after=err.retry_after)
    if holds_for(err, _STREAM_SCOPE):
        _record_refusal(client, err, _STREAM_SCOPE)
        return _StreamHeld(err)
    return OSError(f"unexpected stream status {reply.status}")


def _api_error(
    op: str,
    response: Reply,
    unauthorized: NexusUnauthorizedError | NexusSessionExpiredError,
    *,
    ab_addon: bool = False,
) -> NexusError:
    """One status-to-exception mapping for every endpoint (see :func:`_transport.api_error`)."""
    return _transport.api_error(op, response, unauthorized, ab_addon=ab_addon)


class _RefusalRecorder(Protocol):
    """The state a refused request updates, shared by both clients."""

    _logger: NexusLogger
    _observer: StreamObserver
    _holds: Holds


_HOLD_MESSAGES: dict[HaltReason, str] = {
    HaltReason.QUARANTINED: "nexus: the client is quarantined - serving the last cache until the quarantine ends",
    HaltReason.SERVICE_LOCKED: "nexus: the service is locked down - serving the last cache",
    HaltReason.ENVIRONMENT_DISABLED: "nexus: the environment is switched off - serving the last cache",
    HaltReason.BILLING: "nexus: 402 Payment Required - serving the last cache",
    HaltReason.UNAUTHORIZED: "nexus: the credential was refused (401) - serving the last cache",
    HaltReason.NOT_FOUND: "nexus: the service was not found (404) - serving the last cache",
    HaltReason.TENANT_DELETED: "nexus: the tenant was deleted (410) - serving the last cache",
}


def _record_refusal(client: _RefusalRecorder, err: NexusError, scope: str) -> NexusError:
    """Apply the hold a refused request carries, warning once when it begins; return the error."""
    began = client._holds.record(err, scope)
    if isinstance(err, NexusQuarantinedError):
        _safe_call(client._observer, "on_quarantined", err.reason, err.expires_at, logger=client._logger)
    if began is not None:
        client._logger.warning(f"{_HOLD_MESSAGES[began]}; background refresh retries every {HOLD_S:.0f}s")
    return err


def _refuse_during_hold(client: _RefusalRecorder) -> None:
    """A quarantine or lockdown refuses an explicit call without sending it."""
    refusal = client._holds.refuse_explicit()
    if refusal is not None:
        raise refusal


class _ErrorRaiser(_RefusalRecorder, Protocol):
    def _unauthorized(self) -> NexusUnauthorizedError | NexusSessionExpiredError: ...


class _BackgroundSyncState(_RefusalRecorder, Protocol):
    _snapshot: SyncSnapshot
    _stream_active: bool
    _ttl: float


def _background_sync_due(client: _BackgroundSyncState) -> bool:
    """Whether a read should start a background sync: the TTL has passed and no hold is in force."""
    if not client._holds.background_allowed():
        return False
    effective_ttl = max(client._ttl, _SSE_ACTIVE_TTL) if client._stream_active else client._ttl
    return (_clock.monotonic() - client._snapshot.synced_monotonic) >= effective_ttl


def _report_background_failure(client: _RefusalRecorder, ex: BaseException) -> None:
    """The background refresh has no caller to raise to: record the hold, or back off and log."""
    client._holds.record(ex, "sync")
    causes = _causes(ex)
    # Only a failure that armed its own hold is done here; the reason a lapsed hold left
    # behind must not swallow the backoff of the next, different failure.
    if any(holds_for(c, "sync") for c in causes):
        return
    if not any(isinstance(c, NexusRateLimitedError) for c in causes):
        client._holds.failure()
    client._logger.error("nexus: background sync failed, serving stale cache", cause=ex)


def _causes(err: BaseException) -> list[BaseException]:
    chain: list[BaseException] = []
    current: BaseException | None = err
    while current is not None and len(chain) < 4:
        chain.append(current)
        current = current.__cause__
    return chain


class _SyncErrorRecorder(Protocol):
    _logger: NexusLogger
    _log_sync_errors: bool
    _sync_errors: tuple[SyncError, ...]


def _record_sync_errors(client: _SyncErrorRecorder, current: tuple[SyncError, ...]) -> None:
    """Keep the current omissions and log the ones the previous sync did not report."""
    fresh = new_sync_errors(client._sync_errors, current)
    client._sync_errors = current
    if not client._log_sync_errors:
        return
    for e in fresh:
        secret = f" secret={clean(e.secret)}" if e.secret else ""
        client._logger.warning(
            f"nexus: the server did not deliver a resource - code={clean(e.code)} "
            f"resource_type={clean(e.resource_type)} key={clean(e.key)}{secret} detail={clean(e.detail)}"
        )


def _rate_limited_delay(client: _StreamReconnector, retry_after: float | None) -> float:
    """Log a 429 fallback; return the delay before the next reconnect."""
    client._stream_active = False
    _safe_call(client._observer, _ON_FALLBACK, FALLBACK_REASON_RATE_LIMITED, logger=client._logger)
    if retry_after is None:
        delay = _polling_schedule_at(client._polling_schedule, client._polling_attempts)
        client._polling_attempts += 1
        client._logger.info(f"nexus: SSE 429 no Retry-After - reconnecting SSE in {delay}s")
        return delay
    client._logger.info(
        f"nexus: SSE 429 Too Many Requests - honoring Retry-After={retry_after}s before reconnect"
    )
    return retry_after


def _coerce_etag(value: str | None) -> str | None:
    return value or None


def _parse_exchange_response(content: bytes) -> dict[str, Any]:
    """Parse a bounded token-exchange body; the error never embeds it (no token leakage)."""
    try:
        return dict(_transport.json_object(content, _EXCHANGE_SCOPE))
    except NexusError as ex:
        raise NexusWIFTokenExchangeFailedError("token-exchange response was not a valid JSON object") from ex


def _evaluate_payload(keys: list[str], user_id: str, attributes: dict[str, Any]) -> dict[str, Any]:
    return {"keys": list(keys), "user_id": user_id, "attributes": validated_attributes(attributes)}


def _evaluate_results(reply: Reply) -> dict[str, bool]:
    """``results`` must be an object of booleans and ``missing``, when sent, a list of strings."""
    data = _transport.json_object(reply.body, "evaluate_ab")
    results = data.get("results")
    if not isinstance(results, Mapping) or not all(isinstance(v, bool) for v in results.values()):
        raise NexusResponseMalformedError("evaluate_ab 'results' was not an object of booleans")
    missing = data.get("missing", [])
    if not isinstance(missing, list) or not all(isinstance(k, str) for k in missing):
        raise NexusResponseMalformedError("evaluate_ab 'missing' was not a list of strings")
    return {str(k): v for k, v in results.items()}


@dataclass(frozen=True, slots=True)
class _Write:
    """One secret write: what to send and which status means success."""

    op: str
    method: str
    path: str
    ok: int
    body: dict[str, Any] | None = None


def _set_secret_write(key: str, value: str, secret_type: str) -> _Write:
    return _Write("set_secret", "POST", "/v1/secrets", 201, {"key": key, "value": value, "type": secret_type})


def _delete_secret_write(key: str, version: int | None = None) -> _Write:
    path = f"/v1/secrets/{quote(key, safe='')}"
    if version is not None and (isinstance(version, bool) or not isinstance(version, int) or version <= 0):
        raise ValueError("delete_secret_version: version must be a positive int")
    if version is None:
        return _Write("delete_secret", "DELETE", path, 200)
    return _Write("delete_secret_version", "DELETE", f"{path}?version={version}", 200)


def _resolve_exchange_payload(source: ExchangeSource) -> dict[str, Any]:
    """Call the exchange source and return the token-exchange body dict.

    If the source returns an awaitable, raise - the synchronous client cannot
    await. Returning a coroutine from a sync token source is a programming
    error (use :class:`AsyncNexusClient`).
    """
    value = source()
    if inspect.isawaitable(value):
        raise NexusWIFTokenExchangeFailedError(
            "WIF token_source returned an awaitable in synchronous client; "
            "use a synchronous callable or AsyncNexusClient."
        )
    return value


def _raise_api_error(
    client: _RefusalRecorder,
    op: str,
    response: Reply,
    unauthorized: NexusUnauthorizedError | NexusSessionExpiredError,
    *,
    ab_addon: bool = False,
) -> NoReturn:
    """Raise the typed error for a non-success response, applying its side effects."""
    raise _record_refusal(client, _api_error(op, response, unauthorized, ab_addon=ab_addon), op)


def _call_listener(listener: Callable[[], None], logger: NexusLogger) -> None:
    """The only place a change listener runs: a raising consumer is absorbed and reported."""
    try:
        listener()
    except Exception as ex:  # noqa: BLE001 - a consumer's callback must not break a sync
        logger.error("nexus: change listener raised - ignoring", cause=ex)


def _refreshed(current: SyncSnapshot) -> SyncSnapshot:
    """The current snapshot, freshly confirmed by a 304."""
    return SyncSnapshot(
        key_type=current.key_type,
        kind=current.kind,
        configs=current.configs,
        secrets=current.secrets,
        flags=current.flags,
        synced_at=_clock.wall(),
        etag=current.etag,
        errors=current.errors,
        synced_monotonic=_clock.monotonic(),
    )


def _clone_json(value: Any) -> Any:
    """A copy of a decoded JSON value: callers can never mutate the shared cache through it."""
    if isinstance(value, dict):
        return {k: _clone_json(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_clone_json(v) for v in value]
    return value


def _coerce_config(key: str, value: Any, type_: type[T]) -> T:
    """``value`` as ``type_`` without a conversion that changes its meaning.

    ``bool`` takes only a JSON boolean (``bool("false")`` is ``True``); ``int``
    takes an integer or an integral float, never a bool; ``float`` takes a
    number that fits a float, never a bool; ``str`` takes only a string. Any
    other type keeps ``type_(value)``.
    """
    result = _strict_scalar(value, type_) if type_ in _STRICT_TYPES else _MISSING
    if result is _MISSING and type_ not in _STRICT_TYPES:
        try:
            result = type_(value)  # type: ignore[call-arg]
        except (TypeError, ValueError):
            result = _MISSING
    if result is _MISSING:
        raise NexusError(f"config '{key}' cannot be read as {type_.__name__}")
    return result  # type: ignore[return-value]


_MISSING = object()
_STRICT_TYPES = (bool, int, float, str)


def _strict_scalar(value: Any, type_: type) -> Any:
    if type_ is bool or type_ is str:
        return value if isinstance(value, type_) else _MISSING
    if isinstance(value, bool):
        return _MISSING
    return _strict_int(value) if type_ is int else _strict_float(value)


def _strict_int(value: Any) -> Any:
    if isinstance(value, int):
        return value
    if isinstance(value, float) and math.isfinite(value) and value.is_integer():
        return int(value)
    return _MISSING


def _strict_float(value: Any) -> Any:
    if not isinstance(value, int | float):
        return _MISSING
    try:
        number = float(value)
    except OverflowError:
        return _MISSING
    return number if math.isfinite(number) else _MISSING


class _ReadAPI:
    """The cache reads and state both clients expose - one implementation, so they cannot drift."""

    _snapshot: SyncSnapshot
    _session: Session | None
    _key_type: str
    _holds: Holds
    _stream_active: bool
    _sync_errors: tuple[SyncError, ...]
    _file_secrets: _FileSecretManager
    _logger: NexusLogger
    _listeners: dict[object, Callable[[], None]]
    _listeners_lock: threading.Lock
    _revision: int

    def _ensure_fresh(self) -> None:
        raise NotImplementedError

    def _init_change_listeners(self) -> None:
        self._listeners = {}
        self._listeners_lock = threading.Lock()
        self._revision = 0

    @property
    def revision(self) -> int:
        """Counts the syncs that replaced the snapshot (a 304 does not); compare it to see a change."""
        return self._revision

    def on_change(self, callback: Callable[[], None]) -> Callable[[], None]:
        """Call ``callback`` after every sync that replaced the snapshot; return the unsubscribe.

        Called outside every SDK lock, on the thread or task that synced. A
        callback that raises is logged and does not affect the sync. The
        unsubscribe is idempotent and safe after ``close``.
        """
        token = object()
        with self._listeners_lock:
            self._listeners[token] = callback

        def unsubscribe() -> None:
            with self._listeners_lock:
                self._listeners.pop(token, None)

        return unsubscribe

    def _changed(self) -> None:
        self._revision += 1
        with self._listeners_lock:
            listeners = list(self._listeners.values())
        for listener in listeners:
            _call_listener(listener, self._logger)

    @property
    def key_type(self) -> str:
        """The key type the server reported on the last sync (``"sk"``, ``"pk"`` or ``"wif"``);
        before the first sync, the API-key prefix's.
        """
        return self._snapshot.key_type if self._snapshot.synced_monotonic else self._key_type

    def _is_public_key(self) -> bool:
        """Public if the key prefix OR the server's key_type says so.

        The secret guard must not rest on the prefix convention alone; the
        server's parsed key_type is the authority, and either signal refusing
        is enough.
        """
        return _KEY_TYPE_PK in {self._key_type, self._snapshot.key_type}

    @property
    def kind(self) -> str:
        """Service kind (``"backend"``, ``"frontend"``, ``"shared"``): the last sync's, else the WIF
        session's, else ``""``.
        """
        if self._snapshot.kind:
            return self._snapshot.kind
        return self._session.service_kind if self._session is not None else ""

    def _guard_secrets(self) -> None:
        """One guard for every secret read and write."""
        if self.kind == _KIND_FRONTEND:
            raise NexusServiceKindMismatchError()
        if self._is_public_key():
            raise NexusPublicKeyError()

    @property
    def billing_overdue(self) -> bool:
        """``True`` while a 402 Payment Required hold runs; any successful sync clears it."""
        return self._holds.reason is HaltReason.BILLING

    @property
    def halt_reason(self) -> HaltReason | None:
        """Why background refresh and the stream are holding, or ``None``.

        Set by a refusal (quarantine, lockdown, switched-off environment, 402,
        401, 404, 410); the first successful sync clears it.
        """
        return self._holds.reason

    @property
    def degraded(self) -> bool:
        """``True`` while a hold runs or the last background sync failed: reads serve the last cache."""
        return self._holds.degraded

    @property
    def synced_at(self) -> float:
        """Unix timestamp of the last successful sync."""
        return self._snapshot.synced_at

    @property
    def stream_connected(self) -> bool:
        """True while the SSE stream is connected and receiving events."""
        return self._stream_active

    @property
    def sync_errors(self) -> tuple[SyncError, ...]:
        """What the last sync reported it did not deliver - empty when everything arrived.

        Such a secret or config reads as absent; this is where the reason is.
        """
        return self._sync_errors

    def get_config(self, key: str, default: Any = None) -> Any:
        """Return a config value by key, with the JSON type the server stored.

        Objects and arrays are returned as copies. Returns ``default`` when the
        key is absent; a stored ``null`` is returned as ``None``.
        """
        self._ensure_fresh()
        entry = self._snapshot.configs.get(key)
        return _clone_json(entry.value) if entry is not None else default

    def get_config_as(self, key: str, type_: type[T], default: T | None = None) -> T | None:
        """Return a config value as ``type_``, refusing a conversion that changes its meaning.

        ``bool`` accepts only a JSON boolean, ``int`` an integer (or an integral
        float), ``float`` a number, ``str`` a string; any other type is
        constructed with ``type_(value)``. Returns ``default`` when absent.

        :raises NexusError: the value cannot be read as ``type_``.
        """
        value = self.get_config(key)
        if value is None:
            return default
        return _coerce_config(key, value, type_)

    def get_secret(self, key: str) -> str:
        """Return a secret's plaintext value.

        :raises NexusPublicKeyError: when the client uses a ``wxp_`` key.
        :raises NexusServiceKindMismatchError: when the service ``kind`` is
            ``"frontend"`` (frontends are public by design and must not hold
            secrets, regardless of key type).
        :raises NexusSecretNotFoundError: when the key is absent from the cache.
        """
        self._guard_secrets()
        self._ensure_fresh()
        entry = self._snapshot.secrets.get(key)
        if entry is None:
            raise NexusSecretNotFoundError(key)
        return entry.value

    def get_secret_file_path(self, key: str) -> str | None:
        """Return the on-disk path of a ``file``-type secret, or ``None``.

        For secrets whose server-side ``type`` is ``"file"`` the SDK writes
        the value to a ``0600`` file in a private directory and returns its
        absolute path here; reading it past the TTL refreshes the cache like any
        read. For ``text``-type secrets or missing keys this returns ``None`` -
        use :meth:`get_secret` instead. The file is recreated whenever the
        secret value changes and removed on ``close``.

        :raises NexusPublicKeyError: when the client uses a ``wxp_`` key.
        :raises NexusServiceKindMismatchError: on a frontend service.
        """
        self._guard_secrets()
        self._ensure_fresh()
        return self._file_secrets.path_for(key)

    def get_flag(self, key: str, default: bool = False) -> bool:
        """Return the ``is_active`` state of a flag, or ``default`` if missing."""
        state = self.find_flag(key)
        return default if state is None else state

    def find_flag(self, key: str) -> bool | None:
        """Return the flag's ``is_active`` state, or ``None`` when the flag is
        not in the cache at all.

        :meth:`get_flag` collapses "absent" and "present and off" into one
        boolean, which is not enough for a caller that has to tell them apart -
        an OpenFeature provider must answer ``FLAG_NOT_FOUND`` for a key Nexus
        does not have, rather than resolve the caller's default and report
        success. :meth:`get_flag` is expressed in terms of this method so the
        two cannot drift.
        """
        self._ensure_fresh()
        entry = self._snapshot.flags.get(key)
        return entry.is_active if entry is not None else None

    def get_all_configs(self) -> dict[str, Any]:
        """Copy of all config key -> value pairs in the cache."""
        self._ensure_fresh()
        return {k: _clone_json(v.value) for k, v in self._snapshot.configs.items()}

    def get_all_flags(self) -> dict[str, bool]:
        """Copy of all flag key -> is_active pairs in the cache."""
        self._ensure_fresh()
        return {k: v.is_active for k, v in self._snapshot.flags.items()}


class NexusClient(_ReadAPI):
    """Synchronous client for the Westyx Nexus platform.

    Maintains a thread-safe, TTL-based local cache of configs, secrets, and
    feature flags. All data is populated via a single bulk call to
    ``GET /v1/sync`` - individual per-key endpoints are not used.

    Construct with :meth:`create`; do not call ``__init__`` directly. ``create``
    performs a blocking initial sync and starts the SSE stream by default.
    Call :meth:`close` (or use the ``with`` statement) on shutdown.

    Example::

        from westyx_nexus import NexusClient, NexusConfig

        with NexusClient.create(NexusConfig(
            base_url="https://blue-ocean-a5rx7.westyx.dev",
            api_key="wxs_...",
        )) as nexus:
            db_url = nexus.get_config("database.url")
            stripe = nexus.get_secret("stripe.key")
            new_flow = nexus.get_flag("checkout.v2", default=False)
    """

    # ── Construction ──────────────────────────────────────────────────────────

    def __init__(
        self,
        *,
        endpoints: _Endpoints,
        api_key: str,
        key_type: str,
        ttl: float,
        sync_http: httpx.Client,
        timeout: float = _DEFAULT_TIMEOUT_S,
        stream_http: httpx.Client,
        logger: NexusLogger,
        observer: StreamObserver,
        credential: WIFCredential | None,
        sse_reconnect_cooldown: int | list[int] | None = None,
        log_sync_errors: bool = True,
    ) -> None:
        self._base_url = endpoints.base_url
        self._sync_url = endpoints.sync_url
        self._stream_url = endpoints.stream_url
        self._token_exchange_url = endpoints.token_exchange_url
        self._evaluate_ab_url = endpoints.evaluate_ab_url
        self._host = endpoints.host
        self._api_key = api_key
        self._key_type = key_type
        self._ttl = ttl
        self._timeout = timeout
        # Resolved once, here: an invalid value must fail at construction, not
        # in the reconnect path where the only recourse is a log line.
        self._polling_schedule = _resolve_polling_schedule(sse_reconnect_cooldown)
        # Two HTTP clients - short-request (sync/token-exchange) with timeout,
        # long-lived (stream) with timeout=None. Required to prevent a
        # consumer-supplied timeout on `sync_http` from killing the SSE stream.
        self._sync_http = sync_http
        self._stream_http = stream_http
        self._logger = logger
        self._observer = observer
        self._credential = credential
        self._wif_provider = credential.provider if credential is not None else ""
        self._session: Session | None = None
        self._session_lock = threading.Lock()
        self._snapshot = _empty_snapshot()
        self._snapshot_lock = threading.Lock()
        self._sync_in_flight = threading.Lock()
        # Fetch-and-apply runs one at a time, so an older response never replaces a newer one.
        self._sync_lock = threading.Lock()
        self._file_secrets = _FileSecretManager()
        self._log_sync_errors = log_sync_errors
        self._sync_errors: tuple[SyncError, ...] = ()
        self._init_change_listeners()
        # Every refusal's hold; any successful sync clears it. Reads keep serving the cache.
        self._holds = Holds()

        self._workers: set[threading.Thread] = set()
        self._workers_lock = threading.Lock()
        self._stream_thread: threading.Thread | None = None
        self._stream_stop = threading.Event()
        # Set by close and by a sync that lifted a hold, so a waiting stream reconnects at once.
        self._stream_wake = threading.Event()
        # Set when auth_expiring renewed the session: the reader reconnects with the new token.
        self._stream_renewed = threading.Event()
        self._renew_lock = threading.Lock()
        self._renewing = False
        self._last_renewal = float("-inf")
        self._event_syncs = _SyncCoalescer(self._event_sync, self._spawn)
        self._stream_connected_at: float | None = None
        self._stream_active = False
        self._active_stream_resp: httpx.Response | None = None
        self._stream_failures = 0
        self._stream_backoff_index = 0
        self._polling_attempts: int = 0
        self._stream_lock = threading.Lock()
        # Bumped by every connect and disconnect: a stream thread from an older one exits.
        self._stream_generation = 0
        self._closed = False
        self._close_lock = threading.Lock()
        self._restart_stream_on_use = False
        # Rebuilds the HTTP clients in a forked child; set by create().
        self._http_factory: Callable[[], tuple[httpx.Client, httpx.Client]] | None = None
        _register_client(self)

    @classmethod
    def create(cls, config: NexusConfig) -> NexusClient:
        """Create a client and run a blocking initial sync.

        Either ``api_key`` or :attr:`NexusConfig.wif` (enabled) must be
        supplied. When WIF is enabled the SDK exchanges the workload OIDC
        token for a session JWT before the first sync call.

        :raises NexusInitError: when the initial sync fails for any reason.
        :raises ValueError: when ``base_url`` or auth is missing/invalid.
        """
        ctx = _resolve_create_context(config)
        sync_http = _transport.new_client(
            ctx.timeout, proxy=ctx.proxy_url, verify=ctx.verify, trust_env=ctx.trust_env
        )
        # The stream client must not inherit the sync timeout; its read deadline is the liveness deadline.
        stream_http = _transport.new_client(
            _stream_timeout(ctx.timeout, ctx.stream_idle),
            proxy=ctx.proxy_url,
            verify=ctx.verify,
            trust_env=ctx.trust_env,
        )
        client = _construct_client(
            cls, config=config, ctx=ctx, sync_http=sync_http, stream_http=stream_http
        )
        client._http_factory = lambda: (
            _transport.new_client(
                ctx.timeout, proxy=ctx.proxy_url, verify=ctx.verify, trust_env=ctx.trust_env
            ),
            _transport.new_client(
                _stream_timeout(ctx.timeout, ctx.stream_idle),
                proxy=ctx.proxy_url,
                verify=ctx.verify,
                trust_env=ctx.trust_env,
            ),
        )

        try:
            if ctx.credential is not None:
                client._refresh_session()
            client.sync()
        except Exception as ex:
            client.close()
            raise NexusInitError("initial sync failed") from ex

        ctx.logger.info(
            f"nexus: client ready (key_type={client._key_type}, kind={client._snapshot.kind!r}, "
            f"wif={'on' if ctx.credential else 'off'}, ttl={ctx.ttl}s)"
        )
        client._report_startup(logger_supplied=config.logger is not None)
        if config.stream:
            client.connect_stream()
        return client

    def _report_startup(self, *, logger_supplied: bool) -> None:
        snap = self._snapshot
        summary = startup_summary(snap.configs, snap.secrets, snap.flags)
        report_startup(self._logger, summary, logger_supplied=logger_supplied)

    def evaluate_ab(
        self,
        keys: list[str],
        user_id: str,
        attributes: dict[str, Any],
    ) -> dict[str, bool]:
        """Batch-evaluate AB Testing flags for a given user.

        Hits ``POST /v1/flags/evaluate-ab`` with a single request
        carrying ``keys``, ``user_id`` and ``attributes``. The server
        evaluates each key against its rollout / targeting rules and
        returns a ``key -> bool`` map.

        ``attributes`` values must be strings - cohort conditions compare them
        as strings - and a non-string value is refused here rather than sent and
        rejected with a 400. A ``None`` value is treated as unset and dropped.

        :raises TypeError: an attribute value that is not a string, naming the
            attribute and the type that arrived.
        :raises NexusAbAddonNotAvailableError: HTTP 403 - the AB Testing
            add-on is not active for this tenant/service.
        :raises NexusUnauthorizedError: HTTP 401.
        :raises NexusBillingError: HTTP 402 - tenant invoices are overdue.
        :raises NexusEnvironmentDisabledError: the environment is switched off.
        :raises NexusApiError: any other non-2xx response, with ``status_code`` and ``code``.
        """
        self._require_open()
        _refuse_during_hold(self)
        if self._credential is not None:
            self._ensure_session_fresh()
        payload = _evaluate_payload(keys, user_id, attributes)
        try:
            reply = self._send_authed(
                "POST", self._evaluate_ab_url, cap=_transport.EVALUATE_MAX_BYTES, json_body=payload
            )
        except httpx.HTTPError as ex:
            raise NexusError("nexus: evaluate_ab request failed") from ex
        if reply.status != 200:
            _raise_api_error(self, "evaluate_ab", reply, self._unauthorized(), ab_addon=True)
        return _evaluate_results(reply)

    # ── Write API ─────────────────────────────────────────────────────────────

    def set_secret(
        self,
        key: str,
        value: str,
        secret_type: str = "text",  # nosec B107  # noqa: S107
    ) -> None:
        """Create or update a secret. Requires an SK key.

        :param key: Secret key name.
        :param value: Plaintext secret value.
        :param secret_type: ``"text"`` (default) or ``"file"``.
        :raises NexusPublicKeyError: when the client uses a ``wxp_`` key.
        :raises NexusUnauthorizedError: HTTP 401.
        :raises NexusBillingError: HTTP 402 - tenant invoices are overdue.
        :raises NexusNotFoundError: HTTP 404 - project or service not found.
        :raises NexusRateLimitedError: HTTP 429 - write rate limit exceeded.
        :raises NexusError: any other non-201 response or transport error.
        """
        self._guard_secrets()
        self._write(_set_secret_write(key, value, secret_type))

    def delete_secret(self, key: str) -> None:
        """Delete all versions of a secret. Requires an SK key.

        :param key: Secret key name.
        :raises NexusPublicKeyError: when the client uses a ``wxp_`` key.
        :raises NexusUnauthorizedError: HTTP 401.
        :raises NexusBillingError: HTTP 402 - tenant invoices are overdue.
        :raises NexusNotFoundError: HTTP 404 - key does not exist.
        :raises NexusRateLimitedError: HTTP 429 - write rate limit exceeded.
        :raises NexusError: any other non-200 response or transport error.
        """
        self._guard_secrets()
        self._write(_delete_secret_write(key))

    def delete_secret_version(self, key: str, version: int) -> None:
        """Delete a specific version of a secret. Requires an SK key.

        :param key: Secret key name.
        :param version: Version number to delete.
        :raises NexusPublicKeyError: when the client uses a ``wxp_`` key.
        :raises NexusUnauthorizedError: HTTP 401.
        :raises NexusBillingError: HTTP 402 - tenant invoices are overdue.
        :raises NexusNotFoundError: HTTP 404 - key or version does not exist.
        :raises NexusRateLimitedError: HTTP 429 - write rate limit exceeded.
        :raises NexusError: any other non-200 response or transport error.
        """
        self._guard_secrets()
        self._write(_delete_secret_write(key, version))

    def _write(self, write: _Write) -> None:
        self._require_open()
        _refuse_during_hold(self)
        if self._credential is not None:
            self._ensure_session_fresh()
        try:
            reply = self._send_authed(
                write.method, self._base_url + write.path, cap=_transport.WRITE_MAX_BYTES, json_body=write.body
            )
        except httpx.HTTPError as ex:
            raise NexusError(f"nexus: {write.op} request failed") from ex
        if reply.status != write.ok:
            _raise_api_error(self, write.op, reply, self._unauthorized())

    # ── Sync / stream control ─────────────────────────────────────────────────

    def sync(self) -> None:
        """Force a sync now, bypassing the TTL. Atomically replaces the cache.

        ETag / ``If-None-Match`` is sent automatically; a 304 response resets
        the TTL without downloading data. Concurrent calls run one at a time.
        Raises :class:`NexusBillingError` on HTTP 402; :class:`NexusClosedError` after :meth:`close`.
        """
        self._require_open()
        self._resume_after_fork()
        _refuse_during_hold(self)
        with self._sync_lock:
            changed = self._sync_locked()
        if changed:
            self._changed()

    def _sync_locked(self) -> bool:
        if self._credential is not None:
            self._ensure_session_fresh()
        current = self._snapshot
        next_snap = self._fetch_snapshot(current.etag)
        # 200 and 304 alike clear every hold - a 304 is a successful sync.
        if self._holds.clear():
            self._stream_wake.set()
        if next_snap is None:
            with self._snapshot_lock:
                self._snapshot = _refreshed(current)
            self._logger.debug("nexus: sync 304 Not Modified - cache retained")
            return False

        # Files first: a reader that sees the new snapshot also finds its file secrets.
        self._file_secrets.update(next_snap.secrets)
        with self._snapshot_lock:
            self._snapshot = next_snap
        _record_sync_errors(self, next_snap.errors)
        self._logger.debug(
            f"nexus: sync OK - configs={len(next_snap.configs)} "
            f"secrets={len(next_snap.secrets)} flags={len(next_snap.flags)} "
            f"key_type={next_snap.key_type} kind={next_snap.kind!r}"
        )
        return True

    def connect_stream(self) -> None:
        """Start the SSE live-update thread (idempotent)."""
        with self._stream_lock:
            self._require_open()
            if self._stream_thread is not None and self._stream_thread.is_alive():
                return
            self._stream_generation += 1
            self._stream_stop.clear()
            self._stream_wake.clear()
            t = threading.Thread(
                target=self._run_stream, args=(self._stream_generation,), name="westyx-nexus-sse", daemon=True
            )
            self._stream_thread = t
            t.start()

    def disconnect_stream(self) -> None:
        """Stop the SSE thread. Safe to call multiple times, also from a stream callback."""
        thread, was_active, resp = self._stop_stream()
        _abort_stream_response(resp)
        self._finish_stream(thread, was_active)

    def _stop_stream(self) -> tuple[threading.Thread | None, bool, httpx.Response | None]:
        """Retire the current stream generation; the thread sees it before any socket closes."""
        with self._stream_lock:
            was_active = self._stream_active
            self._stream_generation += 1
            self._stream_stop.set()
            self._stream_wake.set()
            self._stream_active = False
            thread, self._stream_thread = self._stream_thread, None
            resp, self._active_stream_resp = self._active_stream_resp, None
        return thread, was_active, resp

    def _finish_stream(self, thread: threading.Thread | None, was_active: bool) -> None:
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=_CLOSE_JOIN_S)
        if was_active:
            _safe_call(self._observer, _ON_DISCONNECTED, None, logger=self._logger)

    def close(self) -> None:
        """Stop the stream and every background worker, remove file secrets, release the HTTP clients.

        Idempotent. Afterwards no secret file is written again and request methods
        raise :class:`NexusClosedError`; cache reads keep serving the last snapshot.
        """
        with self._close_lock:
            if self._closed:
                return
            self._closed = True
        stream, was_active, resp = self._stop_stream()
        _abort_stream_response(resp)
        self._stream_http.close()
        self._finish_stream(stream, was_active)
        self._join_workers()
        self._file_secrets.cleanup()
        self._sync_http.close()

    def _join_workers(self) -> None:
        deadline = _clock.monotonic() + _CLOSE_JOIN_S
        with self._workers_lock:
            workers = [w for w in self._workers if w is not threading.current_thread()]
        for worker in workers:
            worker.join(max(0.0, deadline - _clock.monotonic()))

    def _require_open(self) -> None:
        if self._closed:
            raise NexusClosedError()

    def _resume_after_fork(self) -> None:
        if self._restart_stream_on_use:
            self._restart_stream_on_use = False
            self.connect_stream()

    def _after_fork_in_child(self) -> None:
        """Runs in a forked child (one thread): the parent's threads, locks, sockets and files are not ours."""
        restart = self._stream_thread is not None and not self._closed
        for name in ("_session_lock", "_snapshot_lock", "_sync_lock", "_workers_lock", "_renew_lock",
                     "_stream_lock", "_close_lock", "_listeners_lock"):
            setattr(self, name, threading.Lock())
        self._sync_in_flight = threading.Lock()
        self._holds.reset_after_fork()
        self._workers = set()
        self._renewing = False
        self._stream_stop = threading.Event()
        self._stream_wake = threading.Event()
        self._stream_renewed = threading.Event()
        self._stream_thread = None
        self._stream_active = False
        self._active_stream_resp = None
        self._event_syncs = _SyncCoalescer(self._event_sync, self._spawn)
        if self._http_factory is not None:
            self._sync_http, self._stream_http = self._http_factory()
        self._file_secrets = _FileSecretManager()
        # Force a full sync in the child so it materialises its own file secrets.
        self._snapshot = replace(self._snapshot, etag=None, synced_monotonic=0.0)
        self._restart_stream_on_use = restart

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    # ── Internal helpers ──────────────────────────────────────────────────────

    def _unauthorized(self) -> NexusUnauthorizedError | NexusSessionExpiredError:
        """Build the 401 error, naming the renew command for a developer session
        (whose expiry the SDK cannot always see - an env-supplied token has none).
        A non-developer WIF session with no static api_key fallback surfaces as
        NexusSessionExpiredError instead, since there is nothing left to retry.
        """
        if self._wif_provider == WIFProvider.DEVELOPER:
            return NexusUnauthorizedError(
                "Unauthorized - the developer WIF session was rejected. "
                "Run 'westyx dev setup --service=<name>' to renew it."
            )
        if self._session is not None and not self._api_key:
            return NexusSessionExpiredError()
        return NexusUnauthorizedError()

    def _auth_headers(self) -> dict[str, str]:
        """Headers used for all authenticated calls (sync, token-exchange,
        stream). WIF takes precedence when a valid (non-expired) session exists.
        """
        if self._session is not None and not self._session.expiring_soon(0):
            return {_HEADER_AUTHORIZATION: f"Bearer {self._session.token}"}
        return {_HEADER_API_KEY: self._api_key}

    def _ensure_session_fresh(self) -> None:
        """Refresh the WIF session if it's missing or about to expire."""
        with self._session_lock:
            if self._session is None or self._session.expiring_soon(_SESSION_REFRESH_WINDOW_S):
                try:
                    self._refresh_session_locked()
                except Exception as ex:
                    failure = _refresh_failure(self, ex)
                    if failure is ex:
                        raise
                    if failure is not None and failure in _causes(ex):
                        raise failure from None  # the server's refusal itself, not the wrapper
                    if failure is not None:
                        raise failure from ex

    def _refresh_session(self) -> None:
        with self._session_lock:
            self._refresh_session_locked()

    def _refresh_session_locked(self) -> None:
        # Not an assert: python -O strips those, and the stripped build would
        # surface an opaque TypeError instead of naming the actual misuse.
        credential = self._credential
        if credential is None:
            raise NexusWIFTokenExchangeFailedError(
                "no WIF credential configured - session refresh requires WIFConfig(enabled=True)"
            )
        match credential:
            case SessionCredential():
                self._adopt_developer_session(credential)
            case ExchangeCredential():
                self._exchange_session(credential)
            case _ as unreachable:
                assert_never(unreachable)

    def _adopt_developer_session(self, credential: SessionCredential) -> None:
        """Use an already-issued session token. No network call is made."""
        session = credential.source()
        self._session = Session(
            token=session.token,
            expires_at=_clock.monotonic() + (session.expires_at - _clock.wall()),
            service_kind="",
            wif_provider=credential.provider,
        )
        # The token itself is never logged - only where it came from.
        self._logger.info(f"nexus: developer WIF session loaded from {session.origin}")

    def _exchange_session(self, credential: ExchangeCredential) -> None:
        try:
            payload = _resolve_exchange_payload(credential.source)
        except (NexusWIFTokenExchangeFailedError, NexusWIFNotConfiguredError):
            raise
        except Exception as ex:
            raise NexusWIFTokenExchangeFailedError(
                f"WIF token-source failed: {ex}"
            ) from ex

        try:
            resp = _transport.send(
                self._sync_http, "POST", self._token_exchange_url, headers={},
                json_body=payload, cap=_transport.EXCHANGE_MAX_BYTES, timeout_s=self._timeout,
            )
        except httpx.HTTPError as ex:
            raise NexusWIFTokenExchangeFailedError("token-exchange request failed") from ex

        if resp.status != 200:
            raise NexusWIFTokenExchangeFailedError(
                f"token-exchange returned HTTP {resp.status}"
            ) from _record_refusal(self, _api_error(_EXCHANGE_SCOPE, resp, NexusUnauthorizedError()), _EXCHANGE_SCOPE)
        body = _parse_exchange_response(resp.body)

        token = valid_token(body.get("session_token"), "token-exchange session_token")
        # Finding E: clamp expires_in to a sane floor/ceiling so a missing/zero
        # value cannot cause a per-call refresh storm.
        expires_in = clamp_expires_in(body.get("expires_in"))
        self._session = Session(
            token=token,
            expires_at=_clock.monotonic() + expires_in,
            service_kind=str(body.get("service_kind", "")),
            wif_provider=str(body.get("wif_provider", self._wif_provider)),
        )
        self._logger.info(
            f"nexus: WIF session refreshed (provider={clean(self._session.wif_provider)}, "
            f"expires_in={expires_in:.0f}s)"
        )

    def _spawn(self, target: Callable[[], None], name: str) -> None:
        """Start a tracked daemon worker; it removes itself when it finishes. Nothing starts after close()."""
        if self._closed:
            return

        def run() -> None:
            try:
                target()
            finally:
                with self._workers_lock:
                    self._workers.discard(threading.current_thread())

        worker = threading.Thread(target=run, name=name, daemon=True)
        with self._workers_lock:
            self._workers.add(worker)
        worker.start()

    def _ensure_fresh(self) -> None:
        if self._closed:
            return
        self._resume_after_fork()
        if not _background_sync_due(self):
            return
        if not self._sync_in_flight.acquire(blocking=False):
            return

        def _bg() -> None:
            try:
                self.sync()
            except Exception as ex:  # noqa: BLE001 -- background worker must survive any sync failure; reported below
                _report_background_failure(self, ex)
            finally:
                self._sync_in_flight.release()

        self._spawn(_bg, "westyx-nexus-bg")

    def _run_stream(self, generation: int) -> None:
        self._stream_failures = 0
        self._stream_backoff_index = 0
        while not self._stream_stop.is_set() and generation == self._stream_generation:
            held = self._holds.wait_s()
            if held > 0:
                if self._wait_for(held):
                    return
                continue
            try:
                self._connect_and_read_stream(generation)
                return
            except _StreamHeld as ex:
                _on_stream_held(self, ex)
            except Exception as ex:  # noqa: BLE001 -- stream worker must survive any transport fault
                if generation != self._stream_generation or self._wait_for(_reconnect_delay_for(self, ex)):
                    return

    def _wait_for(self, delay: float) -> bool:
        """Sleep up to ``delay``; a lifted hold or close wakes it early. True means stop."""
        self._stream_wake.wait(delay)
        self._stream_wake.clear()
        return self._stream_stop.is_set()

    def _connect_and_read_stream(self, generation: int) -> None:
        if self._credential is not None:
            with _exchange_refusals_held(self):
                self._ensure_session_fresh()
        self._stream_renewed.clear()
        headers = _transport.sdk_headers(
            {**self._auth_headers(), "Accept": "text/event-stream", "Cache-Control": "no-cache"}
        )
        with self._stream_http.stream("GET", self._stream_url, headers=headers) as resp:
            with self._stream_lock:
                if generation != self._stream_generation or self._stream_stop.is_set():
                    return
                self._active_stream_resp = resp
            try:
                _transport.require_identity(resp.headers)
                self._check_stream_status(resp)
                if generation != self._stream_generation:
                    return
                self._logger.info("nexus: SSE stream connected")
                _mark_stream_connected(self)
                _safe_call(self._observer, "on_connected", logger=self._logger)
                self._read_events(resp, generation)
            finally:
                with self._stream_lock:
                    if self._active_stream_resp is resp:
                        self._active_stream_resp = None

    def _read_events(self, resp: httpx.Response, generation: int) -> None:
        current_event = ""
        line_buf = _BoundedLineBuffer(_MAX_SSE_LINE_BYTES)
        for chunk in _transport.raw_chunks(resp):
            if self._stream_stop.is_set() or generation != self._stream_generation:
                return
            _note_stream_alive(self)
            for line in line_buf.push(chunk):
                current_event = self._handle_sse_line(line, current_event)
            if self._stream_renewed.is_set():
                raise _StreamRenewed()
        raise OSError("SSE stream closed by server")

    def _handle_sse_line(self, line: str, current_event: str) -> str:
        action, next_event = _classify_sse_line(line, current_event)
        if action == "auth":
            self._handle_auth_expiring()
        elif action == "dispatch":
            self._dispatch_sse_event(current_event)
        return next_event

    def _check_stream_status(self, resp: httpx.Response) -> None:
        if resp.status_code == 200:
            _require_event_stream(resp)
            return
        body = _transport.read_bounded(
            _transport.raw_chunks(resp), limit=_ERROR_BODY_BYTES, deadline=float("inf"), truncate=True
        )
        raise _stream_failure(self, Reply(resp.status_code, resp.headers, body))

    def _dispatch_sse_event(self, event: str) -> None:
        _safe_call(self._observer, "on_event", event, logger=self._logger)
        self._logger.debug(f"nexus: SSE event={event} - requesting a sync")
        self._event_syncs.request()

    def _event_sync(self) -> None:
        try:
            self.sync()
        except Exception as ex:  # noqa: BLE001 -- an SSE-triggered sync failure must not end the stream
            _report_background_failure(self, ex)

    def _handle_auth_expiring(self) -> None:
        """Renew the WIF session off the reader, at most once a minute, then reconnect the stream."""
        if self._credential is None:
            return
        _safe_call(self._observer, "on_event", _SSE_AUTH_EXPIRING, logger=self._logger)
        if not self._claim_renewal():
            return

        def _bg() -> None:
            try:
                self._refresh_session()
                self._stream_renewed.set()
            except Exception as ex:  # noqa: BLE001 -- detached refresh thread; a failure here must not kill the thread silently
                self._logger.error("nexus: pre-emptive WIF refresh failed", cause=ex)
            finally:
                with self._renew_lock:
                    self._renewing = False

        self._spawn(_bg, "westyx-nexus-wif-refresh")

    def _claim_renewal(self) -> bool:
        now = _clock.monotonic()
        with self._renew_lock:
            if self._renewing or now - self._last_renewal < _AUTH_EXPIRING_MIN_INTERVAL_S:
                return False
            self._renewing = True
            self._last_renewal = now
            return True

    def _send_authed(
        self, method: str, url: str, *, cap: int, json_body: object = None, extra: dict[str, str] | None = None
    ) -> Reply:
        """Send with the current credential; a 401 on a WIF session renews it once and retries."""
        reply = _transport.send(
            self._sync_http, method, url, headers={**self._auth_headers(), **(extra or {})},
            json_body=json_body, cap=cap, timeout_s=self._timeout,
        )
        if reply.status != 401 or self._credential is None or self._session is None:
            return reply
        try:
            self._refresh_session()
        except Exception:  # noqa: BLE001 -- the 401 stays the answer the caller maps and holds on
            return reply
        return _transport.send(
            self._sync_http, method, url, headers={**self._auth_headers(), **(extra or {})},
            json_body=json_body, cap=cap, timeout_s=self._timeout,
        )

    def _fetch_snapshot(self, etag: str | None) -> SyncSnapshot | None:
        """Single sync call. Returns ``None`` on 304 Not Modified. Raises
        :class:`NexusBillingError` on 402, arming the billing throttle.
        """
        extra = {_HEADER_IF_NONE_MATCH: etag} if etag else {}
        try:
            reply = self._send_authed("GET", self._sync_url, cap=_transport.SYNC_MAX_BYTES, extra=extra)
        except httpx.HTTPError as ex:
            raise NexusError("nexus: sync request failed") from ex
        return _snapshot_or_none(self, reply)


def _snapshot_or_none(client: _ErrorRaiser, reply: Reply) -> SyncSnapshot | None:
    """``None`` for a 304, the snapshot for a 200, the typed error for anything else."""
    if reply.status == 304:
        return None
    if reply.status != 200:
        _raise_api_error(client, "sync", reply, client._unauthorized())
    return _snapshot_from(_transport.json_object(reply.body, "sync"), reply)


def _snapshot_from(data: Mapping[str, Any], response: Reply) -> SyncSnapshot:
    """The snapshot a decoded 200 sync response describes - shared by both clients."""
    key_type, service_kind, configs, secrets, flags = parse_sync_response(data)
    return SyncSnapshot(
        key_type=key_type,
        kind=service_kind,
        configs=configs,
        secrets=secrets,
        flags=flags,
        synced_at=_clock.wall(),
        synced_monotonic=_clock.monotonic(),
        etag=_coerce_etag(response.headers.get("ETag")),
        errors=parse_sync_errors(data),
    )


def _reconnect_delay_for(client: _StreamReconnector, ex: BaseException) -> float:
    """Map a stream error to the delay before the next connection attempt."""
    if isinstance(ex, _StreamRenewed):
        was_active = client._stream_active
        client._stream_active = False
        if was_active:
            _safe_call(client._observer, _ON_DISCONNECTED, None, logger=client._logger)
        return 0.0
    if isinstance(ex, _StreamTooManyRequests):
        return _rate_limited_delay(client, ex.retry_after)
    if isinstance(ex, _StreamRetryAfter):
        client._stream_active = False
        client._logger.info(f"nexus: SSE server shutting down - reconnecting in {ex.retry_after:.0f}s")
        return ex.retry_after
    return _transport_error_delay(client, ex)


class _SessionHolder(Protocol):
    _session: Session | None
    _api_key: str
    _logger: NexusLogger


def _is_refusal(err: BaseException) -> bool:
    return isinstance(err, NexusRateLimitedError) or (isinstance(err, NexusError) and holds_for(err, _EXCHANGE_SCOPE))


def _refresh_failure(client: _SessionHolder, ex: Exception) -> Exception | None:
    """What a request raises when the WIF session could not be refreshed, or ``None`` to go on.

    A still-valid session carries it, then the static api_key; a credential that
    is gone fails closed at once, and otherwise the session has expired.
    """
    if isinstance(ex, NexusWIFNotConfiguredError):
        return ex
    # A refusal (lockdown, switched-off environment, 401, 402, 410, 429) is the server's
    # answer, not an outage: no held session or api_key may paper over it.
    for cause in _causes(ex):
        if _is_refusal(cause):
            return cause  # type: ignore[return-value]
    held = client._session
    if held is not None and not held.expiring_soon(0):
        client._logger.warning(
            "nexus: WIF session refresh failed - using the current session until it expires"
            f" ({held.expires_at - _clock.monotonic():.0f}s left): {ex}"
        )
        return None
    if client._api_key:
        client._logger.warning(f"nexus: WIF session refresh failed - falling back to the api_key: {ex}")
        return None
    expired = NexusSessionExpiredError("WIF session expired and refreshing it failed")
    expired.__cause__ = ex
    return expired


class _StreamTooManyRequests(Exception):
    """Carries a 429 Retry-After value (in seconds) out of _connect_and_read_stream.

    When the server provided a parseable Retry-After header the SDK uses
    ``retry_after`` to schedule a reconnect (clamped to [5, 300] seconds).
    When the header was absent or unparseable ``retry_after`` is ``None`` and
    the SDK preserves the historical terminate-on-429 + TTL polling fallback.
    """

    def __init__(self, retry_after: float | None = None) -> None:
        super().__init__(f"stream rate-limited; retry_after={retry_after}")
        self.retry_after = retry_after
