"""Asynchronous :class:`AsyncNexusClient` for the Westyx Nexus SDK.

For FastAPI / aiohttp / asyncio code. Identical cache shape and SSE protocol
to the synchronous :class:`~westyx_nexus.NexusClient`; the difference is
:class:`httpx.AsyncClient` underneath, ``async`` cache reads on the
``async_*`` methods, and ``asyncio.Task``-driven background work.
"""

from __future__ import annotations

import asyncio
import contextlib
import inspect
from collections.abc import Coroutine
from types import TracebackType
from typing import Any, Self, TypeVar, assert_never

import httpx

from . import _clock, _transport
from ._holds import Holds
from ._snapshot import (
    SyncError,
    SyncSnapshot,
)
from ._transport import ERROR_BODY_BYTES as _ERROR_BODY_BYTES
from ._transport import Reply
from .client import (
    _AUTH_EXPIRING_MIN_INTERVAL_S,
    _HEADER_API_KEY,
    _HEADER_AUTHORIZATION,
    _HEADER_IF_NONE_MATCH,
    _MAX_SSE_LINE_BYTES,
    _SESSION_REFRESH_WINDOW_S,
    _SSE_AUTH_EXPIRING,
    _api_error,
    _background_sync_due,
    _BoundedLineBuffer,
    _causes,
    _classify_sse_line,
    _construct_client,
    _delete_secret_write,
    _empty_snapshot,
    _Endpoints,
    _evaluate_payload,
    _evaluate_results,
    _exchange_refusals_held,
    _FileSecretManager,
    _mark_stream_connected,
    _note_stream_alive,
    _on_stream_held,
    _parse_exchange_response,
    _raise_api_error,
    _ReadAPI,
    _reconnect_delay_for,
    _record_refusal,
    _record_sync_errors,
    _refresh_failure,
    _refreshed,
    _refuse_during_hold,
    _register_client,
    _report_background_failure,
    _require_event_stream,
    _resolve_create_context,
    _resolve_polling_schedule,
    _set_secret_write,
    _snapshot_or_none,
    _stream_failure,
    _stream_timeout,
    _StreamHeld,
    _StreamRenewed,
    _Write,
)
from .config import NexusConfig
from .errors import (
    NexusClosedError,
    NexusError,
    NexusInitError,
    NexusSessionExpiredError,
    NexusUnauthorizedError,
    NexusWIFNotConfiguredError,
    NexusWIFTokenExchangeFailedError,
)
from .logger import NexusLogger, clean, report_startup, startup_summary
from .observer import (
    StreamObserver,
    _safe_call,
)
from .wif import (
    ExchangeCredential,
    ExchangeSource,
    Session,
    SessionCredential,
    WIFCredential,
    WIFProvider,
    clamp_expires_in,
    valid_token,
)

T = TypeVar("T")


async def _resolve_exchange_payload_async(source: ExchangeSource) -> dict[str, Any]:
    """Resolve the token-exchange body from an exchange source without ever
    blocking the event loop.

    The source is INVOKED inside a worker thread (``run_in_executor``) - the
    synchronous GCP/Azure metadata and aws_iam STS-signing sources do blocking
    I/O, so calling them on the loop thread would stall the whole event loop.
    If the source is an async token source (returns a coroutine), that coroutine
    is scheduled back on the loop and awaited there.

    This fixes the async-client-blocks-the-event-loop finding: no sync HTTP call
    to a metadata server ever runs on the event loop.
    """
    loop = asyncio.get_running_loop()
    result = await loop.run_in_executor(None, source)
    if inspect.isawaitable(result):
        # An async token source returns a coroutine cheaply (no I/O yet); await
        # it on the loop where it belongs.
        return await result
    return result


class AsyncNexusClient(_ReadAPI):
    """Async counterpart of :class:`~westyx_nexus.NexusClient`.

    Use inside FastAPI / aiohttp / asyncio code. Read methods are non-async
    (they hit the in-memory cache); only :meth:`sync` and the lifecycle
    methods are coroutines.

    Example::

        from westyx_nexus import AsyncNexusClient, NexusConfig

        async def main() -> None:
            client = await AsyncNexusClient.create(NexusConfig(
                base_url="https://blue-ocean-a5rx7.westyx.dev",
                api_key="wxs_...",
            ))
            try:
                db_url = client.get_config("database.url")
                stripe = client.get_secret("stripe.key")
                new_flow = client.get_flag("checkout.v2", default=False)
            finally:
                await client.close()
    """

    def __init__(
        self,
        *,
        endpoints: _Endpoints,
        api_key: str,
        key_type: str,
        ttl: float,
        sync_http: httpx.AsyncClient,
        timeout: float = 10.0,
        stream_http: httpx.AsyncClient,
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
        self._sync_http = sync_http
        self._stream_http = stream_http
        self._logger = logger
        self._observer = observer
        self._credential = credential
        self._wif_provider = credential.provider if credential is not None else ""
        self._session: Session | None = None
        self._session_lock = asyncio.Lock()
        self._snapshot = _empty_snapshot()
        self._sync_in_flight = False
        self._sync_lock = asyncio.Lock()
        # Every refusal's hold; any successful sync clears it. Reads keep serving the cache.
        self._holds = Holds()
        self._file_secrets = _FileSecretManager()
        self._log_sync_errors = log_sync_errors
        self._sync_errors: tuple[SyncError, ...] = ()
        self._init_change_listeners()

        self._stream_task: asyncio.Task[None] | None = None
        # Every background task, strongly referenced: the loop holds only weak ones.
        self._tasks: set[asyncio.Task[None]] = set()
        self._stream_wake = asyncio.Event()
        self._stream_renewed = False
        self._renewing = False
        self._last_renewal = float("-inf")
        self._event_sync_running = False
        self._event_sync_queued = False
        self._stream_connected_at: float | None = None
        self._stream_active = False
        self._stream_failures = 0
        self._stream_backoff_index = 0
        self._stream_stop = asyncio.Event()
        # Resolved once - an invalid value must fail at construction.
        self._polling_schedule = _resolve_polling_schedule(sse_reconnect_cooldown)
        self._polling_attempts: int = 0
        self._closed = False
        _register_client(self)

    @classmethod
    async def create(cls, config: NexusConfig) -> AsyncNexusClient:
        """Create a client and run a blocking initial sync.

        Either ``api_key`` or :attr:`NexusConfig.wif` (enabled) must be
        supplied.

        :raises NexusInitError: when the initial sync fails for any reason.
        :raises ValueError: when ``base_url`` or auth is missing/invalid.
        """
        ctx = _resolve_create_context(config)
        sync_http = _transport.new_async_client(
            ctx.timeout, proxy=ctx.proxy_url, verify=ctx.verify, trust_env=ctx.trust_env
        )
        stream_http = _transport.new_async_client(
            _stream_timeout(ctx.timeout, ctx.stream_idle),
            proxy=ctx.proxy_url,
            verify=ctx.verify,
            trust_env=ctx.trust_env,
        )
        client = _construct_client(
            cls, config=config, ctx=ctx, sync_http=sync_http, stream_http=stream_http
        )

        try:
            if ctx.credential is not None:
                await client._refresh_session()
            await client.sync()
        except Exception as ex:
            await client.close()
            raise NexusInitError("initial sync failed") from ex

        ctx.logger.info(
            f"nexus: client ready (key_type={client._key_type}, kind={client._snapshot.kind!r}, "
            f"wif={'on' if ctx.credential else 'off'}, ttl={ctx.ttl}s)"
        )
        snap = client._snapshot
        report_startup(
            ctx.logger,
            startup_summary(snap.configs, snap.secrets, snap.flags),
            logger_supplied=config.logger is not None,
        )
        if config.stream:
            client.connect_stream()
        return client

    async def evaluate_ab(
        self,
        keys: list[str],
        user_id: str,
        attributes: dict[str, Any],
    ) -> dict[str, bool]:
        """Batch-evaluate AB Testing flags for a given user (async).

        See :meth:`NexusClient.evaluate_ab` for the full contract.
        """
        self._require_open()
        _refuse_during_hold(self)
        if self._credential is not None:
            await self._ensure_session_fresh()
        payload = _evaluate_payload(keys, user_id, attributes)
        try:
            reply = await self._send_authed(
                "POST", self._evaluate_ab_url, cap=_transport.EVALUATE_MAX_BYTES, json_body=payload
            )
        except httpx.HTTPError as ex:
            raise NexusError("nexus: evaluate_ab request failed") from ex
        if reply.status != 200:
            _raise_api_error(self, "evaluate_ab", reply, self._unauthorized(), ab_addon=True)
        return _evaluate_results(reply)

    # ── Write API ─────────────────────────────────────────────────────────────

    async def set_secret(
        self,
        key: str,
        value: str,
        secret_type: str = "text",  # nosec B107  # noqa: S107
    ) -> None:
        """Create or update a secret (async). See :meth:`NexusClient.set_secret`."""
        self._guard_secrets()
        await self._write(_set_secret_write(key, value, secret_type))

    async def delete_secret(self, key: str) -> None:
        """Delete all versions of a secret (async). See :meth:`NexusClient.delete_secret`."""
        self._guard_secrets()
        await self._write(_delete_secret_write(key))

    async def delete_secret_version(self, key: str, version: int) -> None:
        """Delete one version of a secret (async). See :meth:`NexusClient.delete_secret_version`."""
        self._guard_secrets()
        await self._write(_delete_secret_write(key, version))

    async def _write(self, write: _Write) -> None:
        self._require_open()
        _refuse_during_hold(self)
        if self._credential is not None:
            await self._ensure_session_fresh()
        try:
            reply = await self._send_authed(
                write.method, self._base_url + write.path, cap=_transport.WRITE_MAX_BYTES, json_body=write.body
            )
        except httpx.HTTPError as ex:
            raise NexusError(f"nexus: {write.op} request failed") from ex
        if reply.status != write.ok:
            _raise_api_error(self, write.op, reply, self._unauthorized())

    # ── Sync / stream control ─────────────────────────────────────────────────

    async def sync(self) -> None:
        self._require_open()
        _refuse_during_hold(self)
        async with self._sync_lock:
            changed = await self._sync_locked()
        if changed:
            self._changed()

    async def _sync_locked(self) -> bool:
        if self._credential is not None:
            await self._ensure_session_fresh()
        current = self._snapshot
        next_snap = await self._fetch_snapshot(current.etag)
        # 200 and 304 alike clear every hold - a 304 is a successful sync.
        if self._holds.clear():
            self._stream_wake.set()
        if next_snap is None:
            self._snapshot = _refreshed(current)
            self._logger.debug("nexus: sync 304 Not Modified - cache retained")
            return False
        # Files first (off the loop - blocking I/O): a reader that sees the new
        # snapshot also finds its file secrets.
        loop = asyncio.get_running_loop()
        await loop.run_in_executor(None, self._file_secrets.update, next_snap.secrets)
        self._snapshot = next_snap
        _record_sync_errors(self, next_snap.errors)
        self._logger.debug(
            f"nexus: sync OK - configs={len(next_snap.configs)} "
            f"secrets={len(next_snap.secrets)} flags={len(next_snap.flags)} "
            f"key_type={next_snap.key_type} kind={next_snap.kind!r}"
        )
        return True

    def connect_stream(self) -> None:
        self._require_open()
        if self._stream_task is not None and not self._stream_task.done():
            return
        self._stream_stop.clear()
        self._stream_wake.clear()
        loop = asyncio.get_running_loop()
        self._stream_task = loop.create_task(self._run_stream(), name="westyx-nexus-sse")

    async def disconnect_stream(self) -> None:
        was_active = self._stream_active
        self._stream_stop.set()
        self._stream_wake.set()
        self._stream_active = False
        task = self._stream_task
        self._stream_task = None
        if task is not None and not task.done():
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await task
        if was_active:
            _safe_call(self._observer, "on_disconnected", None, logger=self._logger)

    async def close(self) -> None:
        """Stop the stream and every background task, remove file secrets, release the HTTP clients.

        Idempotent; request methods raise :class:`NexusClosedError` afterwards.
        """
        if self._closed:
            return
        self._closed = True
        await self.disconnect_stream()
        current = asyncio.current_task()
        tasks = [t for t in self._tasks if t is not current]
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        # Remove temp files off the event loop - unlink/rmdir are blocking I/O.
        loop = asyncio.get_running_loop()
        await loop.run_in_executor(None, self._file_secrets.cleanup)
        await self._sync_http.aclose()
        await self._stream_http.aclose()

    def _require_open(self) -> None:
        if self._closed:
            raise NexusClosedError()

    def _after_fork_in_child(self) -> None:
        """An event loop cannot cross fork(): an inherited async client is closed, and its files are the parent's."""
        self._closed = True
        self._file_secrets.disown_after_fork()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.close()

    # ── Internal helpers ──────────────────────────────────────────────────────

    def _unauthorized(self) -> NexusUnauthorizedError | NexusSessionExpiredError:
        """See :meth:`NexusClient._unauthorized` - names the renew command when
        the rejected session came from a developer credential, or reports
        NexusSessionExpiredError when no static api_key fallback exists.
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
        if self._session is not None and not self._session.expiring_soon(0):
            return {_HEADER_AUTHORIZATION: f"Bearer {self._session.token}"}
        return {_HEADER_API_KEY: self._api_key}

    async def _ensure_session_fresh(self) -> None:
        async with self._session_lock:
            if self._session is None or self._session.expiring_soon(_SESSION_REFRESH_WINDOW_S):
                try:
                    await self._refresh_session_locked()
                except Exception as ex:
                    failure = _refresh_failure(self, ex)
                    if failure is ex:
                        raise
                    if failure is not None and failure in _causes(ex):
                        raise failure from None  # the server's refusal itself, not the wrapper
                    if failure is not None:
                        raise failure from ex

    async def _refresh_session(self) -> None:
        async with self._session_lock:
            await self._refresh_session_locked()

    async def _refresh_session_locked(self) -> None:
        # See the sync client: an assert here vanishes under python -O.
        credential = self._credential
        if credential is None:
            raise NexusWIFTokenExchangeFailedError(
                "no WIF credential configured - session refresh requires WIFConfig(enabled=True)"
            )
        match credential:
            case SessionCredential():
                await self._adopt_developer_session(credential)
            case ExchangeCredential():
                await self._exchange_session(credential)
            case _ as unreachable:
                assert_never(unreachable)

    async def _adopt_developer_session(self, credential: SessionCredential) -> None:
        """Load an already-issued session token. Reads a file, so it is offloaded
        to a worker thread; no network call is made.
        """
        loop = asyncio.get_running_loop()
        session = await loop.run_in_executor(None, credential.source)
        self._session = Session(
            token=session.token,
            expires_at=_clock.monotonic() + (session.expires_at - _clock.wall()),
            service_kind="",
            wif_provider=credential.provider,
        )
        # The token itself is never logged - only where it came from.
        self._logger.info(f"nexus: developer WIF session loaded from {session.origin}")

    async def _exchange_session(self, credential: ExchangeCredential) -> None:
        try:
            payload = await _resolve_exchange_payload_async(credential.source)
        except (NexusWIFTokenExchangeFailedError, NexusWIFNotConfiguredError):
            raise
        except Exception as ex:
            raise NexusWIFTokenExchangeFailedError(
                f"WIF token-source failed: {ex}"
            ) from ex

        try:
            resp = await _transport.send_async(
                self._sync_http, "POST", self._token_exchange_url, headers={},
                json_body=payload, cap=_transport.EXCHANGE_MAX_BYTES, timeout_s=self._timeout,
            )
        except httpx.HTTPError as ex:
            raise NexusWIFTokenExchangeFailedError("token-exchange request failed") from ex

        if resp.status != 200:
            raise NexusWIFTokenExchangeFailedError(
                f"token-exchange returned HTTP {resp.status}"
            ) from _record_refusal(self, _api_error("token-exchange", resp, NexusUnauthorizedError()), "token-exchange")
        body = _parse_exchange_response(resp.body)

        token = valid_token(body.get("session_token"), "token-exchange session_token")
        # Finding E: clamp expires_in to a sane floor/ceiling (no refresh storm).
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

    def _spawn(self, work: Coroutine[Any, Any, None], name: str) -> bool:
        """Run ``work`` as a tracked task; False (and ``work`` closed) when closed or no loop is running."""
        if self._closed:
            work.close()
            return False
        try:
            task = asyncio.get_running_loop().create_task(work, name=name)
        except RuntimeError:
            work.close()
            return False
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        return True

    def _ensure_fresh(self) -> None:
        if self._closed or not _background_sync_due(self) or self._sync_in_flight:
            return
        self._sync_in_flight = True

        async def _bg() -> None:
            try:
                await self.sync()
            except Exception as ex:  # noqa: BLE001 -- background worker must survive any sync failure; reported below
                _report_background_failure(self, ex)
            finally:
                self._sync_in_flight = False

        if not self._spawn(_bg(), "westyx-nexus-bg"):
            # No running loop - the next read retries.
            self._sync_in_flight = False

    async def _wait_for(self, delay: float) -> bool:
        """Sleep up to ``delay``; a lifted hold or close wakes it early. True means stop."""
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(self._stream_wake.wait(), timeout=delay)
        self._stream_wake.clear()
        return self._stream_stop.is_set()

    async def _run_stream(self) -> None:
        self._stream_failures = 0
        self._stream_backoff_index = 0
        while not self._stream_stop.is_set():
            held = self._holds.wait_s()
            if held > 0:
                if await self._wait_for(held):
                    return
                continue
            try:
                await self._connect_and_read_stream()
                return
            except asyncio.CancelledError:
                self._stream_active = False
                raise
            except _StreamHeld as ex:
                _on_stream_held(self, ex)
            except Exception as ex:  # noqa: BLE001 -- stream worker must survive any transport fault
                if await self._wait_for(_reconnect_delay_for(self, ex)):
                    return

    async def _connect_and_read_stream(self) -> None:
        if self._credential is not None:
            with _exchange_refusals_held(self):
                await self._ensure_session_fresh()
        self._stream_renewed = False
        headers = _transport.sdk_headers(
            {**self._auth_headers(), "Accept": "text/event-stream", "Cache-Control": "no-cache"}
        )
        async with self._stream_http.stream("GET", self._stream_url, headers=headers) as resp:
            _transport.require_identity(resp.headers)
            await self._check_stream_status(resp)
            self._logger.info("nexus: SSE stream connected")
            _mark_stream_connected(self)
            _safe_call(self._observer, "on_connected", logger=self._logger)
            await self._read_events(resp)

    async def _read_events(self, resp: httpx.Response) -> None:
        current_event = ""
        line_buf = _BoundedLineBuffer(_MAX_SSE_LINE_BYTES)
        async for chunk in _transport.raw_chunks_async(resp):
            if self._stream_stop.is_set():
                return
            _note_stream_alive(self)
            for line in line_buf.push(chunk):
                current_event = self._handle_sse_line(line, current_event)
            if self._stream_renewed:
                raise _StreamRenewed()
        raise OSError("SSE stream closed by server")

    def _handle_sse_line(self, line: str, current_event: str) -> str:
        action, next_event = _classify_sse_line(line, current_event)
        if action == "auth":
            self._handle_auth_expiring()
        elif action == "dispatch":
            self._dispatch_sse_event(current_event)
        return next_event

    async def _check_stream_status(self, resp: httpx.Response) -> None:
        if resp.status_code == 200:
            _require_event_stream(resp)
            return
        body = await _transport.read_bounded_async(
            _transport.raw_chunks_async(resp), limit=_ERROR_BODY_BYTES, truncate=True
        )
        raise _stream_failure(self, Reply(resp.status_code, resp.headers, body))

    def _dispatch_sse_event(self, event: str) -> None:
        """Coalesce event syncs off the reader: one in flight, one queued."""
        _safe_call(self._observer, "on_event", event, logger=self._logger)
        self._logger.debug(f"nexus: SSE event={event} - requesting a sync")
        if self._event_sync_running:
            self._event_sync_queued = True
            return
        self._event_sync_running = True
        if not self._spawn(self._drain_event_syncs(), "westyx-nexus-event-sync"):
            self._event_sync_running = False

    async def _drain_event_syncs(self) -> None:
        try:
            while True:
                self._event_sync_queued = False
                try:
                    await self.sync()
                except Exception as ex:  # noqa: BLE001 -- an SSE-triggered sync failure must not end the stream
                    _report_background_failure(self, ex)
                if not self._event_sync_queued:
                    return
        finally:
            self._event_sync_running = False

    def _handle_auth_expiring(self) -> None:
        """Renew the WIF session off the reader, at most once a minute, then reconnect the stream."""
        if self._credential is None:
            return
        _safe_call(self._observer, "on_event", _SSE_AUTH_EXPIRING, logger=self._logger)
        now = _clock.monotonic()
        if self._renewing or now - self._last_renewal < _AUTH_EXPIRING_MIN_INTERVAL_S:
            return
        self._renewing = True
        self._last_renewal = now

        async def _bg() -> None:
            try:
                await self._refresh_session()
                self._stream_renewed = True
            except Exception as ex:  # noqa: BLE001 -- detached refresh task; a failure here must not surface unhandled
                self._logger.error("nexus: pre-emptive WIF refresh failed", cause=ex)
            finally:
                self._renewing = False

        if not self._spawn(_bg(), "westyx-nexus-wif-refresh"):
            self._renewing = False

    async def _send_authed(
        self, method: str, url: str, *, cap: int, json_body: object = None, extra: dict[str, str] | None = None
    ) -> Reply:
        """Send with the current credential; a 401 on a WIF session renews it once and retries."""
        reply = await _transport.send_async(
            self._sync_http, method, url, headers={**self._auth_headers(), **(extra or {})},
            json_body=json_body, cap=cap, timeout_s=self._timeout,
        )
        if reply.status != 401 or self._credential is None or self._session is None:
            return reply
        try:
            await self._refresh_session()
        except Exception:  # noqa: BLE001 -- the 401 stays the answer the caller maps and holds on
            return reply
        return await _transport.send_async(
            self._sync_http, method, url, headers={**self._auth_headers(), **(extra or {})},
            json_body=json_body, cap=cap, timeout_s=self._timeout,
        )

    async def _fetch_snapshot(self, etag: str | None) -> SyncSnapshot | None:
        """Single async sync call. Returns ``None`` on 304 Not Modified."""
        extra = {_HEADER_IF_NONE_MATCH: etag} if etag else {}
        try:
            reply = await self._send_authed("GET", self._sync_url, cap=_transport.SYNC_MAX_BYTES, extra=extra)
        except httpx.HTTPError as ex:
            raise NexusError("nexus: sync request failed") from ex
        return _snapshot_or_none(self, reply)
