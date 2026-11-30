"""Tests for the synchronous :class:`NexusClient`."""

from __future__ import annotations

import hashlib
import os
import tempfile
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from _clock import FakeClock

from westyx_nexus import (
    FALLBACK_REASON_MAX_ERRORS,
    NexusAbAddonNotAvailableError,
    NexusBillingError,
    NexusClient,
    NexusConfig,
    NexusError,
    NexusInitError,
    NexusPublicKeyError,
    NexusQuarantinedError,
    NexusSecretNotFoundError,
    NexusServiceKindMismatchError,
    NexusWIFTokenExchangeFailedError,
    StreamObserver,
    WIFConfig,
)


def _config(base_url: str, api_key: str = "wxs_test", **kw) -> NexusConfig:
    # Disable SSE to avoid background threads in unit tests.
    return NexusConfig(base_url=base_url, api_key=api_key, stream=False, **kw)


def test_initial_sync_populates_cache(mock_server: str) -> None:
    with NexusClient.create(_config(mock_server)) as client:
        assert client.key_type == "sk"
        assert client.get_config("database.url") == "postgres://localhost"
        assert client.get_config("max.items") == 42
        assert client.get_flag("new.checkout") is True
        assert client.get_flag("missing.flag") is False
        assert client.get_secret("DB_PASSWORD") == "super-secret"


def test_get_config_default_returned_when_missing(mock_server: str) -> None:
    with NexusClient.create(_config(mock_server)) as client:
        assert client.get_config("not-there") is None
        assert client.get_config("not-there", default="fallback") == "fallback"


def test_get_config_as_coerces_types(mock_server: str) -> None:
    with NexusClient.create(_config(mock_server)) as client:
        assert client.get_config_as("max.items", int) == 42


def test_public_key_blocks_secret_access(mock_server: str) -> None:
    with NexusClient.create(_config(mock_server, api_key="wxp_test")) as client:
        assert client.key_type == "pk"
        with pytest.raises(NexusPublicKeyError):
            client.get_secret("DB_PASSWORD")


def test_missing_secret_raises(mock_server: str) -> None:
    with NexusClient.create(_config(mock_server)) as client, pytest.raises(NexusSecretNotFoundError):
        client.get_secret("does.not.exist")


def test_init_fails_when_server_returns_401(mock_server: str, mock_state) -> None:
    mock_state.sync_status = 401
    cfg = _config(mock_server)
    with pytest.raises(NexusInitError):
        NexusClient.create(cfg)


def test_get_all_helpers(mock_server: str) -> None:
    with NexusClient.create(_config(mock_server)) as client:
        configs = client.get_all_configs()
        flags = client.get_all_flags()
        assert configs["database.url"] == "postgres://localhost"
        assert flags["new.checkout"] is True


def test_stream_disabled_when_stream_false(mock_server: str) -> None:
    with NexusClient.create(_config(mock_server)) as client:
        assert client.stream_connected is False


# ── v0.2.0 - service-kind awareness ──────────────────────────────────────────


def test_kind_propagated_from_sync_response(mock_server: str) -> None:
    with NexusClient.create(_config(mock_server)) as client:
        assert client.kind == "backend"


def test_get_secret_blocked_on_frontend_kind(
    mock_server: str, mock_state, frontend_body: dict
) -> None:
    mock_state.body_override = frontend_body
    # Use wxs_ key so PublicKeyError isn't the trigger - the kind=frontend
    # block must override even wxs_ keys.
    with NexusClient.create(_config(mock_server, api_key="wxs_x")) as client:
        assert client.kind == "frontend"
        with pytest.raises(NexusServiceKindMismatchError):
            client.get_secret("DB_PASSWORD")


# ── v0.2.0 - 402 Payment Required ────────────────────────────────────────────


def test_init_fails_when_server_returns_402(mock_server: str, mock_state) -> None:
    mock_state.sync_status = 402
    cfg = _config(mock_server)
    with pytest.raises(NexusInitError) as ex:
        NexusClient.create(cfg)
    # The cause must be the billing error so callers can inspect it.
    assert isinstance(ex.value.__cause__, NexusBillingError)


def test_402_after_initial_sync_sets_flag_and_serves_cache(
    mock_server: str, mock_state
) -> None:
    # First sync succeeds, then flip to 402 - the cache must continue serving
    # and billing_overdue must reflect the state after a forced re-sync.
    # The throttle-and-recover behaviour lives in test_billing_throttle.py.
    with NexusClient.create(_config(mock_server)) as client:
        assert client.billing_overdue is False
        mock_state.sync_status = 402
        with pytest.raises(NexusBillingError):
            client.sync()
        assert client.billing_overdue is True
        # Reads still work - cache is served despite 402.
        assert client.get_config("database.url") == "postgres://localhost"


# ── v0.2.0 - stream observer ────────────────────────────────────────────────


class _RecordingObserver:
    def __init__(self) -> None:
        self.events: list[tuple[str, object]] = []
        self.lock = threading.Lock()

    def on_connected(self) -> None:
        with self.lock:
            self.events.append(("connected", None))

    def on_disconnected(self, cause: BaseException | None) -> None:
        with self.lock:
            self.events.append(("disconnected", cause))

    def on_event(self, name: str) -> None:
        with self.lock:
            self.events.append(("event", name))

    def on_reconnect_attempt(self, attempt: int) -> None:
        with self.lock:
            self.events.append(("reconnect", attempt))

    def on_fallback(self, reason: str) -> None:
        with self.lock:
            self.events.append(("fallback", reason))

    def on_quarantined(self, reason: str, expires_at) -> None:
        with self.lock:
            self.events.append(("quarantined", (reason, expires_at)))


def test_observer_implements_protocol() -> None:
    obs = _RecordingObserver()
    assert isinstance(obs, StreamObserver)


def test_observer_on_fallback_after_max_errors(mock_server: str) -> None:
    # The conftest stream endpoint returns 503, which is an "unexpected
    # status" - counts as a transport error and triggers fallback after 3
    # attempts. Use a tiny backoff via no-op patch isn't easy, so we accept
    # the ~7 second wait of the default backoff.
    obs = _RecordingObserver()
    with NexusClient.create(
        NexusConfig(
            base_url=mock_server,
            api_key="wxs_test",
            stream=False,  # connect manually so we can wait
            stream_observer=obs,
        )
    ) as client:
        client.connect_stream()
        # Wait for fallback or up to 15s
        deadline_loops = 150
        while deadline_loops > 0:
            with obs.lock:
                if any(e[0] == "fallback" for e in obs.events):
                    break
            import time as _t
            _t.sleep(0.1)
            deadline_loops -= 1

    fallbacks = [e for e in obs.events if e[0] == "fallback"]
    assert len(fallbacks) == 1
    assert fallbacks[0][1] == FALLBACK_REASON_MAX_ERRORS


# ── v0.2.0 - WIF / split clients ─────────────────────────────────────────────


def test_wif_token_source_drives_bearer_auth(mock_server: str, mock_state) -> None:
    """A custom token_source should produce a session token via the
    token-exchange endpoint, and the SDK must send Authorization: Bearer …
    on subsequent /sync calls (not X-Nexus-API-Key).
    """

    def fake_token_source() -> str:
        return "oidc-fake-jwt"

    with NexusClient.create(
        NexusConfig(
            base_url=mock_server,
            stream=False,
            wif=WIFConfig(enabled=True, token_source=fake_token_source),
        )
    ) as client:
        assert mock_state.token_exchange_calls == 1
        assert mock_state.last_authorization == "Bearer session-jwt-12345"
        # When WIF is on, the static API-key header must not be set.
        assert mock_state.last_api_key == ""
        # The session's service_kind from the token-exchange response is
        # backend, and the /sync body's service_kind is also backend.
        assert client.kind == "backend"


def test_wif_token_exchange_failure_blocks_init(mock_server: str, mock_state) -> None:
    mock_state.token_exchange_status = 500

    def fake_token_source() -> str:
        return "oidc-fake-jwt"

    cfg = NexusConfig(
        base_url=mock_server,
        stream=False,
        wif=WIFConfig(enabled=True, token_source=fake_token_source),
    )
    with pytest.raises(NexusInitError) as ex:
        NexusClient.create(cfg)
    assert isinstance(ex.value.__cause__, NexusWIFTokenExchangeFailedError)


# ── evaluate_ab - AB Testing batch evaluation ────────────────────────────────


def test_evaluate_ab_returns_results_dict(mock_server: str, mock_state) -> None:
    mock_state.evaluate_ab_body = {
        "results": {"checkout-v2": True, "ui-redesign": False}
    }
    with NexusClient.create(_config(mock_server)) as client:
        result = client.evaluate_ab(
            keys=["checkout-v2", "ui-redesign"],
            user_id="user-abc",
            attributes={"plan": "pro", "country": "HU"},
        )
    assert result == {"checkout-v2": True, "ui-redesign": False}
    assert mock_state.evaluate_ab_calls == 1
    sent = mock_state.last_evaluate_ab_request
    assert sent == {
        "keys": ["checkout-v2", "ui-redesign"],
        "user_id": "user-abc",
        "attributes": {"plan": "pro", "country": "HU"},
    }


def test_evaluate_ab_sends_api_key_header(mock_server: str, mock_state) -> None:
    with NexusClient.create(_config(mock_server)) as client:
        client.evaluate_ab(keys=["x"], user_id="u", attributes={})
    assert mock_state.last_evaluate_ab_api_key == "wxs_test"
    assert mock_state.last_evaluate_ab_authorization == ""


def test_evaluate_ab_403_raises_addon_not_available(
    mock_server: str, mock_state
) -> None:
    with NexusClient.create(_config(mock_server)) as client:
        mock_state.evaluate_ab_status = 403
        with pytest.raises(NexusAbAddonNotAvailableError):
            client.evaluate_ab(keys=["x"], user_id="u", attributes={})


def test_evaluate_ab_401_raises_unauthorized(mock_server: str, mock_state) -> None:
    from westyx_nexus import NexusUnauthorizedError

    with NexusClient.create(_config(mock_server)) as client:
        mock_state.evaluate_ab_status = 401
        with pytest.raises(NexusUnauthorizedError):
            client.evaluate_ab(keys=["x"], user_id="u", attributes={})


def test_evaluate_ab_402_raises_billing_error(mock_server: str, mock_state) -> None:
    with NexusClient.create(_config(mock_server)) as client:
        mock_state.evaluate_ab_status = 402
        with pytest.raises(NexusBillingError):
            client.evaluate_ab(keys=["x"], user_id="u", attributes={})


def test_evaluate_ab_uses_bearer_when_wif_active(mock_server: str, mock_state) -> None:
    def fake_token_source() -> str:
        return "oidc-fake-jwt"

    with NexusClient.create(
        NexusConfig(
            base_url=mock_server,
            stream=False,
            wif=WIFConfig(enabled=True, token_source=fake_token_source),
        )
    ) as client:
        client.evaluate_ab(keys=["x"], user_id="u", attributes={})
    assert mock_state.last_evaluate_ab_authorization == "Bearer session-jwt-12345"
    assert mock_state.last_evaluate_ab_api_key == ""


# ── file-type secrets ───────────────────────────────────────────────────────


def _file_secret_filename(key: str, value: str) -> str:
    """The hash-derived filename of a materialised file secret. Per-client
    isolation lives in the private directory, not the name.
    """
    key_hash = hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]
    value_digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]
    return f"{key_hash}-{value_digest}"


def test_file_secret_path_written_on_sync(
    mock_server: str, mock_state, file_secret_body: dict
) -> None:
    mock_state.body_override = file_secret_body
    value = file_secret_body["secrets"]["TLS_CERT"]["value"]
    with NexusClient.create(_config(mock_server)) as client:
        path = client.get_secret_file_path("TLS_CERT")
        assert path is not None
        p = Path(path)
        assert p.exists()
        assert p.read_text() == value
        # The file lives in a per-client private directory under the temp dir.
        assert p.parent.parent == Path(tempfile.gettempdir())
        assert p.parent.name.startswith("nexus-")
        assert p.name == _file_secret_filename("TLS_CERT", value)
    # close() should clean up the file and the private directory.
    assert not p.exists()
    assert not p.parent.exists()


def test_file_secret_directory_is_owner_only_and_lazy(
    mock_server: str, mock_state, file_secret_body: dict
) -> None:
    """The private directory is 0700 - and absent while no file secret exists."""
    with NexusClient.create(_config(mock_server)) as client:
        assert client._file_secrets._dir is None  # text-only snapshot: no dir
    mock_state.body_override = file_secret_body
    with NexusClient.create(_config(mock_server)) as client:
        path = client.get_secret_file_path("TLS_CERT")
        assert path is not None
        mode = os.stat(Path(path).parent).st_mode & 0o777
        assert mode == 0o700, f"expected 0700, got {mode:#o}"


def test_file_secret_is_owner_readable_only(
    mock_server: str, mock_state, file_secret_body: dict
) -> None:
    """A materialised secret must not be world-readable.

    Path.write_text applies the process umask, which in a shared temp
    directory typically yields 0644 - every local user can read the secret.
    The mode is set at creation, so there is also no window in which the file
    exists with looser permissions.
    """
    mock_state.body_override = file_secret_body
    with NexusClient.create(_config(mock_server)) as client:
        path = client.get_secret_file_path("TLS_CERT")
        assert path is not None
        mode = os.stat(path).st_mode & 0o777
        assert mode == 0o600, f"expected 0600, got {mode:#o}"


def test_file_secrets_are_isolated_between_clients(
    mock_server: str, mock_state, file_secret_body: dict
) -> None:
    """Two clients holding the same secret must not share one file."""
    mock_state.body_override = file_secret_body
    with NexusClient.create(_config(mock_server)) as first:
        with NexusClient.create(_config(mock_server)) as second:
            first_path = first.get_secret_file_path("TLS_CERT")
            second_path = second.get_secret_file_path("TLS_CERT")
            assert first_path is not None
            assert second_path is not None
            assert first_path != second_path
        # second is closed; first's file must have survived
        assert Path(first_path).exists()
        assert not Path(second_path).exists()


def test_get_secret_file_path_returns_none_for_text_secret(
    mock_server: str, mock_state, file_secret_body: dict
) -> None:
    mock_state.body_override = file_secret_body
    with NexusClient.create(_config(mock_server)) as client:
        assert client.get_secret_file_path("DB_PASSWORD") is None


def test_get_secret_file_path_returns_none_for_missing_key(
    mock_server: str, mock_state, file_secret_body: dict
) -> None:
    mock_state.body_override = file_secret_body
    with NexusClient.create(_config(mock_server)) as client:
        assert client.get_secret_file_path("does-not-exist") is None


def test_get_secret_returns_raw_value_for_file_secret(
    mock_server: str, mock_state, file_secret_body: dict
) -> None:
    mock_state.body_override = file_secret_body
    with NexusClient.create(_config(mock_server)) as client:
        assert client.get_secret("TLS_CERT") == file_secret_body["secrets"]["TLS_CERT"]["value"]


def test_file_secret_rewritten_when_value_changes(
    mock_server: str, mock_state, make_file_secret_body
) -> None:
    initial = make_file_secret_body("cert-v1-contents")
    updated = make_file_secret_body("cert-v2-contents-different")
    mock_state.body_override = initial
    with NexusClient.create(_config(mock_server)) as client:
        first_path = client.get_secret_file_path("TLS_CERT")
        assert first_path is not None
        assert Path(first_path).read_text() == "cert-v1-contents"
        # Force the next sync to deliver the new value
        mock_state.body_override = updated
        client.sync()
        second_path = client.get_secret_file_path("TLS_CERT")
        assert second_path is not None
        assert second_path != first_path
        assert Path(second_path).read_text() == "cert-v2-contents-different"
        # Old path must have been cleaned up
        assert not Path(first_path).exists()


def test_file_secret_unchanged_value_not_rewritten(
    mock_server: str, mock_state, file_secret_body: dict
) -> None:
    mock_state.body_override = file_secret_body
    with NexusClient.create(_config(mock_server)) as client:
        path = client.get_secret_file_path("TLS_CERT")
        assert path is not None
        first_mtime = os.path.getmtime(path)
        # Sync again - value did not change, file must not be re-written.
        client.sync()
        second_path = client.get_secret_file_path("TLS_CERT")
        assert second_path == path
        assert os.path.getmtime(path) == first_mtime


def test_file_secret_cleaned_up_on_close(
    mock_server: str, mock_state, file_secret_body: dict
) -> None:
    mock_state.body_override = file_secret_body
    client = NexusClient.create(_config(mock_server))
    path = client.get_secret_file_path("TLS_CERT")
    assert path is not None
    assert Path(path).exists()
    client.close()
    assert not Path(path).exists()


def test_split_clients_consumer_timeout_does_not_kill_stream(mock_server: str) -> None:
    """Regression: a short ``timeout_seconds`` on NexusConfig must NOT
    propagate to the stream client. We assert by inspecting the two
    httpx.Client instances on the constructed NexusClient.
    """
    with NexusClient.create(
        NexusConfig(
            base_url=mock_server,
            api_key="wxs_test",
            stream=False,
            timeout_seconds=0.5,  # very short - would kill SSE if shared
        )
    ) as client:
        # Sync client must respect the user's short timeout.
        sync_timeout = client._sync_http.timeout  # type: ignore[attr-defined]
        # httpx Timeout has connect/read/write/pool - we just check that
        # something on it is the configured 0.5s value.
        assert any(
            getattr(sync_timeout, attr) == 0.5
            for attr in ("connect", "read", "write", "pool")
        )
        # The stream client's read deadline is the 90 s liveness deadline,
        # not the consumer's short timeout - and never None, which would let
        # a reaped connection read as healthy forever.
        stream_timeout = client._stream_http.timeout  # type: ignore[attr-defined]
        assert stream_timeout.read == 90.0, "the SSE read deadline is the idle deadline"
        for attr in ("connect", "write", "pool"):
            assert getattr(stream_timeout, attr) == 0.5, (
                f"{attr} must stay bounded on the stream client"
            )


# ── v0.4.0 - quarantine detection ────────────────────────────────────────────


class _QuarantineRecordingObserver:
    def __init__(self) -> None:
        self.quarantined_calls: list[tuple[str, datetime]] = []

    def on_quarantined(self, reason: str, expires_at: datetime) -> None:
        self.quarantined_calls.append((reason, expires_at))


def test_sync_429_quarantine_body_raises_quarantined_error(
    mock_server: str, mock_state
) -> None:
    """Sync 429 with quarantine body raises NexusQuarantinedError and calls on_quarantined."""
    expected_expires_at = datetime.now(UTC).replace(microsecond=0) + timedelta(hours=1)
    mock_state.sync_quarantine_body = {
        "error": "quarantined",
        "reason": "abuse",
        "expires_at": expected_expires_at.isoformat(),
    }
    obs = _QuarantineRecordingObserver()
    # First sync must succeed so the client is created; then we flip to 429.
    with NexusClient.create(_config(mock_server, stream_observer=obs)) as client:
        mock_state.sync_status = 429
        with pytest.raises(NexusQuarantinedError) as exc_info:
            client.sync()
    err = exc_info.value
    assert err.reason == "abuse"
    assert err.expires_at == expected_expires_at
    assert len(obs.quarantined_calls) == 1
    assert obs.quarantined_calls[0] == ("abuse", expected_expires_at)


def test_sync_429_quarantine_expiry_is_clamped_to_24h(
    mock_server: str, mock_state
) -> None:
    """A server-supplied expires_at years away must not park the refresh."""
    mock_state.sync_quarantine_body = {
        "error": "quarantined",
        "reason": "abuse",
        "expires_at": "2030-01-01T00:00:00+00:00",
    }
    with NexusClient.create(_config(mock_server)) as client:
        mock_state.sync_status = 429
        with pytest.raises(NexusQuarantinedError) as exc_info:
            client.sync()
    ceiling = datetime.now(UTC) + timedelta(hours=24, minutes=1)
    assert exc_info.value.expires_at <= ceiling


def test_sync_429_regular_rate_limit_raises_generic_error(
    mock_server: str, mock_state
) -> None:
    """Sync 429 without quarantine body raises generic NexusError (not NexusQuarantinedError)."""
    # sync_quarantine_body is None by default - plain 429 with no body
    with NexusClient.create(_config(mock_server)) as client:
        mock_state.sync_status = 429
        with pytest.raises(NexusError) as exc_info:
            client.sync()
    assert not isinstance(exc_info.value, NexusQuarantinedError)


def test_quarantine_clears_when_expires(mock_server: str, mock_state, monkeypatch: pytest.MonkeyPatch) -> None:
    """After quarantine expires, background sync is allowed again."""

    expires_at_str = "2000-01-01T00:00:00+00:00"  # already expired
    mock_state.sync_quarantine_body = {
        "error": "quarantined",
        "reason": "abuse",
        "expires_at": expires_at_str,
    }
    clock = FakeClock().install(monkeypatch)
    with NexusClient.create(_config(mock_server)) as client:
        mock_state.sync_status = 429
        with pytest.raises(NexusQuarantinedError):
            client.sync()
        mock_state.sync_status = 200
        # A deadline already past is clamped to the 5 s floor; once it passes, sync works.
        clock.advance(6)
        snap_before = client._snapshot.synced_at
        client.sync()
        assert client._snapshot.synced_at >= snap_before
        assert client.halt_reason is None


def test_stream_429_quarantine_calls_on_quarantined_not_on_fallback(
    mock_server: str, mock_state
) -> None:
    """Stream 429 with quarantine body fires on_quarantined, not on_fallback.

    The failure counter must NOT be incremented - the stream reconnects after
    the quarantine expires. To keep the test fast, expires_at is in the past
    so the stream reconnects immediately (the mock server then returns 503
    which triggers normal fallback; we only care about the quarantine event
    and absence of an immediate fallback on the first connect).
    """
    import time as _t

    # expires_at in the past so the SDK reconnect delay is 5 s minimum;
    # but we patch the mock to switch to 503 after the first quarantine hit
    # so the test completes in the normal backoff window.
    expires_at_str = "2000-01-01T00:00:00+00:00"
    mock_state.stream_status = 429
    mock_state.stream_quarantine_body = {
        "error": "quarantined",
        "reason": "policy-violation",
        "expires_at": expires_at_str,
    }

    obs = _RecordingObserver()
    with NexusClient.create(
        NexusConfig(
            base_url=mock_server,
            api_key="wxs_test",
            stream=False,
            stream_observer=obs,
        )
    ) as client:
        # Switch mock back to 503 after first quarantine so stream can exit quickly

        def _flip_after_first() -> None:
            # Wait briefly then flip to 503 so stream can finish
            _t.sleep(0.2)
            mock_state.stream_status = 503
            mock_state.stream_quarantine_body = None

        flip_thread = threading.Thread(target=_flip_after_first, daemon=True)
        flip_thread.start()

        client.connect_stream()
        # Wait for quarantined event or up to 10s
        deadline = 100
        while deadline > 0:
            with obs.lock:
                if any(e[0] == "quarantined" for e in obs.events):
                    break
            _t.sleep(0.1)
            deadline -= 1
        flip_thread.join(timeout=2.0)

    quarantined_events = [e for e in obs.events if e[0] == "quarantined"]
    [e for e in obs.events if e[0] == "fallback"]

    assert len(quarantined_events) >= 1, "on_quarantined must be called on stream quarantine 429"
    assert quarantined_events[0][1][0] == "policy-violation"
    # A deadline already in the past is clamped to the 5 s floor, never honoured as-is.
    assert quarantined_events[0][1][1] > datetime(2000, 1, 1, tzinfo=UTC)
    # on_fallback must NOT have fired for the quarantine hit (it may fire later
    # when the 503 errors accumulate - we only check the quarantine path is distinct)
    quarantine_index = obs.events.index(quarantined_events[0])
    fallbacks_before_quarantine = [
        e for e in obs.events[:quarantine_index] if e[0] == "fallback"
    ]
    assert fallbacks_before_quarantine == [], "on_fallback must not fire before on_quarantined"
