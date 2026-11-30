"""One hold model for every refusal (#188), explicit calls during a hold (#319)."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import pytest
from _clock import FakeClock, wait_background
from _scripted_server import SYNC_BODY, Reply, Scripted, scripted_server

from westyx_nexus import (
    AsyncNexusClient,
    HaltReason,
    NexusClient,
    NexusConfig,
    NexusQuarantinedError,
    NexusServiceLockedError,
    NexusTenantDeletedError,
)

_REFUSALS = [
    (401, None, HaltReason.UNAUTHORIZED),
    (402, None, HaltReason.BILLING),
    (403, {"error": "environment_disabled"}, HaltReason.ENVIRONMENT_DISABLED),
    (404, None, HaltReason.NOT_FOUND),
    (410, {"error": "tenant_deleted"}, HaltReason.TENANT_DELETED),
    (423, {"error": "service_locked"}, HaltReason.SERVICE_LOCKED),
]


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> FakeClock:
    return FakeClock().install(monkeypatch)


@pytest.fixture
def srv() -> Iterator[Scripted]:
    with scripted_server() as s:
        yield s


def _client(srv: Scripted, **kw: object) -> NexusClient:
    cfg: dict[str, object] = {"base_url": srv.url, "api_key": "wxs_k", "stream": False, "ttl_seconds": 10}
    cfg.update(kw)
    return NexusClient.create(NexusConfig(**cfg))  # type: ignore[arg-type]


def _reads(client: NexusClient, clock: FakeClock, seconds: float, step: float = 11.0) -> None:
    """Read once per ``step`` simulated seconds, joining any background sync it starts."""
    elapsed = 0.0
    while elapsed < seconds:
        clock.advance(step)
        elapsed += step
        client.get_config("greeting")
        wait_background(client)


@pytest.mark.parametrize(("status", "body", "reason"), _REFUSALS)
def test_a_refusal_holds_background_sync_for_five_minutes_then_probes_once(
    srv: Scripted, clock: FakeClock, status: int, body: object, reason: HaltReason
) -> None:
    client = _client(srv)
    try:
        srv.reply("/v1/sync", Reply(status, body))
        _reads(client, clock, 11)
        refused = srv.count("/v1/sync")
        assert client.halt_reason == reason
        _reads(client, clock, 270)
        assert srv.count("/v1/sync") == refused, "no request while the hold runs"
        _reads(client, clock, 44)
        assert srv.count("/v1/sync") == refused + 1, "exactly one probe once the hold ends"
    finally:
        client.close()


def test_a_successful_sync_clears_the_hold(srv: Scripted, clock: FakeClock) -> None:
    client = _client(srv)
    try:
        srv.reply("/v1/sync", Reply(402))
        _reads(client, clock, 11)
        assert client.halt_reason == HaltReason.BILLING
        assert client.degraded
        srv.reply("/v1/sync", Reply(200, SYNC_BODY))
        client.sync()
        assert client.halt_reason is None
        assert not client.degraded
    finally:
        client.close()


def test_a_plain_429_waits_for_retry_after(srv: Scripted, clock: FakeClock) -> None:
    client = _client(srv)
    try:
        srv.reply("/v1/sync", Reply(429, None, {"Retry-After": "120"}))
        _reads(client, clock, 11)
        refused = srv.count("/v1/sync")
        _reads(client, clock, 99)
        assert srv.count("/v1/sync") == refused
        _reads(client, clock, 33)
        assert srv.count("/v1/sync") > refused
    finally:
        client.close()


@pytest.mark.parametrize("status", [500, 502, 503])
def test_server_errors_back_off_instead_of_retrying_on_every_read(srv: Scripted, clock: FakeClock, status: int) -> None:
    client = _client(srv)
    try:
        srv.reply("/v1/sync", Reply(status))
        _reads(client, clock, 11)
        first = srv.count("/v1/sync")
        # 100 reads inside one simulated second after the failure.
        for _ in range(100):
            clock.advance(0.004)
            client.get_config("greeting")
            wait_background(client)
        assert srv.count("/v1/sync") == first
        assert client.degraded
    finally:
        client.close()


def test_backoff_grows_and_never_exceeds_five_minutes(clock: FakeClock) -> None:
    from westyx_nexus._holds import Holds

    holds = Holds()
    waits = []
    for _ in range(20):
        holds.failure()
        waits.append(holds.wait_s())
    assert waits[0] <= 1.0
    assert waits[-1] <= 300.0
    assert waits[-1] >= 150.0  # equal jitter keeps at least half of the step


def test_a_short_hold_never_shortens_a_quarantine(clock: FakeClock) -> None:
    from westyx_nexus._holds import Holds

    holds = Holds()
    expires = datetime.now(UTC) + timedelta(hours=1)
    holds.record(NexusQuarantinedError("abuse", expires), "sync")
    holds.record(NexusServiceLockedError("sync"), "sync")
    holds.failure()
    assert holds.reason == HaltReason.QUARANTINED
    assert holds.wait_s() > 3000


def test_a_404_on_a_secret_delete_holds_nothing(srv: Scripted) -> None:
    from westyx_nexus import NexusNotFoundError

    srv.reply("/v1/secrets/K", Reply(404))
    client = _client(srv)
    try:
        with pytest.raises(NexusNotFoundError):
            client.delete_secret("K")
        assert client.halt_reason is None
    finally:
        client.close()


# ── Explicit calls during a quarantine or a lockdown (#319) ─────────────────


def _quarantine_body() -> dict[str, str]:
    expires = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
    return {"error": "quarantined", "reason": "abuse", "expires_at": expires}


@pytest.mark.parametrize(
    ("status", "body", "error"),
    [(429, _quarantine_body(), NexusQuarantinedError), (423, {"error": "service_locked"}, NexusServiceLockedError)],
)
def test_explicit_calls_are_refused_without_a_request_during_a_hold(
    srv: Scripted, status: int, body: object, error: type[Exception]
) -> None:
    client = _client(srv)
    try:
        srv.reply("/v1/sync", Reply(status, body))
        with pytest.raises(error):
            client.sync()
        sent = len(srv.requests)
        with pytest.raises(error):
            client.sync()
        with pytest.raises(error):
            client.evaluate_ab(["a"], "u", {})
        with pytest.raises(error):
            client.set_secret("K", "v")
        assert len(srv.requests) == sent
    finally:
        client.close()


def test_an_explicit_sync_is_sent_during_a_billing_hold(srv: Scripted) -> None:
    from westyx_nexus import NexusBillingError

    client = _client(srv)
    try:
        srv.reply("/v1/sync", Reply(402))
        with pytest.raises(NexusBillingError):
            client.sync()
        sent = srv.count("/v1/sync")
        srv.reply("/v1/sync", Reply(200, SYNC_BODY))
        client.sync()
        assert srv.count("/v1/sync") == sent + 1
        assert client.halt_reason is None
    finally:
        client.close()


async def test_the_async_client_holds_the_same_way(srv: Scripted) -> None:
    client = await AsyncNexusClient.create(NexusConfig(base_url=srv.url, api_key="wxs_k", stream=False))
    try:
        srv.reply("/v1/sync", Reply(410, {"error": "tenant_deleted"}))
        with pytest.raises(NexusTenantDeletedError):
            await client.sync()
        assert client.halt_reason == HaltReason.TENANT_DELETED
        srv.reply("/v1/sync", Reply(429, _quarantine_body()))
        with pytest.raises(NexusQuarantinedError):
            await client.sync()
        sent = srv.count("/v1/sync")
        with pytest.raises(NexusQuarantinedError):
            await client.evaluate_ab(["a"], "u", {})
        assert srv.count("/v1/sync") == sent
    finally:
        await client.close()


def test_a_failure_after_an_expired_hold_still_backs_off(srv: Scripted, clock: FakeClock) -> None:
    client = _client(srv)
    try:
        srv.reply("/v1/sync", Reply(402))
        _reads(client, clock, 11)
        clock.advance(301)  # the hold ends; halt_reason stays until a sync succeeds
        srv.reply("/v1/sync", Reply(503))
        client.get_config("greeting")
        wait_background(client)
        after_probe = srv.count("/v1/sync")
        for _ in range(50):
            clock.advance(0.01)
            client.get_config("greeting")
            wait_background(client)
        assert srv.count("/v1/sync") == after_probe, "a failure after an expired hold must back off, not storm"
    finally:
        client.close()


def _wif_client(srv: Scripted) -> NexusClient:
    from westyx_nexus import WIFConfig

    srv.reply("/v1/auth/token-exchange", Reply(200, {"session_token": "s1", "expires_in": 3600}))
    cfg = NexusConfig(base_url=srv.url, stream=False, wif=WIFConfig(enabled=True, token_source=lambda: "oidc"))
    return NexusClient.create(cfg)


def test_a_quarantine_refuses_explicit_calls_before_any_session_refresh(srv: Scripted) -> None:
    client = _wif_client(srv)
    try:
        srv.reply("/v1/sync", Reply(429, _quarantine_body()))
        with pytest.raises(NexusQuarantinedError):
            client.sync()
        client._session = None  # a refresh would be due
        sent = len(srv.requests)
        with pytest.raises(NexusQuarantinedError):
            client.evaluate_ab(["a"], "u", {})
        with pytest.raises(NexusQuarantinedError):
            client.set_secret("K", "v")
        assert len(srv.requests) == sent, "no token exchange and no request during the quarantine"
    finally:
        client.close()


def test_a_closed_wif_client_refuses_writes_before_any_session_refresh(srv: Scripted) -> None:
    from westyx_nexus import NexusClosedError

    client = _wif_client(srv)
    client.close()
    client._session = None
    for call in (
        lambda: client.set_secret("K", "v"),
        lambda: client.delete_secret("K"),
        lambda: client.evaluate_ab(["a"], "u", {}),
    ):
        with pytest.raises(NexusClosedError):
            call()
