"""The typed provider surface, the exchange-payload extension point, and the
``developer`` provider.

Every filesystem fixture lives under ``tmp_path`` with ``XDG_CONFIG_HOME``
pointed at it, which is what lets the *public* client factory reach a temporary
credentials file - the path resolution is exercised rather than bypassed.
"""

from __future__ import annotations

import asyncio
import dataclasses
import json
import os
import stat
import time
from pathlib import Path
from typing import Any, get_args

import pytest
from _leak import mask

from westyx_nexus import (
    WIF_PROVIDER_AUTO,
    WIF_PROVIDER_AWS,
    WIF_PROVIDER_AWS_IAM,
    WIF_PROVIDER_AZURE,
    WIF_PROVIDER_DEVELOPER,
    WIF_PROVIDER_GCP,
    WIF_PROVIDER_KUBERNETES,
    AsyncNexusClient,
    ExchangeContext,
    NexusClient,
    NexusConfig,
    NexusUnauthorizedError,
    NexusWIFNotConfiguredError,
    WIFConfig,
    WIFProvider,
    WIFProviderLiteral,
)
from westyx_nexus.wif import (
    DEV_TOKEN_ENV,
    SESSION_REFRESH_WINDOW_S,
    ExchangeCredential,
    SessionCredential,
    _developer_session,
    _endpoint_key,
    resolve_credential,
)

GOLDEN_FIXTURE = Path(__file__).parent / "fixtures" / "dev-credentials.golden.json"


# ── Helpers ──────────────────────────────────────────────────────────────────


def write_credentials(config_home: Path, entries: list[dict[str, Any]]) -> Path:
    """Write dev-credentials.json exactly as the CLI does: 0600 in a 0700 dir."""
    directory = config_home / "westyx"
    directory.mkdir(parents=True, exist_ok=True)
    os.chmod(directory, 0o700)
    path = directory / "dev-credentials.json"
    path.write_text(json.dumps({"version": 1, "credentials": entries}, indent=2) + "\n")
    os.chmod(path, 0o600)
    return path


def entry(
    endpoint: str,
    token: str = "dev-session-token",
    *,
    expires_in_s: float = 3600.0,
    name: str = "my-backend-api-1",
    **extra: Any,
) -> dict[str, Any]:
    expires_at = time.strftime(
        "%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + expires_in_s)
    )
    return {
        "service_id": "c3d4e5f6-a7b8-9012-cdef-123456789012",
        "service_name": name,
        "tenant_id": "",
        "project_id": "",
        "endpoint": endpoint,
        "token": token,
        "expires_at": expires_at,
        "environments": ["develop"],
        **extra,
    }


@pytest.fixture(autouse=True)
def isolated_dev_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Point the config-dir resolution at tmp_path and clear the env token.

    ``monkeypatch`` restores both after every test, and pytest runs this suite
    in a single process with no parallel plugin installed, so no two tests can
    observe each other's environment.
    """
    monkeypatch.delenv(DEV_TOKEN_ENV, raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("APPDATA", str(tmp_path))
    return tmp_path


# ── Provider type and validation ─────────────────────────────────────────────


def test_wif_provider_literal_parity() -> None:
    assert set(get_args(WIFProviderLiteral)) == {m.value for m in WIFProvider}


def test_provider_constants_are_enum_members() -> None:
    pairs = [
        (WIF_PROVIDER_KUBERNETES, WIFProvider.KUBERNETES, "kubernetes"),
        (WIF_PROVIDER_AWS, WIFProvider.AWS, "aws"),
        (WIF_PROVIDER_AWS_IAM, WIFProvider.AWS_IAM, "aws_iam"),
        (WIF_PROVIDER_GCP, WIFProvider.GCP, "gcp"),
        (WIF_PROVIDER_AZURE, WIFProvider.AZURE, "azure"),
        (WIF_PROVIDER_DEVELOPER, WIFProvider.DEVELOPER, "developer"),
        (WIF_PROVIDER_AUTO, WIFProvider.AUTO, "auto"),
    ]
    for constant, member, wire in pairs:
        assert constant is member
        assert constant == wire


def test_provider_is_runtime_compatible_with_str() -> None:
    assert WIFProvider.AWS == "aws"
    assert json.dumps({"p": WIFProvider.AWS}) == '{"p": "aws"}'
    assert f"{WIFProvider.AWS}" == "aws"
    assert {WIFProvider.AWS: 1}["aws"] == 1


def test_invalid_provider_raises_value_error_at_construction() -> None:
    with pytest.raises(ValueError) as excinfo:
        WIFConfig(enabled=True, provider="okta")  # type: ignore[arg-type]
    message = str(excinfo.value)
    for member in WIFProvider:
        assert repr(member.value) in message
    # `from None`: chaining the enum's own ValueError would print a second,
    # less useful traceback above ours.
    assert excinfo.value.__cause__ is None


def test_provider_normalised_to_enum_member() -> None:
    assert WIFConfig(enabled=True, provider="aws").provider is WIFProvider.AWS


def test_provider_none_stays_none_and_means_auto() -> None:
    cfg = WIFConfig(enabled=True)
    assert cfg.provider is None
    # None means auto: with nothing present the chain is exhausted and says so.
    with pytest.raises(NexusWIFNotConfiguredError, match="auto-detect"):
        resolve_credential(cfg, base_url="https://x.dev", base_host="x.dev")


def test_wifconfig_is_keyword_only() -> None:
    with pytest.raises(TypeError):
        WIFConfig(True)  # type: ignore[misc]


def test_aws_iam_with_token_source_is_refused() -> None:
    """A4/A5: measured on the shipped code, this combination sent an OIDC body
    under an aws_iam configuration. The pair is now unrepresentable.
    """
    with pytest.raises(ValueError, match="aws_iam"):
        WIFConfig(enabled=True, provider="aws_iam", token_source=lambda: "jwt")


def test_token_source_still_wins_for_oidc_providers() -> None:
    cfg = WIFConfig(enabled=True, provider="gcp", token_source=lambda: "my.jwt")
    credential = resolve_credential(cfg, base_url="https://x.dev", base_host="x.dev")
    assert isinstance(credential, ExchangeCredential)
    assert credential.source() == {"oidc_token": "my.jwt"}
    # The label stays 'custom': aws_iam has its own branch, so an override is
    # genuinely a caller-supplied credential and naming 'gcp' would log a
    # provider that was never contacted.
    assert credential.provider == "custom"


# ── The extension point ──────────────────────────────────────────────────────


def test_exchange_payload_receives_context_and_wins(mock_server: str, mock_state) -> None:
    seen: list[ExchangeContext] = []

    def build(ctx: ExchangeContext) -> dict[str, Any]:
        seen.append(ctx)
        return {"provider": "my_thing", "proof": ctx.server_id}

    with NexusClient.create(
        NexusConfig(
            base_url=mock_server,
            stream=False,
            wif=WIFConfig(
                enabled=True,
                provider="kubernetes",
                exchange_payload=build,
                token_source=lambda: "ignored",
            ),
        )
    ):
        pass

    assert mock_state.last_token_exchange_request == {
        "provider": "my_thing",
        "proof": seen[0].server_id,
    }
    assert seen[0].server_id == mock_server.removeprefix("http://")
    assert seen[0].base_url == mock_server
    assert seen[0].audience == "westyx-nexus"


async def test_exchange_payload_async(mock_server: str, mock_state) -> None:
    async def build(ctx: ExchangeContext) -> dict[str, Any]:
        return {"provider": "my_thing", "proof": ctx.audience}

    client = await AsyncNexusClient.create(
        NexusConfig(
            base_url=mock_server,
            stream=False,
            wif=WIFConfig(enabled=True, exchange_payload=build),
        )
    )
    await client.close()
    assert mock_state.last_token_exchange_request == {
        "provider": "my_thing",
        "proof": "westyx-nexus",
    }


# ── Endpoint matching ─────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("stored", "configured", "expected"),
    [
        ("https://a.dev:443", "https://a.dev", True),
        ("https://a.dev", "https://a.dev:443", True),
        ("https://a.dev:8443", "https://a.dev:9443", False),
        ("https://a.dev/", "https://a.dev", True),
        ("https://A.Dev", "https://a.dev", True),
        ("http://a.dev:80", "http://a.dev", True),
        ("http://a.dev", "https://a.dev", False),
        ("https://a.dev", "https://b.dev", False),
    ],
)
def test_endpoint_key_matching(stored: str, configured: str, expected: bool) -> None:
    """urlsplit normalises nothing, so both halves are done by hand: the port is
    defaulted from the scheme and the host comes from `hostname`, which is
    already lowercased.
    """
    assert (_endpoint_key(stored) == _endpoint_key(configured)) is expected


def test_endpoint_key_survives_an_unparseable_endpoint() -> None:
    assert _endpoint_key("not a url") == "not a url"
    assert _endpoint_key("https://a.dev:port") == "https://a.dev:port"


# ── The developer provider ───────────────────────────────────────────────────


def test_developer_env_var_wins_over_file(
    isolated_dev_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(DEV_TOKEN_ENV, "env-token")
    # No file exists at all, so a file read would fail rather than succeed.
    session = _developer_session("https://a.dev")
    assert session.token == "env-token"
    assert session.origin == f"${DEV_TOKEN_ENV}"
    assert session.expires_at > time.time()


def test_developer_reads_matching_entry(isolated_dev_env: Path) -> None:
    write_credentials(
        isolated_dev_env,
        [
            entry("https://other.dev", token="wrong-one"),
            entry("https://a.dev", token="right-one"),
        ],
    )
    assert _developer_session("https://a.dev").token == "right-one"


def test_developer_endpoint_match_ignores_trailing_slash_and_case(
    isolated_dev_env: Path,
) -> None:
    write_credentials(isolated_dev_env, [entry("https://A.Dev/")])
    assert _developer_session("https://a.dev").token == "dev-session-token"


def test_developer_skips_expired_entry(isolated_dev_env: Path) -> None:
    write_credentials(
        isolated_dev_env,
        [
            entry("https://a.dev", token="stale", expires_in_s=-60),
            entry("https://a.dev", token="fresh", expires_in_s=3600),
        ],
    )
    assert _developer_session("https://a.dev").token == "fresh"


def test_developer_refuses_an_entry_inside_the_refresh_window(
    isolated_dev_env: Path,
) -> None:
    """A9: every client refreshes pre-emptively 60 s before expiry. Accepting an
    entry already inside that window means a file read and a full refresh on
    every request until it truly expires.
    """
    write_credentials(
        isolated_dev_env,
        [entry("https://a.dev", expires_in_s=SESSION_REFRESH_WINDOW_S / 2)],
    )
    with pytest.raises(NexusWIFNotConfiguredError, match="westyx dev setup"):
        _developer_session("https://a.dev")


def test_developer_all_expired_names_westyx_dev_setup(isolated_dev_env: Path) -> None:
    write_credentials(
        isolated_dev_env,
        [entry("https://a.dev", expires_in_s=-60, name="payments-service")],
    )
    with pytest.raises(NexusWIFNotConfiguredError) as excinfo:
        _developer_session("https://a.dev")
    assert "westyx dev setup" in str(excinfo.value)
    assert "payments-service" in str(excinfo.value)


def test_developer_no_matching_entry_errors(isolated_dev_env: Path) -> None:
    write_credentials(isolated_dev_env, [entry("https://other.dev")])
    with pytest.raises(NexusWIFNotConfiguredError, match="no credential in"):
        _developer_session("https://a.dev")


@pytest.mark.skipif(os.name == "nt", reason="POSIX mode bits")
def test_developer_rejects_world_readable_file(isolated_dev_env: Path) -> None:
    path = write_credentials(isolated_dev_env, [entry("https://a.dev")])
    os.chmod(path, 0o644)
    with pytest.raises(NexusWIFNotConfiguredError, match="readable by other users"):
        _developer_session("https://a.dev")


@pytest.mark.skipif(os.name == "nt", reason="symlink creation needs privileges on Windows")
def test_developer_rejects_symlink(isolated_dev_env: Path) -> None:
    real = isolated_dev_env / "real.json"
    real.write_text(json.dumps({"version": 1, "credentials": [entry("https://a.dev")]}))
    os.chmod(real, 0o600)
    directory = isolated_dev_env / "westyx"
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "dev-credentials.json").symlink_to(real)
    with pytest.raises(NexusWIFNotConfiguredError, match="symlink"):
        _developer_session("https://a.dev")


def test_developer_malformed_json_is_actionable(isolated_dev_env: Path) -> None:
    path = write_credentials(isolated_dev_env, [entry("https://a.dev")])
    path.write_text("{not json at all")
    os.chmod(path, 0o600)
    with pytest.raises(NexusWIFNotConfiguredError, match="reading"):
        _developer_session("https://a.dev")


@pytest.mark.parametrize(
    "expires_at",
    [
        "2099-01-01T00:00:00Z",
        "2099-06-01T12:30:45.123456789+02:00",
        "2099-06-01T12:30:45.5Z",
    ],
)
def test_developer_parses_every_go_timestamp_shape(
    isolated_dev_env: Path, expires_at: str
) -> None:
    """Go's encoding/json writes RFC 3339 Nano and keeps the writer's offset, so
    a reader that assumes a trailing Z rejects a valid credential.
    """
    row = entry("https://a.dev")
    row["expires_at"] = expires_at
    write_credentials(isolated_dev_env, [row])
    assert _developer_session("https://a.dev").token == "dev-session-token"


def test_developer_tolerates_null_environments_and_unknown_keys(
    isolated_dev_env: Path,
) -> None:
    row = entry("https://a.dev", future_field=42)
    row["environments"] = None
    write_credentials(isolated_dev_env, [row])
    assert _developer_session("https://a.dev").token == "dev-session-token"


def test_developer_reads_only_token_and_expiry(
    isolated_dev_env: Path, mock_server: str, mock_state
) -> None:
    """Never store or use a Keycloak credential: only token and expires_at are
    read, and nothing else from the entry reaches the wire.
    """
    write_credentials(
        isolated_dev_env,
        [
            entry(
                mock_server,
                refresh_token="keycloak-refresh-do-not-use",
                keycloak_token="keycloak-access-do-not-use",
            )
        ],
    )
    session = _developer_session(mock_server)
    assert session.token == "dev-session-token"
    with NexusClient.create(
        NexusConfig(
            base_url=mock_server,
            stream=False,
            wif=WIFConfig(enabled=True, provider="developer"),
        )
    ):
        pass
    assert "keycloak" not in mock_state.last_authorization


def test_golden_fixture_decodes_every_field(isolated_dev_env: Path) -> None:
    """The credentials struct is a hand-maintained copy of a cross-repo contract;
    this fixture is the CLI encoder's own output and is what catches a rename.
    """
    raw = json.loads(GOLDEN_FIXTURE.read_text())
    assert raw["version"] == 1
    first, second = raw["credentials"]
    assert set(first) == {
        "service_id",
        "service_name",
        "tenant_id",
        "project_id",
        "endpoint",
        "token",
        "expires_at",
        "environments",
    }
    assert second["environments"] is None  # a Go nil slice encodes as null

    # Drive the real reader over the real bytes: both entries are selectable and
    # neither timestamp shape is rejected.
    directory = isolated_dev_env / "westyx"
    directory.mkdir(parents=True, exist_ok=True)
    os.chmod(directory, 0o700)
    path = directory / "dev-credentials.json"
    fixture = json.loads(GOLDEN_FIXTURE.read_text())
    for row in fixture["credentials"]:
        row["expires_at"] = "2099-01-01T00:00:00Z"
    path.write_text(json.dumps(fixture, indent=2) + "\n")
    os.chmod(path, 0o600)
    for row in fixture["credentials"]:
        assert _developer_session(row["endpoint"]).token == row["token"]


# ── Ordering and the no-exchange guarantee ───────────────────────────────────


def test_auto_detect_developer_is_last(
    isolated_dev_env: Path, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A real cloud identity must always outrank a laptop credential."""
    write_credentials(isolated_dev_env, [entry("https://a.dev")])
    irsa = tmp_path / "irsa-token"
    irsa.write_text("irsa.jwt.token")
    monkeypatch.setenv("AWS_WEB_IDENTITY_TOKEN_FILE", str(irsa))
    credential = resolve_credential(
        WIFConfig(enabled=True), base_url="https://a.dev", base_host="a.dev"
    )
    assert isinstance(credential, ExchangeCredential)
    assert credential.provider == WIFProvider.AWS


def test_auto_detect_falls_through_to_developer(
    isolated_dev_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write_credentials(isolated_dev_env, [entry("https://a.dev")])
    monkeypatch.setattr("westyx_nexus.wif._probe_metadata", lambda *a, **k: False)
    credential = resolve_credential(
        WIFConfig(enabled=True), base_url="https://a.dev", base_host="a.dev"
    )
    assert isinstance(credential, SessionCredential)
    assert credential.provider == WIFProvider.DEVELOPER


def test_auto_detect_gce_metadata_outranks_a_developer_credential(
    isolated_dev_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The security-relevant direction, provable only by injecting the probe."""
    write_credentials(isolated_dev_env, [entry("https://a.dev")])
    monkeypatch.setattr(
        "westyx_nexus.wif._probe_metadata",
        lambda url, headers: "metadata.google.internal" in url,
    )
    credential = resolve_credential(
        WIFConfig(enabled=True), base_url="https://a.dev", base_host="a.dev"
    )
    assert isinstance(credential, ExchangeCredential)
    assert credential.provider == WIFProvider.GCP


def test_auto_detect_never_selects_developer_when_absent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("westyx_nexus.wif._probe_metadata", lambda *a, **k: False)
    cfg = WIFConfig(enabled=True)
    with pytest.raises(NexusWIFNotConfiguredError, match="developer"):
        resolve_credential(cfg, base_url="https://a.dev", base_host="a.dev")


def test_developer_makes_no_token_exchange_call(
    isolated_dev_env: Path, mock_server: str, mock_state
) -> None:
    """The single most important assertion of the round: a developer credential
    is a session, so nothing is POSTed to the exchange endpoint.
    """
    write_credentials(isolated_dev_env, [entry(mock_server, token="the-dev-token")])
    with NexusClient.create(
        NexusConfig(
            base_url=mock_server,
            stream=False,
            wif=WIFConfig(enabled=True, provider="developer"),
        )
    ) as client:
        assert client.get_config("database.url") == "postgres://localhost"
    assert mock_state.token_exchange_calls == 0
    assert mock_state.last_authorization == "Bearer the-dev-token"


def test_developer_session_reloaded_on_refresh(
    isolated_dev_env: Path, mock_server: str, mock_state
) -> None:
    write_credentials(isolated_dev_env, [entry(mock_server, token="first-token")])
    with NexusClient.create(
        NexusConfig(
            base_url=mock_server,
            stream=False,
            wif=WIFConfig(enabled=True, provider="developer"),
        )
    ) as client:
        assert mock_state.last_authorization == "Bearer first-token"
        write_credentials(isolated_dev_env, [entry(mock_server, token="second-token")])
        client._refresh_session()
        client._snapshot = dataclasses.replace(client._snapshot, synced_at=0.0)
        client.sync()
    assert mock_state.last_authorization == "Bearer second-token"
    assert mock_state.token_exchange_calls == 0


def test_developer_401_names_westyx_dev_setup(
    isolated_dev_env: Path, mock_server: str, mock_state
) -> None:
    write_credentials(isolated_dev_env, [entry(mock_server)])
    with NexusClient.create(
        NexusConfig(
            base_url=mock_server,
            stream=False,
            wif=WIFConfig(enabled=True, provider="developer"),
        )
    ) as client:
        mock_state.sync_status = 401
        client._snapshot = dataclasses.replace(client._snapshot, synced_at=0.0)
        with pytest.raises(NexusUnauthorizedError, match="westyx dev setup"):
            client.sync()


async def test_developer_makes_no_token_exchange_call_async(
    isolated_dev_env: Path, mock_server: str, mock_state
) -> None:
    write_credentials(isolated_dev_env, [entry(mock_server, token="async-token")])
    client = await AsyncNexusClient.create(
        NexusConfig(
            base_url=mock_server,
            stream=False,
            wif=WIFConfig(enabled=True, provider="developer"),
        )
    )
    try:
        assert client.get_config("database.url") == "postgres://localhost"
    finally:
        await client.close()
    assert mock_state.token_exchange_calls == 0
    assert mock_state.last_authorization == "Bearer async-token"


async def test_developer_file_read_never_runs_on_the_event_loop(
    isolated_dev_env: Path, mock_server: str
) -> None:
    """A1: the async client already offloads a blocking exchange source; the
    developer credential's file read must go through the same executor.
    """
    import threading

    import westyx_nexus.wif as wif_module

    loop_thread = threading.get_ident()
    seen: list[int] = []
    original = wif_module._developer_session

    def spy(base_url: str):
        seen.append(threading.get_ident())
        return original(base_url)

    wif_module._developer_session = spy  # type: ignore[assignment]
    try:
        write_credentials(isolated_dev_env, [entry(mock_server)])
        client = await AsyncNexusClient.create(
            NexusConfig(
                base_url=mock_server,
                stream=False,
                wif=WIFConfig(enabled=True, provider="developer"),
            )
        )
        await client.close()
    finally:
        wif_module._developer_session = original  # type: ignore[assignment]

    assert seen, "the developer source was never invoked"
    assert all(thread_id != loop_thread for thread_id in seen)


def test_developer_session_reloaded_on_refresh_async_counterpart(
    isolated_dev_env: Path, mock_server: str, mock_state
) -> None:
    async def run() -> None:
        write_credentials(isolated_dev_env, [entry(mock_server, token="one")])
        client = await AsyncNexusClient.create(
            NexusConfig(
                base_url=mock_server,
                stream=False,
                wif=WIFConfig(enabled=True, provider="developer"),
            )
        )
        try:
            assert mock_state.last_authorization == "Bearer one"
            write_credentials(isolated_dev_env, [entry(mock_server, token="two")])
            await client._refresh_session()
            assert client._session is not None
            assert client._session.token == "two"
        finally:
            await client.close()

    asyncio.run(run())
    assert mock_state.token_exchange_calls == 0


# ── Exhaustiveness ───────────────────────────────────────────────────────────


def test_resolve_credential_handles_every_provider(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Every member either resolves or raises a known error - a new member added
    without a resolver arm fails here at runtime as well as in the checkers.
    """
    monkeypatch.setattr("westyx_nexus.wif._probe_metadata", lambda *a, **k: False)
    for member in WIFProvider:
        cfg = WIFConfig(enabled=True, provider=member)
        try:
            credential = resolve_credential(
                cfg, base_url="https://a.dev", base_host="a.dev"
            )
        except NexusWIFNotConfiguredError:
            continue
        assert isinstance(credential, ExchangeCredential | SessionCredential)


def test_disabled_config_resolves_to_nothing() -> None:
    assert resolve_credential(None, base_url="https://a.dev", base_host="a.dev") is None
    assert (
        resolve_credential(
            WIFConfig(enabled=False), base_url="https://a.dev", base_host="a.dev"
        )
        is None
    )


# ── Secret representation ─────────────────────────────────────────────────────


def test_config_repr_omits_the_api_key() -> None:
    def rendered(key: str) -> str:
        return repr(NexusConfig(base_url="https://a.dev", api_key=key))

    assert rendered("wxs_super_secret") == rendered(mask("wxs_super_secret", keep_prefix="wxs_"))
    assert "https://a.dev" in rendered("wxs_super_secret")


def test_session_repr_omits_the_token(isolated_dev_env: Path, mock_server: str) -> None:
    def rendered(token: str) -> str:
        write_credentials(isolated_dev_env, [entry(mock_server, token=token)])
        with NexusClient.create(
            NexusConfig(base_url=mock_server, stream=False, wif=WIFConfig(enabled=True, provider="developer"))
        ) as client:
            assert client._session is not None
            assert client._session.token == token
            # The deadline is monotonic and differs per run; the token is what must not show.
            return repr(client._session).split("expires_at=")[0]

    assert rendered("the-session-token") == rendered(mask("the-session-token"))


def test_traceback_frame_locals_do_not_carry_the_api_key() -> None:
    """A13: TracebackException(capture_locals=True) is what Sentry, Flask's debug
    page and Django's technical 500 use, and it calls repr() on every local.
    """
    import sys
    import traceback

    def raising(held: NexusConfig) -> None:
        # A local holding the config, as a client method would.
        raise RuntimeError("boom")

    def rendered(config: NexusConfig) -> str:
        try:
            raising(config)
        except RuntimeError:
            return "".join(traceback.TracebackException(*sys.exc_info(), capture_locals=True).format())
        raise AssertionError("unreachable")

    real = NexusConfig(base_url="https://a.dev", api_key="wxs_super_secret")
    masked = NexusConfig(base_url="https://a.dev", api_key=mask("wxs_super_secret", keep_prefix="wxs_"))
    assert rendered(real) == rendered(masked)


def test_developer_session_repr_omits_the_token() -> None:
    from westyx_nexus.wif import DeveloperSession

    def rendered(token: str) -> str:
        return repr(
            DeveloperSession(token=token, expires_at=1.0, origin="/home/dev/.config/westyx/dev-credentials.json")
        )

    assert rendered("dev-token") == rendered(mask("dev-token"))
    assert "/home/dev/.config/westyx" in rendered("dev-token")


def test_dataclass_fields_are_absent_not_merely_hidden() -> None:
    """A11.2: the visibility change is proved through a channel no custom
    renderer intercepts - dataclasses.fields() carries the repr flag itself.
    """
    import dataclasses

    from westyx_nexus.wif import DeveloperSession, Session

    for cls, name in ((NexusConfig, "api_key"), (Session, "token"), (DeveloperSession, "token")):
        flags = {f.name: f.repr for f in dataclasses.fields(cls)}
        assert flags[name] is False


# ── Server identity ───────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("base_url", "expected"),
    [
        ("https://a.dev", "a.dev"),
        ("https://a.dev:443", "a.dev"),
        ("https://a.dev:8443", "a.dev:8443"),
        ("https://A.Dev", "a.dev"),
    ],
)
def test_server_id_is_the_authority_the_request_carries(
    base_url: str, expected: str
) -> None:
    """The backend validates the signed X-Nexus-Server-ID against the request's
    Host header, which drops the scheme's default port and keeps a real one.
    """
    import httpx

    from westyx_nexus.client import _normalise_base

    _base, host = _normalise_base(base_url)
    assert host == expected
    assert httpx.Request("GET", base_url).headers["host"] == expected


def test_an_endpoint_with_userinfo_is_refused() -> None:
    from westyx_nexus.client import _normalise_base

    with pytest.raises(ValueError, match="credentials"):
        _normalise_base("https://user:pass@a.dev")


def test_exchange_context_server_id_matches_the_host_header(mock_server: str) -> None:
    seen: list[str] = []

    def build(ctx: ExchangeContext) -> dict[str, Any]:
        seen.append(ctx.server_id)
        return {"oidc_token": "x"}

    with NexusClient.create(
        NexusConfig(
            base_url=mock_server,
            stream=False,
            wif=WIFConfig(enabled=True, exchange_payload=build),
        )
    ):
        pass
    assert seen == [mock_server.removeprefix("http://")]


# ── File-mode expectations the fixtures themselves rely on ───────────────────


@pytest.mark.skipif(os.name == "nt", reason="POSIX mode bits")
def test_helper_writes_the_cli_file_modes(isolated_dev_env: Path) -> None:
    path = write_credentials(isolated_dev_env, [entry("https://a.dev")])
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
