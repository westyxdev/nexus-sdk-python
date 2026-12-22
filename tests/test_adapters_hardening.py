"""Framework adapters (#195): lifecycle, duplicate registration, config pass-through, keyless default."""

from __future__ import annotations

import atexit
import gc
import weakref
from collections.abc import Iterator

import pytest
from _scripted_server import Reply, Scripted, scripted_server

from westyx_nexus import NexusError, NexusInitError, WIFConfig
from westyx_nexus._integration import config_from_settings, integration_wif


@pytest.fixture
def srv() -> Iterator[Scripted]:
    with scripted_server() as s:
        yield s


# ── Shared settings handling ─────────────────────────────────────────────────


def test_every_config_field_is_passed_through() -> None:
    observer = object()
    settings = {
        "NEXUS_BASE_URL": "https://svc.westyx.dev",
        "NEXUS_API_KEY": "wxs_k",
        "NEXUS_TTL_SECONDS": 30.0,
        "NEXUS_STREAM": False,
        "NEXUS_TIMEOUT_SECONDS": 4.0,
        "NEXUS_STREAM_IDLE_TIMEOUT": 120.0,
        "NEXUS_STREAM_OBSERVER": observer,
        "NEXUS_SSE_RECONNECT_COOLDOWN": [1, 2],
        "NEXUS_LOG_SYNC_ERRORS": False,
        "NEXUS_CLOSED_NETWORK": False,
        "NEXUS_PROXY_PORT": 24791,
        "NEXUS_PROXY_URL": "http://127.0.0.1:24791",
        "NEXUS_CA_CERT_FILE": "/etc/ssl/nexus-ca.pem",
    }
    config = config_from_settings(settings.get, "westyx_nexus.test")
    assert (config.ttl_seconds, config.stream, config.timeout_seconds) == (30.0, False, 4.0)
    assert config.stream_idle_timeout == 120.0
    assert config.stream_observer is observer
    assert config.sse_reconnect_cooldown == [1, 2]
    assert config.log_sync_errors is False
    assert config.closed_network is False
    assert config.proxy_port == 24791
    assert config.proxy_url == "http://127.0.0.1:24791"
    assert config.ca_cert_file == "/etc/ssl/nexus-ca.pem"
    assert config.logger is None, "no logger setting keeps WESTYX_NEXUS_LOG_STARTUP working"


def test_unset_settings_keep_the_config_defaults() -> None:
    config = config_from_settings({"NEXUS_BASE_URL": "https://svc.westyx.dev", "NEXUS_API_KEY": "k"}.get, "t")
    assert config.timeout_seconds == 10.0
    assert config.log_sync_errors is True
    assert config.stream is True


def test_without_a_key_or_wif_setting_only_the_developer_credential_is_used() -> None:
    wif = integration_wif("", None)
    assert wif == WIFConfig(enabled=True, provider="developer")


def test_the_keyless_default_never_probes_cloud_metadata(srv: Scripted, monkeypatch: pytest.MonkeyPatch) -> None:
    from westyx_nexus import NexusClient, wif

    probes: list[str] = []
    monkeypatch.setattr(wif, "_probe_metadata", lambda url, headers: probes.append(url) or True)
    monkeypatch.delenv("WESTYX_DEV_TOKEN", raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", "/nonexistent-nexus-test")
    config = config_from_settings({"NEXUS_BASE_URL": srv.url, "NEXUS_STREAM": False}.get, "t")
    with pytest.raises(NexusInitError):  # no developer credential: it fails closed
        NexusClient.create(config)
    assert probes == []


# ── Django ───────────────────────────────────────────────────────────────────


@pytest.fixture
def django_settings(srv: Scripted, monkeypatch: pytest.MonkeyPatch):  # type: ignore[no-untyped-def]
    pytest.importorskip("django")
    from django.conf import settings

    import westyx_nexus.django as dj

    if not settings.configured:
        settings.configure(DEBUG=True)
    monkeypatch.setattr(settings, "NEXUS_BASE_URL", srv.url, raising=False)
    monkeypatch.setattr(settings, "NEXUS_API_KEY", "wxs_k", raising=False)
    monkeypatch.setattr(settings, "NEXUS_STREAM", False, raising=False)
    dj.close_client()
    yield dj
    dj.close_client()


def test_django_ready_opens_no_connection(srv: Scripted, django_settings) -> None:  # type: ignore[no-untyped-def]
    dj = django_settings
    dj.NexusAppConfig("westyx_nexus.django", dj).ready()
    assert srv.requests == [], "migrate, collectstatic and a preload master must not reach Nexus"
    assert dj.get_client().get_config("greeting") == "hi"
    assert srv.count("/v1/sync") == 1


def test_django_drops_the_removed_default_app_config() -> None:
    pytest.importorskip("django")
    import westyx_nexus.django as dj

    assert not hasattr(dj, "default_app_config")


def test_django_close_client_releases_the_client(django_settings) -> None:  # type: ignore[no-untyped-def]
    dj = django_settings
    client = dj.get_client()
    ref = weakref.ref(client)
    del client
    dj.close_client()
    gc.collect()
    assert ref() is None, "neither the module nor atexit keeps a closed client alive"
    assert dj.get_client() is not None, "a later get_client() creates a fresh one"


# ── Flask ────────────────────────────────────────────────────────────────────


def _flask_app(srv: Scripted):  # type: ignore[no-untyped-def]
    flask = pytest.importorskip("flask")
    app = flask.Flask(__name__)
    app.config.update(NEXUS_BASE_URL=srv.url, NEXUS_API_KEY="wxs_k", NEXUS_STREAM=False)
    return app


def test_flask_refuses_a_second_init_app_on_one_app(srv: Scripted) -> None:
    from westyx_nexus.flask import NexusExtension

    app = _flask_app(srv)
    ext = NexusExtension(app)
    try:
        with pytest.raises(NexusError, match="already"):
            NexusExtension(app)
        with pytest.raises(NexusError, match="already"):
            ext.init_app(app)
    finally:
        ext.close()


def test_flask_close_releases_the_client(srv: Scripted) -> None:
    from westyx_nexus.flask import NexusExtension

    app = _flask_app(srv)
    ext = NexusExtension(app)
    ref = weakref.ref(ext.client)  # type: ignore[arg-type]
    ext.close()
    ext.close()  # idempotent
    gc.collect()
    assert ref() is None, "atexit holds no strong reference to the client"
    assert "westyx_nexus_client" not in app.extensions


def test_flask_registers_its_exit_hook_without_a_strong_reference(
    srv: Scripted, monkeypatch: pytest.MonkeyPatch
) -> None:
    from westyx_nexus.flask import NexusExtension

    registered: list[object] = []
    unregistered: list[object] = []
    monkeypatch.setattr(atexit, "register", registered.append)
    monkeypatch.setattr(atexit, "unregister", unregistered.append)
    ext = NexusExtension(_flask_app(srv))
    hook = registered[-1]
    cells = [c.cell_contents for c in getattr(hook, "__closure__", None) or ()]
    assert all(not hasattr(c, "get_config") for c in cells), "the hook holds no strong reference to the client"
    ext.close()
    assert unregistered == [hook]


# ── FastAPI ──────────────────────────────────────────────────────────────────


async def test_fastapi_refuses_a_second_attach(srv: Scripted) -> None:
    fastapi = pytest.importorskip("fastapi")
    from westyx_nexus import NexusConfig
    from westyx_nexus.fastapi import attach_nexus

    app = fastapi.FastAPI()
    config = NexusConfig(base_url=srv.url, api_key="wxs_k", stream=False)
    async with attach_nexus(app, config):
        with pytest.raises(NexusError, match="already"):
            async with attach_nexus(app, config):
                pass


def test_fastapi_docstring_names_the_real_helper() -> None:
    pytest.importorskip("fastapi")
    import westyx_nexus.fastapi as fa

    assert "lifespan(...)" not in (fa.__doc__ or "")
    assert "attach_nexus" in (fa.__doc__ or "")


def test_startup_summary_prints_with_no_logger_setting(srv: Scripted, monkeypatch: pytest.MonkeyPatch, capsys) -> None:  # type: ignore[no-untyped-def]
    from westyx_nexus.flask import NexusExtension

    srv.reply("/v1/sync", Reply(200, {"key_type": "sk", "service_kind": "backend", "configs": {"a": {"value": 1}}}))
    monkeypatch.setenv("WESTYX_NEXUS_LOG_STARTUP", "1")
    ext = NexusExtension(_flask_app(srv))
    ext.close()
    assert "westyx-nexus: client loaded" in capsys.readouterr().err
