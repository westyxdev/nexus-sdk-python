"""Django integration: NexusAppConfig.ready() + get_client singleton.

Skipped when django is not installed (the base test matrix omits the extra;
the coverage job installs it).
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

pytest.importorskip("django")

from django.conf import settings
from django.core.exceptions import ImproperlyConfigured
from test_wif_developer import entry, write_credentials

import westyx_nexus.django as dj
from westyx_nexus import SERVICE_ENDPOINT_ENV, WIFConfig
from westyx_nexus.wif import DEV_TOKEN_ENV

_NEXUS_KEYS = ("NEXUS_BASE_URL", "NEXUS_API_KEY", "NEXUS_STREAM", "NEXUS_TTL_SECONDS", "NEXUS_WIF")


@pytest.fixture
def django_env() -> Iterator[None]:
    """A clean Django settings slate and a reset client singleton per test."""
    if not settings.configured:
        settings.configure(DEBUG=True)
    dj._client = None
    for key in _NEXUS_KEYS:
        if hasattr(settings, key):
            delattr(settings, key)
    yield
    if dj._client is not None:
        dj._client.close()
        dj._client = None
    for key in _NEXUS_KEYS:
        if hasattr(settings, key):
            delattr(settings, key)


def _run_ready() -> None:
    dj.NexusAppConfig("westyx_nexus.django", dj).ready()


def test_ready_serves_a_flag(
    mock_server: str, django_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(settings, "NEXUS_BASE_URL", mock_server, raising=False)
    monkeypatch.setattr(settings, "NEXUS_API_KEY", "wxs_test", raising=False)
    monkeypatch.setattr(settings, "NEXUS_STREAM", False, raising=False)
    _run_ready()
    assert dj.get_client().get_flag("new.checkout") is True


def test_ready_is_idempotent(
    mock_server: str, django_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(settings, "NEXUS_BASE_URL", mock_server, raising=False)
    monkeypatch.setattr(settings, "NEXUS_API_KEY", "wxs_test", raising=False)
    monkeypatch.setattr(settings, "NEXUS_STREAM", False, raising=False)
    _run_ready()
    first = dj.get_client()
    _run_ready()  # a re-import/autoreload must not build a second client
    assert dj.get_client() is first


def test_missing_settings_raise(django_env: None, no_endpoint_env: Path) -> None:
    with pytest.raises(ImproperlyConfigured, match="NEXUS_BASE_URL, or WESTYX_SERVICE_ENDPOINT"):
        _run_ready()


def test_get_client_without_settings_names_what_is_missing(django_env: None, no_endpoint_env: Path) -> None:
    with pytest.raises(ImproperlyConfigured, match="NEXUS_BASE_URL"):
        dj.get_client()


# ── NEXUS_BASE_URL is optional, and no key means WIF ─────────────────────────


@pytest.fixture
def no_endpoint_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """No endpoint variable and a private config dir for developer credentials."""
    monkeypatch.delenv(SERVICE_ENDPOINT_ENV, raising=False)
    monkeypatch.delenv(DEV_TOKEN_ENV, raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("APPDATA", str(tmp_path))
    return tmp_path


def test_endpoint_from_the_environment(
    django_env: None, no_endpoint_env: Path, mock_server: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(SERVICE_ENDPOINT_ENV, mock_server)
    monkeypatch.setattr(settings, "NEXUS_API_KEY", "wxs_test", raising=False)
    monkeypatch.setattr(settings, "NEXUS_STREAM", False, raising=False)
    _run_ready()
    assert dj.get_client().get_flag("new.checkout") is True


def test_no_settings_at_all_uses_the_developer_credential(
    *,
    django_env: None,
    no_endpoint_env: Path,
    mock_server: str,
    mock_state,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """What `westyx dev run` relies on: no key, no WIF setting, no base URL."""
    write_credentials(no_endpoint_env, [entry(mock_server, token="django-dev-session")])
    monkeypatch.setenv(SERVICE_ENDPOINT_ENV, mock_server)
    monkeypatch.setattr(settings, "NEXUS_STREAM", False, raising=False)
    _run_ready()
    assert dj.get_client().get_flag("new.checkout") is True
    assert mock_state.last_authorization == "Bearer django-dev-session"
    assert mock_state.last_api_key == ""


_DEVELOPER_WIF_SETTINGS = [
    {"enabled": True, "provider": "developer"},
    WIFConfig(enabled=True, provider="developer"),
]


@pytest.mark.parametrize("wif", _DEVELOPER_WIF_SETTINGS)
def test_nexus_wif_setting(
    wif: object,
    *,
    django_env: None,
    no_endpoint_env: Path,
    mock_server: str,
    mock_state,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    write_credentials(no_endpoint_env, [entry(mock_server, token="explicit-wif")])
    monkeypatch.setattr(settings, "NEXUS_BASE_URL", mock_server, raising=False)
    monkeypatch.setattr(settings, "NEXUS_WIF", wif, raising=False)
    monkeypatch.setattr(settings, "NEXUS_STREAM", False, raising=False)
    _run_ready()
    dj.get_client()  # the client is created on first use
    assert mock_state.last_authorization == "Bearer explicit-wif"


@pytest.mark.parametrize("wif", [{"enabeld": True}, "developer"])
def test_an_invalid_nexus_wif_setting_names_it(
    wif: object, django_env: None, mock_server: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(settings, "NEXUS_BASE_URL", mock_server, raising=False)
    monkeypatch.setattr(settings, "NEXUS_WIF", wif, raising=False)
    with pytest.raises(ImproperlyConfigured, match="NEXUS_WIF"):
        _run_ready()
