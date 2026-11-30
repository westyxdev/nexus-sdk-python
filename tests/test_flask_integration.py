"""Flask integration: NexusExtension + get_nexus.

Skipped when flask is not installed (the base test matrix omits the extra;
the coverage job installs it).
"""

from __future__ import annotations

import pytest

pytest.importorskip("flask")

from pathlib import Path

from flask import Flask
from test_wif_developer import entry, write_credentials

from westyx_nexus import SERVICE_ENDPOINT_ENV, NexusError, WIFConfig
from westyx_nexus.flask import NexusExtension, get_nexus
from westyx_nexus.wif import DEV_TOKEN_ENV


def test_extension_serves_a_flag(mock_server: str) -> None:
    app = Flask(__name__)
    app.config["NEXUS_BASE_URL"] = mock_server
    app.config["NEXUS_API_KEY"] = "wxs_test"
    app.config["NEXUS_STREAM"] = False
    ext = NexusExtension(app)
    try:
        with app.app_context():
            assert get_nexus().get_flag("new.checkout") is True
    finally:
        assert ext.client is not None
        ext.client.close()


def test_factory_init_app(mock_server: str) -> None:
    app = Flask(__name__)
    app.config["NEXUS_BASE_URL"] = mock_server
    app.config["NEXUS_API_KEY"] = "wxs_test"
    app.config["NEXUS_STREAM"] = False
    ext = NexusExtension()
    ext.init_app(app)
    try:
        with app.app_context():
            assert get_nexus().get_config("database.url") == "postgres://localhost"
    finally:
        assert ext.client is not None
        ext.client.close()


def test_missing_config_raises(no_endpoint_env: Path) -> None:
    app = Flask(__name__)
    with pytest.raises(NexusError, match="NEXUS_BASE_URL, or WESTYX_SERVICE_ENDPOINT"):
        NexusExtension(app)


def test_get_nexus_without_extension_raises() -> None:
    app = Flask(__name__)
    with app.app_context(), pytest.raises(NexusError, match="not initialised"):
        get_nexus()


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


def _run(app: Flask) -> str:
    ext = NexusExtension(app)
    assert ext.client is not None
    try:
        with app.app_context():
            assert get_nexus().get_flag("new.checkout") is True
    finally:
        ext.client.close()
    return "ok"


def test_endpoint_from_the_environment(
    no_endpoint_env: Path, mock_server: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(SERVICE_ENDPOINT_ENV, mock_server)
    app = Flask(__name__)
    app.config.update(NEXUS_API_KEY="wxs_test", NEXUS_STREAM=False)
    _run(app)


def test_no_settings_at_all_uses_the_developer_credential(
    no_endpoint_env: Path, mock_server: str, mock_state, monkeypatch: pytest.MonkeyPatch
) -> None:
    """What `westyx dev run` relies on: no key, no WIF setting, no base URL."""
    write_credentials(no_endpoint_env, [entry(mock_server, token="flask-dev-session")])
    monkeypatch.setenv(SERVICE_ENDPOINT_ENV, mock_server)
    app = Flask(__name__)
    app.config["NEXUS_STREAM"] = False
    _run(app)
    assert mock_state.last_authorization == "Bearer flask-dev-session"
    assert mock_state.last_api_key == ""


_DEVELOPER_WIF_SETTINGS = [
    {"enabled": True, "provider": "developer"},
    WIFConfig(enabled=True, provider="developer"),
]


@pytest.mark.parametrize("wif", _DEVELOPER_WIF_SETTINGS)
def test_nexus_wif_setting(
    wif: object, no_endpoint_env: Path, mock_server: str, mock_state
) -> None:
    write_credentials(no_endpoint_env, [entry(mock_server, token="explicit-wif")])
    app = Flask(__name__)
    app.config.update(NEXUS_BASE_URL=mock_server, NEXUS_WIF=wif, NEXUS_STREAM=False)
    _run(app)
    assert mock_state.last_authorization == "Bearer explicit-wif"


@pytest.mark.parametrize("wif", [{"enabeld": True}, "developer"])
def test_an_invalid_nexus_wif_setting_names_it(wif: object, mock_server: str) -> None:
    app = Flask(__name__)
    app.config.update(NEXUS_BASE_URL=mock_server, NEXUS_WIF=wif)
    with pytest.raises(NexusError, match="NEXUS_WIF"):
        NexusExtension(app)
