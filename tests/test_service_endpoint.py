"""The endpoint from ``WESTYX_SERVICE_ENDPOINT`` when ``NexusConfig.base_url`` is empty.

``westyx dev run`` sets the variable for the script's service, so an application
started by it needs neither an endpoint nor a key in its code.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from test_wif_developer import entry, write_credentials

from westyx_nexus import (
    SERVICE_ENDPOINT_ENV,
    AsyncNexusClient,
    NexusClient,
    NexusConfig,
    WIFConfig,
)
from westyx_nexus.wif import DEV_TOKEN_ENV


@pytest.fixture(autouse=True)
def clean_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """No endpoint variable and no developer credential unless a test sets one."""
    monkeypatch.delenv(SERVICE_ENDPOINT_ENV, raising=False)
    monkeypatch.delenv(DEV_TOKEN_ENV, raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("APPDATA", str(tmp_path))
    return tmp_path


def _key_config(base_url: object = None) -> NexusConfig:
    return NexusConfig(base_url=base_url, api_key="wxs_test", stream=False)  # type: ignore[arg-type]


@pytest.mark.parametrize("empty", [None, ""])
def test_the_variable_supplies_the_endpoint(
    empty: str | None, mock_server: str, mock_state, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(SERVICE_ENDPOINT_ENV, f"  {mock_server}/  ")
    with NexusClient.create(_key_config(empty)) as client:
        assert client.get_flag("new.checkout") is True
    assert mock_state.served_count == 1


async def test_the_async_client_reads_it_too(mock_server: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(SERVICE_ENDPOINT_ENV, mock_server)
    client = await AsyncNexusClient.create(_key_config())
    try:
        assert client.get_flag("new.checkout") is True
    finally:
        await client.close()


def test_the_field_wins(mock_server: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(SERVICE_ENDPOINT_ENV, "https://elsewhere.invalid")
    with NexusClient.create(_key_config(mock_server)) as client:
        assert client.get_flag("new.checkout") is True


def test_positional_construction_still_works() -> None:
    assert NexusConfig("https://svc.westyx.dev", api_key="wxs_test").base_url == "https://svc.westyx.dev"


@pytest.mark.parametrize(
    ("env", "field", "message"),
    [
        pytest.param(
            None, None, "base_url is required - pass it in NexusConfig or set WESTYX_SERVICE_ENDPOINT", id="neither"
        ),
        pytest.param("   ", None, "base_url is required", id="blank variable is unset"),
        pytest.param(
            "svc.westyx.dev",
            None,
            "WESTYX_SERVICE_ENDPOINT must be an http:// or https:// URL",
            id="variable without a scheme",
        ),
        pytest.param(
            "http://svc.westyx.dev", None, "WESTYX_SERVICE_ENDPOINT must use https://", id="plain http variable"
        ),
        pytest.param(None, "http://svc.westyx.dev", "base_url must use https://", id="plain http field"),
    ],
)
def test_errors_name_their_source(
    env: str | None, field: str | None, message: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    if env is not None:
        monkeypatch.setenv(SERVICE_ENDPOINT_ENV, env)
    config = _key_config(field)
    with pytest.raises(ValueError, match=re.escape(message)):
        NexusClient.create(config)


@pytest.mark.parametrize("wrong", [0, False, b"https://svc.westyx.dev"])
def test_a_field_of_the_wrong_type_is_an_error_not_a_fallback(
    wrong: object, mock_server: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(SERVICE_ENDPOINT_ENV, mock_server)
    config = _key_config(wrong)
    with pytest.raises(TypeError, match="base_url must be a str"):
        NexusClient.create(config)


def test_the_developer_credential_is_found_for_it(
    clean_env: Path, mock_server: str, mock_state, monkeypatch: pytest.MonkeyPatch
) -> None:
    write_credentials(clean_env, [entry(mock_server + "/", token="session-for-env-endpoint")])
    monkeypatch.setenv(SERVICE_ENDPOINT_ENV, mock_server)
    config = NexusConfig(wif=WIFConfig(enabled=True, provider="developer"), stream=False)
    with NexusClient.create(config):
        pass
    assert mock_state.last_authorization == "Bearer session-for-env-endpoint"
