"""Tier 1: the SDK's own logging never carries a secret value.

A full session is driven at DEBUG through a capturing logger - WIF exchange,
sync, a text secret, a file secret, a write, an AB evaluation and a missing key
- once with the real values and once with same-length masks, and the two
captures must be identical. The capture is asserted non-empty first, so the
test cannot pass vacuously.
"""

from __future__ import annotations

import contextlib
from pathlib import Path

import pytest
from _leak import mask

from westyx_nexus import (
    NexusClient,
    NexusConfig,
    NexusError,
    NexusSecretNotFoundError,
    WIFConfig,
)

TEXT_SECRET_VALUE = "sUpErSeCrEt-db-password-9f2b"
FILE_SECRET_VALUE = "-----BEGIN CERT-----\nLEAKCANARY-FILE-BODY\n-----END CERT-----\n"
WRITTEN_SECRET_VALUE = "written-secret-value-4a71"
API_KEY = "wxs_leak_canary_api_key"
SESSION_TOKEN = "session-jwt-leak-canary"
OIDC_TOKEN = "oidc-token-leak-canary"


class CapturingLogger:
    """Collects every line the SDK emits, at every level."""

    def __init__(self) -> None:
        self.lines: list[str] = []

    def debug(self, message: str) -> None:
        self.lines.append(message)

    def info(self, message: str) -> None:
        self.lines.append(message)

    def error(self, message: str, cause: BaseException | None = None) -> None:
        self.lines.append(f"{message}: {cause}" if cause is not None else message)

    @property
    def text(self) -> str:
        return "\n".join(self.lines)


def _body(text_secret: str, file_body: str) -> dict:
    return {
        "synced_at": "2026-01-01T00:00:00Z",
        "key_type": "sk",
        "service_kind": "backend",
        "configs": {"database.url": {"value": "postgres://localhost", "source": "service"}},
        "secrets": {
            "DB_PASSWORD": {"value": text_secret, "version": 1, "type": "text", "source": "service"},
            "TLS_CERT": {"value": file_body, "version": 1, "type": "file", "source": "service"},
        },
        "flags": {"new.checkout": {"is_active": True, "source": "service"}},
    }


_VALUES = {
    "text": TEXT_SECRET_VALUE,
    "file": FILE_SECRET_VALUE,
    "written": WRITTEN_SECRET_VALUE,
    "api_key": API_KEY,
    "session": SESSION_TOKEN,
    "oidc": OIDC_TOKEN,
}


def _masked() -> dict[str, str]:
    values = {k: mask(v) for k, v in _VALUES.items()}
    values["api_key"] = mask(API_KEY, keep_prefix="wxs_")
    return values


def _full_session(mock_server: str, mock_state, values: dict[str, str]) -> str:  # type: ignore[no-untyped-def]
    mock_state.body_override = _body(values["text"], values["file"])
    mock_state.token_exchange_body = {
        "session_token": values["session"],
        "token_type": "Bearer",
        "expires_in": 3600,
        "service_kind": "backend",
        "wif_provider": "kubernetes",
    }
    logger = CapturingLogger()
    with NexusClient.create(
        NexusConfig(
            base_url=mock_server,
            api_key=values["api_key"],
            logger=logger,
            stream=False,
            wif=WIFConfig(enabled=True, token_source=lambda: values["oidc"]),
        )
    ) as client:
        assert client.get_secret("DB_PASSWORD") == values["text"]
        file_path = client.get_secret_file_path("TLS_CERT")
        assert file_path is not None
        assert Path(file_path).read_text() == values["file"]
        assert client.get_flag("new.checkout") is True
        client.evaluate_ab(["checkout-v2"], "user-1", {"plan": "pro"})
        # The mock has no write endpoint; the point is that the write path runs and logs.
        with contextlib.suppress(NexusError):
            client.set_secret("NEW_SECRET", values["written"])
        with pytest.raises(NexusSecretNotFoundError):
            client.get_secret("NO_SUCH_SECRET")
        with contextlib.suppress(NexusError):
            client.sync()
    return logger.text


def test_logger_never_carries_secret_values(mock_server: str, mock_state) -> None:  # type: ignore[no-untyped-def]
    real = _full_session(mock_server, mock_state, dict(_VALUES))
    assert real.strip(), "the SDK logged nothing, so this test proves nothing"
    assert _full_session(mock_server, mock_state, _masked()) == real, (
        "the SDK's log output depends on a secret, credential or token value"
    )


def _error_paths(mock_server: str, mock_state, values: dict[str, str]) -> str:  # type: ignore[no-untyped-def]
    mock_state.body_override = _body(values["text"], values["file"])
    mock_state.sync_status = 200
    mock_state.evaluate_ab_status = 200
    logger = CapturingLogger()
    with NexusClient.create(
        NexusConfig(base_url=mock_server, api_key=values["api_key"], logger=logger, stream=False)
    ) as client:
        mock_state.sync_status = 500
        with contextlib.suppress(NexusError):
            client.sync()
        mock_state.sync_status = 402
        with contextlib.suppress(NexusError):
            client.sync()
        mock_state.evaluate_ab_status = 500
        with contextlib.suppress(NexusError):
            client.evaluate_ab(["checkout-v2"], "user-1", {})
    return logger.text


def test_error_paths_do_not_log_the_credential(mock_server: str, mock_state) -> None:  # type: ignore[no-untyped-def]
    """The failure branches are where a value is most often interpolated into a
    message, so they are driven separately.
    """
    real = _error_paths(mock_server, mock_state, dict(_VALUES))
    assert real.strip(), "the SDK logged nothing on the error paths"
    assert _error_paths(mock_server, mock_state, _masked()) == real


def test_snapshot_repr_and_traceback_omit_secret_values() -> None:
    """repr() feeds %r logging, pprint and capture_locals tracebacks (Sentry,
    Flask/Django debug pages); none of them may depend on a secret value.
    """
    import sys
    import traceback

    from westyx_nexus._snapshot import SecretEntry, SyncSnapshot

    def snapshot_holding(secret: str) -> SyncSnapshot:
        return SyncSnapshot(
            key_type="sk",
            kind="",
            configs={},
            secrets={"DB": SecretEntry(value=secret, version=3, type="text", source="s")},
            flags={},
            synced_at=0.0,
            etag=None,
        )

    def raising(snap: SyncSnapshot) -> None:
        _held = snap
        raise RuntimeError("boom")

    def rendered(snap: SyncSnapshot) -> tuple[str, str]:
        # Only the snapshot is a local here, so the traceback shows what the SDK's objects render.
        try:
            raising(snap)
        except RuntimeError:
            tb = "".join(traceback.TracebackException(*sys.exc_info(), capture_locals=True).format())
        return repr(snap), tb

    secret = "REPR-LEAK-CANARY-8x2"
    assert rendered(snapshot_holding(secret)) == rendered(snapshot_holding(mask(secret)))
