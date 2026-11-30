"""The /v1/sync contract (#187 SDK half) and evaluate-ab response validation (#318).

The fixtures are raw response bodies in the shape backend v0.4.1 marshals
(internal/handler/sync_handler.go: syncResponse, syncConfigEntry.Value as
json.RawMessage, service_kind always present), not hand-typed SDK objects.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

import pytest
from _clock import FakeClock, wait_background
from _scripted_server import SYNC_BODY, Reply, Scripted, scripted_server

from westyx_nexus import (
    NexusClient,
    NexusConfig,
    NexusError,
    NexusPublicKeyError,
    NexusResponseMalformedError,
    NexusServiceKindMismatchError,
    WIFConfig,
)

_FIXTURES = Path(__file__).parent / "fixtures"
BACKEND = json.loads((_FIXTURES / "sync_v041_backend.json").read_text())
PUBLIC = json.loads((_FIXTURES / "sync_v041_public.json").read_text())


@pytest.fixture
def srv() -> Iterator[Scripted]:
    with scripted_server() as s:
        s.reply("/v1/sync", Reply(200, BACKEND, {"ETag": '"v1"'}))
        yield s


def _client(srv: Scripted, **kw: object) -> NexusClient:
    cfg: dict[str, object] = {"base_url": srv.url, "api_key": "wxs_k", "stream": False}
    cfg.update(kw)
    return NexusClient.create(NexusConfig(**cfg))  # type: ignore[arg-type]


# ── Typed values ─────────────────────────────────────────────────────────────


def test_typed_config_values_arrive_with_their_json_type(srv: Scripted) -> None:
    with _client(srv) as client:
        assert client.get_config("app.name") == "checkout"
        assert client.get_config("limits.max") == 9007199254740993
        assert client.get_config("ratio") == 0.25
        assert client.get_config("feature.on") is False
        assert client.get_config("nested") == {"a": [1, 2, {"b": None}], "big": 9007199254740993}
        assert client.get_config("list") == ["x", "y"]
        assert client.get_config("unset", "default") is None  # a stored null is a value, not an absence
        assert client.get_all_configs()["limits.max"] == 9007199254740993
        assert client.kind == "backend"
        assert [e.key for e in client.sync_errors] == ["API_TOKEN"]


@pytest.mark.parametrize(
    ("key", "type_", "expected"),
    [
        ("feature.on", bool, False),
        ("limits.max", int, 9007199254740993),
        ("ratio", float, 0.25),
        ("app.name", str, "checkout"),
    ],
)
def test_get_config_as_returns_a_value_of_the_right_type(
    srv: Scripted, key: str, type_: type, expected: object
) -> None:
    with _client(srv) as client:
        assert client.get_config_as(key, type_) == expected


@pytest.mark.parametrize(
    ("key", "type_"),
    [
        ("text.false", bool),
        ("app.name", int),
        ("feature.on", int),
        ("app.name", float),
        ("limits.max", str),
        ("ratio", int),
    ],
)
def test_get_config_as_refuses_a_coercion_that_would_change_the_meaning(srv: Scripted, key: str, type_: type) -> None:
    with _client(srv) as client, pytest.raises(NexusError):
        client.get_config_as(key, type_)


def test_get_config_as_float_refuses_an_integer_beyond_float_range(srv: Scripted) -> None:
    body = {**BACKEND, "configs": {"huge": {"value": 10**400, "source": "s"}}}
    srv.reply("/v1/sync", Reply(200, json.dumps(body)))
    with _client(srv) as client, pytest.raises(NexusError):
        client.get_config_as("huge", float)


# ── Isolation ────────────────────────────────────────────────────────────────


def test_a_returned_structure_is_a_copy(srv: Scripted) -> None:
    with _client(srv) as client:
        nested = client.get_config("nested")
        nested["a"].append("poison")
        nested["big"] = 0
        client.get_all_configs()["list"].append("poison")
        assert client.get_config("nested") == {"a": [1, 2, {"b": None}], "big": 9007199254740993}
        assert client.get_config("list") == ["x", "y"]


# ── Malformed bodies ─────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "patch",
    [
        {"configs": {"a": "not-an-object"}},
        {"configs": ["a"]},
        {"secrets": {"S": {"value": "v", "version": "3", "type": "text", "source": "s"}}},
        {"secrets": {"S": {"value": "v", "version": True, "type": "text", "source": "s"}}},
        {"secrets": {"S": {"value": 5, "version": 1, "type": "text", "source": "s"}}},
        {"flags": {"f": {"is_active": "yes", "source": "s"}}},
        {"key_type": 5},
        {"service_kind": ["backend"]},
    ],
)
def test_a_malformed_sync_body_is_refused_and_the_cache_keeps_serving(srv: Scripted, patch: dict[str, object]) -> None:
    with _client(srv) as client:
        srv.reply("/v1/sync", Reply(200, {**BACKEND, **patch}))
        with pytest.raises(NexusResponseMalformedError):
            client.sync()
        assert client.get_config("app.name") == "checkout"


# ── Service kind and key type ────────────────────────────────────────────────


def test_a_frontend_service_refuses_every_secret_operation(srv: Scripted) -> None:
    body = {**BACKEND, "service_kind": "frontend"}
    srv.reply("/v1/sync", Reply(200, body))
    with _client(srv) as client:
        sent = len(srv.requests)
        for call in (
            lambda: client.get_secret("DB_PASSWORD"),
            lambda: client.get_secret_file_path("DB_PASSWORD"),
            lambda: client.set_secret("K", "v"),
            lambda: client.delete_secret("K"),
            lambda: client.delete_secret_version("K", 1),
        ):
            with pytest.raises(NexusServiceKindMismatchError):
                call()
        assert len(srv.requests) == sent


def test_a_public_key_refuses_the_secret_file_path(srv: Scripted) -> None:
    srv.reply("/v1/sync", Reply(200, {**PUBLIC, "service_kind": "backend"}))
    with _client(srv, api_key="wxp_k") as client, pytest.raises(NexusPublicKeyError):
        client.get_secret_file_path("anything")


def test_the_session_service_kind_guards_secrets_before_the_sync_reports_one(srv: Scripted) -> None:
    body = {k: v for k, v in BACKEND.items() if k != "service_kind"}
    srv.reply("/v1/sync", Reply(200, body))
    srv.reply(
        "/v1/auth/token-exchange",
        Reply(200, {"session_token": "s", "expires_in": 3600, "service_kind": "frontend", "key_type": "pk"}),
    )
    cfg = NexusConfig(base_url=srv.url, stream=False, wif=WIFConfig(enabled=True, token_source=lambda: "oidc"))
    with NexusClient.create(cfg) as client:
        assert client.kind == "frontend"
        with pytest.raises(NexusServiceKindMismatchError):
            client.get_secret("DB_PASSWORD")


def test_key_type_reports_the_servers_answer(srv: Scripted) -> None:
    srv.reply("/v1/sync", Reply(200, {**BACKEND, "key_type": "wif"}))
    srv.reply("/v1/auth/token-exchange", Reply(200, {"session_token": "s", "expires_in": 3600}))
    cfg = NexusConfig(base_url=srv.url, stream=False, wif=WIFConfig(enabled=True, token_source=lambda: "oidc"))
    with NexusClient.create(cfg) as client:
        assert client.key_type == "wif"


@pytest.mark.parametrize("version", [0, -1, True, "1", 1.0])
def test_delete_secret_version_refuses_a_version_that_is_not_a_positive_int(srv: Scripted, version: object) -> None:
    with _client(srv) as client:
        sent = len(srv.requests)
        with pytest.raises((TypeError, ValueError)):
            client.delete_secret_version("K", version)  # type: ignore[arg-type]
        assert len(srv.requests) == sent


def test_get_secret_file_path_refreshes_past_the_ttl(srv: Scripted, monkeypatch: pytest.MonkeyPatch) -> None:
    clock = FakeClock().install(monkeypatch)
    with _client(srv, ttl_seconds=10) as client:
        before = srv.count("/v1/sync")
        clock.advance(11)
        client.get_secret_file_path("DB_PASSWORD")
        wait_background(client)
        assert srv.count("/v1/sync") == before + 1


def test_a_304_keeps_the_sync_errors(srv: Scripted) -> None:
    with _client(srv) as client:
        srv.reply("/v1/sync", Reply(304))
        client.sync()
        assert [e.key for e in client.sync_errors] == ["API_TOKEN"]


# ── evaluate-ab responses (#318) ─────────────────────────────────────────────


@pytest.mark.parametrize(
    "body",
    [
        {"results": {"a": "false"}, "missing": []},
        {"results": {"a": 1}, "missing": []},
        {"results": {"a": None}, "missing": []},
        {"missing": []},
        {"results": [], "missing": []},
        {"results": {"a": True}, "missing": "a"},
        {"results": {"a": True}, "missing": [1]},
    ],
)
def test_an_evaluate_ab_body_of_the_wrong_shape_is_refused(srv: Scripted, body: object) -> None:
    srv.reply("/v1/flags/evaluate-ab", Reply(200, body))
    with _client(srv) as client, pytest.raises(NexusResponseMalformedError):
        client.evaluate_ab(["a"], "u", {})


def test_an_evaluate_ab_body_without_missing_is_accepted(srv: Scripted) -> None:
    srv.reply("/v1/flags/evaluate-ab", Reply(200, {"results": {"a": True, "b": False}}))
    with _client(srv) as client:
        assert client.evaluate_ab(["a", "b"], "u", {}) == {"a": True, "b": False}


def test_the_scripted_default_body_still_parses(srv: Scripted) -> None:
    srv.reply("/v1/sync", Reply(200, SYNC_BODY))
    with _client(srv) as client:
        assert client.get_config("greeting") == "hi"
