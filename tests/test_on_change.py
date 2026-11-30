"""Snapshot change notification (#186 client half): on_change and revision."""

from __future__ import annotations

import logging

import pytest
from _scripted_server import SYNC_BODY, Reply, scripted_server

from westyx_nexus import AsyncNexusClient, NexusClient, NexusConfig


def _changed_body(greeting: str) -> dict[str, object]:
    return {**SYNC_BODY, "configs": {"greeting": {"value": greeting, "source": "service"}}}


def test_a_listener_runs_after_a_sync_that_replaced_the_snapshot_and_not_after_a_304() -> None:
    with scripted_server() as srv:
        client = NexusClient.create(NexusConfig(base_url=srv.url, api_key="wxs_k", stream=False))
        try:
            calls: list[str] = []
            unsubscribe = client.on_change(lambda: calls.append(client.get_config("greeting")))
            revision = client.revision
            srv.reply("/v1/sync", Reply(200, _changed_body("hello")))
            client.sync()
            assert calls == ["hello"]
            assert client.revision == revision + 1
            srv.reply("/v1/sync", Reply(304))
            client.sync()
            assert calls == ["hello"]
            unsubscribe()
            unsubscribe()
            srv.reply("/v1/sync", Reply(200, _changed_body("again")))
            client.sync()
            assert calls == ["hello"]
        finally:
            client.close()
        unsubscribe()  # safe after close


def test_a_raising_listener_is_reported_and_does_not_break_the_sync(caplog: pytest.LogCaptureFixture) -> None:
    def broken() -> None:
        raise RuntimeError("consumer bug")

    with scripted_server() as srv:
        client = NexusClient.create(NexusConfig(base_url=srv.url, api_key="wxs_k", stream=False))
        try:
            later: list[int] = []
            client.on_change(broken)
            client.on_change(lambda: later.append(1))
            caplog.set_level(logging.ERROR, logger="westyx_nexus")
            srv.reply("/v1/sync", Reply(200, _changed_body("x")))
            client.sync()
            assert later == [1]
            assert any("change listener raised" in r.getMessage() for r in caplog.records)
        finally:
            client.close()


async def test_the_async_client_notifies_the_same_way() -> None:
    with scripted_server() as srv:
        client = await AsyncNexusClient.create(NexusConfig(base_url=srv.url, api_key="wxs_k", stream=False))
        try:
            calls: list[int] = []
            start = client.revision
            client.on_change(lambda: calls.append(client.revision))
            srv.reply("/v1/sync", Reply(200, _changed_body("y")))
            await client.sync()
            assert calls == [start + 1]
        finally:
            await client.close()


def test_every_listener_call_goes_through_the_guard() -> None:
    import ast
    import inspect

    from westyx_nexus import client as module

    tree = ast.parse(inspect.getsource(module))
    unguarded = [
        node.lineno
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "listener"
        and not _inside(tree, node, "_call_listener")
    ]
    assert unguarded == []


def _inside(tree: object, target: object, function: str) -> bool:
    import ast

    for node in ast.walk(tree):  # type: ignore[arg-type]
        if isinstance(node, ast.FunctionDef) and node.name == function and target in list(ast.walk(node)):
            return True
    return False
