"""Tests for NexusProvider backed by AsyncNexusClient (#363)."""

from __future__ import annotations

import asyncio
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest
from openfeature.evaluation_context import EvaluationContext
from openfeature.exception import ErrorCode
from openfeature.flag_evaluation import Reason

from nexus_openfeature import NexusProvider, NexusProviderOptions
from westyx_nexus import AsyncNexusClient, NexusConfig
from westyx_nexus.client import _construct_client, _resolve_create_context
from westyx_nexus.errors import NexusAbAddonNotAvailableError, NexusApiError


def _make_async_client(
    sync_payload: dict[str, Any],
    evaluate_ab_handler: Any = None,
) -> AsyncNexusClient:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/sync":
            return httpx.Response(200, json=sync_payload)
        if request.url.path == "/v1/flags/evaluate-ab" and evaluate_ab_handler is not None:
            return evaluate_ab_handler(request)
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    sync_http = httpx.AsyncClient(transport=transport)
    stream_http = httpx.AsyncClient(transport=transport)
    cfg = NexusConfig(base_url="https://svc.westyx.dev", api_key="wxs_test", stream=False)
    return _construct_client(
        AsyncNexusClient,
        config=cfg,
        ctx=_resolve_create_context(cfg),
        sync_http=sync_http,
        stream_http=stream_http,
    )


@pytest.mark.asyncio
async def test_async_provider_resolves_targeted_flag_natively() -> None:
    calls: list[dict[str, Any]] = []

    def ab_handler(request: httpx.Request) -> httpx.Response:
        import json

        body = json.loads(request.content.decode())
        calls.append(body)
        return httpx.Response(200, json={"results": {"beta_ui": True, "other_flag": False}})

    client = _make_async_client(
        {
            "synced_at": "2026-11-28T08:00:00Z",
            "key_type": "sk",
            "service_kind": "backend",
            "configs": {"app.name": {"value": "demo", "source": "service"}},
            "flags": {
                "beta_ui": {"is_active": False, "source": "service"},
                "other_flag": {"is_active": True, "source": "service"},
            },
        },
        evaluate_ab_handler=ab_handler,
    )
    await client.sync()
    provider = NexusProvider(client, NexusProviderOptions(targeting_ttl=30.0))
    provider.initialize(EvaluationContext())
    try:
        # Static resolution without targeting key
        static_res = await provider.resolve_boolean_details_async("beta_ui", True)
        assert static_res.value is False
        assert static_res.reason == Reason.STATIC
        assert len(calls) == 0

        # Targeted resolution awaits AsyncNexusClient.evaluate_ab natively
        ctx = EvaluationContext(targeting_key="user-42", attributes={"tier": "enterprise"})
        targeted = await provider.resolve_boolean_details_async("beta_ui", False, ctx)
        assert targeted.value is True
        assert targeted.reason == Reason.TARGETING_MATCH
        assert len(calls) == 1
        assert calls[0]["user_id"] == "user-42"
        assert calls[0]["attributes"] == {"tier": "enterprise"}

        # Memoised hit serves second flag without extra network call
        cached = await provider.resolve_boolean_details_async("other_flag", True, ctx)
        assert cached.value is False
        assert cached.reason == Reason.CACHED
        assert len(calls) == 1

        # Sync config resolution also works on AsyncNexusClient
        str_res = provider.resolve_string_details("app.name", "fallback")
        assert str_res.value == "demo"
        assert str_res.reason == Reason.STATIC

        # Unknown flag returns FLAG_NOT_FOUND
        missing = await provider.resolve_boolean_details_async("no.such.flag", True, ctx)
        assert missing.value is True
        assert missing.error_code == ErrorCode.FLAG_NOT_FOUND
    finally:
        provider.shutdown()
        await client.close()


@pytest.mark.asyncio
async def test_async_provider_coalesces_concurrent_requests() -> None:
    gate = asyncio.Event()
    call_count = 0

    client = _make_async_client(
        {
            "synced_at": "2026-11-28T08:00:00Z",
            "key_type": "sk",
            "service_kind": "backend",
            "flags": {
                "f1": {"is_active": False, "source": "service"},
                "f2": {"is_active": False, "source": "service"},
            },
        }
    )
    await client.sync()

    async def slow_eval(keys: Any, targeting_key: str, attributes: Any = None) -> dict[str, bool]:
        nonlocal call_count
        call_count += 1
        await gate.wait()
        return {"f1": True, "f2": False}

    client.evaluate_ab = AsyncMock(side_effect=slow_eval)  # type: ignore[method-assign]
    provider = NexusProvider(client)
    try:
        ctx = EvaluationContext(targeting_key="user-99")
        t1 = asyncio.create_task(provider.resolve_boolean_details_async("f1", False, ctx))
        t2 = asyncio.create_task(provider.resolve_boolean_details_async("f2", True, ctx))
        await asyncio.sleep(0.02)
        gate.set()
        r1, r2 = await asyncio.gather(t1, t2)
        assert call_count == 1
        assert r1.value is True
        assert r2.value is False
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_async_provider_handles_addon_403_and_errors() -> None:
    client = _make_async_client(
        {
            "synced_at": "2026-11-28T08:00:00Z",
            "key_type": "sk",
            "service_kind": "backend",
            "flags": {"f1": {"is_active": True, "source": "service"}},
        }
    )
    await client.sync()

    client.evaluate_ab = AsyncMock(side_effect=NexusAbAddonNotAvailableError())  # type: ignore[method-assign]
    provider = NexusProvider(client)
    ctx = EvaluationContext(targeting_key="u1")
    try:
        r_addon = await provider.resolve_boolean_details_async("f1", False, ctx)
        assert r_addon.value is True
        assert r_addon.reason == Reason.STATIC

        # Calling sync resolve_boolean_details with targeting on AsyncNexusClient serves snapshot safely
        provider2 = NexusProvider(client)
        client.evaluate_ab = AsyncMock(
            side_effect=NexusApiError("boom", status_code=500, code="INTERNAL")
        )  # type: ignore[method-assign]
        r_sync = provider2.resolve_boolean_details("f1", False, ctx)
        assert r_sync.value is True
        assert r_sync.reason == Reason.STALE

        r_err = await provider2.resolve_boolean_details_async("f1", False, ctx)
        assert r_err.value is True
        assert r_err.reason == Reason.STALE
    finally:
        await client.close()
