"""FastAPI integration: attach_nexus lifespan + get_nexus dependency.

Skipped when fastapi is not installed (the base test matrix omits the extra;
the coverage job installs it, which is where these lift integration coverage).
"""

from __future__ import annotations

from contextlib import asynccontextmanager

import pytest

pytest.importorskip("fastapi")

from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from westyx_nexus import AsyncNexusClient, NexusConfig, NexusError
from westyx_nexus.fastapi import attach_nexus, get_nexus


def test_attach_nexus_serves_a_flag(mock_server: str) -> None:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        async with attach_nexus(
            app, NexusConfig(base_url=mock_server, api_key="wxs_test", stream=False)
        ):
            yield

    app = FastAPI(lifespan=lifespan)

    @app.get("/f")
    async def route(nexus: AsyncNexusClient = Depends(get_nexus)) -> dict:  # noqa: B008
        return {"on": nexus.get_flag("new.checkout")}

    with TestClient(app) as tc:
        resp = tc.get("/f")
    assert resp.status_code == 200
    assert resp.json() == {"on": True}


def test_get_nexus_before_attach_errors() -> None:
    app = FastAPI()

    @app.get("/f")
    async def route(nexus: AsyncNexusClient = Depends(get_nexus)) -> dict:  # noqa: B008
        return {}

    with TestClient(app) as tc, pytest.raises(NexusError, match="not initialised"):
        tc.get("/f")
