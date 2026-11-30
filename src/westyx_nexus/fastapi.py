"""FastAPI integration for the Westyx Nexus SDK.

Two integration points:

1. :func:`attach_nexus` - async context manager that creates / closes an
   :class:`AsyncNexusClient` for the lifetime of the FastAPI app. Enter it
   inside your own ``lifespan`` function (below); one app takes one client.
2. :func:`get_nexus` - dependency-injection helper for route handlers.

.. code-block:: python

    from contextlib import asynccontextmanager
    from fastapi import Depends, FastAPI
    from westyx_nexus import AsyncNexusClient, NexusConfig
    from westyx_nexus.fastapi import attach_nexus, get_nexus

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        async with attach_nexus(app, NexusConfig(
            base_url="https://blue-ocean-a5rx7.westyx.dev",
            api_key="wxs_...",
        )):
            yield

    app = FastAPI(lifespan=lifespan)

    @app.get("/checkout")
    async def checkout(nexus: AsyncNexusClient = Depends(get_nexus)):
        if nexus.get_flag("checkout.v2"):
            return {"version": "v2"}
        return {"version": "v1"}
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress

from fastapi import FastAPI, Request

from .async_client import AsyncNexusClient
from .config import NexusConfig
from .errors import NexusError

_STATE_KEY = "westyx_nexus_client"


@asynccontextmanager
async def attach_nexus(app: FastAPI, config: NexusConfig) -> AsyncIterator[AsyncNexusClient]:
    """Async context manager: create the client, store it on ``app.state``, close on exit.

    Use inside a FastAPI ``lifespan`` block. The yielded client is also reachable
    via :func:`get_nexus` as a ``Depends(...)`` argument in route handlers.

    :raises NexusError: ``app`` already has a Nexus client attached.
    """
    if getattr(app.state, _STATE_KEY, None) is not None:
        raise NexusError("westyx_nexus.fastapi: this app already has a Nexus client attached")
    client = await AsyncNexusClient.create(config)
    setattr(app.state, _STATE_KEY, client)
    try:
        yield client
    finally:
        try:
            await client.close()
        finally:
            with suppress(AttributeError):
                delattr(app.state, _STATE_KEY)


def get_nexus(request: Request) -> AsyncNexusClient:
    """FastAPI dependency: returns the :class:`AsyncNexusClient` from ``app.state``.

    :raises NexusError: when called before :func:`attach_nexus` has run.
    """
    client: AsyncNexusClient | None = getattr(request.app.state, _STATE_KEY, None)
    if client is None:
        raise NexusError(
            "westyx_nexus.fastapi: client not initialised. "
            "Wrap the FastAPI app's lifespan with attach_nexus(app, config)."
        )
    return client
