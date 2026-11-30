"""Flask integration for the Westyx Nexus SDK.

Mounts a :class:`NexusClient` on the Flask app via the standard extension
pattern. Every ``app.config`` key is optional:

.. code-block:: python

    from flask import Flask, render_template
    from westyx_nexus.flask import NexusExtension, get_nexus

    app = Flask(__name__)
    # In a deployment - locally, `westyx dev run` needs none of these:
    # app.config["NEXUS_BASE_URL"]    = "https://blue-ocean-a5rx7.westyx.dev"  # else WESTYX_SERVICE_ENDPOINT
    # app.config["NEXUS_API_KEY"]     = "wxs_..."
    # app.config["NEXUS_WIF"]         = {"enabled": True, "provider": "kubernetes"}
    # app.config["NEXUS_TTL_SECONDS"] = 60.0
    # app.config["NEXUS_STREAM"]      = True

With neither ``NEXUS_API_KEY`` nor ``NEXUS_WIF``, the extension uses only the
Developer WIF session ``westyx dev setup`` wrote; set ``NEXUS_WIF`` to use a
cloud identity. Every other ``NEXUS_*`` key maps to the
:class:`~westyx_nexus.NexusConfig` field of the same name.

    NexusExtension(app)

    @app.route("/")
    def home():
        nexus = get_nexus()
        if nexus.get_flag("new.homepage"):
            return render_template("homepage_v2.html")
        return render_template("homepage.html")

The client is closed when the process exits, or by :meth:`NexusExtension.close`.
One app takes one registration; a second ``init_app`` on it raises.
"""

from __future__ import annotations

import atexit
import weakref
from collections.abc import Callable

from flask import Flask, current_app

from ._integration import config_from_settings
from .client import NexusClient
from .errors import NexusError

_EXTENSION_KEY = "westyx_nexus_client"
_OWNER = "westyx_nexus.flask"


def _closer(ref: weakref.ref[NexusClient]) -> Callable[[], None]:
    """An exit hook that holds the client weakly, so it never keeps a dropped client alive."""

    def close() -> None:
        client = ref()
        if client is not None:
            client.close()

    return close


class NexusExtension:
    """Flask extension that creates and manages a :class:`NexusClient`.

    Use the standard one-shot or factory-init patterns:

    .. code-block:: python

        ext = NexusExtension(app)              # one-shot
        # or:
        ext = NexusExtension()                 # factory
        ext.init_app(app)

    Inside a request, retrieve the client via :func:`get_nexus`.
    """

    def __init__(self, app: Flask | None = None) -> None:
        self.client: NexusClient | None = None
        self._app: Flask | None = None
        self._exit_hook: Callable[[], None] | None = None
        if app is not None:
            self.init_app(app)

    def init_app(self, app: Flask) -> None:
        """Create the client for ``app``.

        :raises NexusError: ``app`` already has a Nexus client, or its settings are invalid.
        """
        if _EXTENSION_KEY in app.extensions:
            raise NexusError(f"{_OWNER}: this app already has a Nexus client; call init_app once per app")
        try:
            config = config_from_settings(app.config.get, _OWNER)
        except (TypeError, ValueError) as exc:
            raise NexusError(str(exc)) from exc
        client = NexusClient.create(config)
        self.client, self._app = client, app
        app.extensions[_EXTENSION_KEY] = client
        self._exit_hook = _closer(weakref.ref(client))
        atexit.register(self._exit_hook)

    def close(self) -> None:
        """Close the client, unregister its exit hook and detach it from the app. Idempotent."""
        hook, self._exit_hook = self._exit_hook, None
        if hook is not None:
            atexit.unregister(hook)
        client, self.client = self.client, None
        if self._app is not None and self._app.extensions.get(_EXTENSION_KEY) is client:
            del self._app.extensions[_EXTENSION_KEY]
        self._app = None
        if client is not None:
            client.close()


def get_nexus() -> NexusClient:
    """Return the :class:`NexusClient` registered on the current Flask app.

    Must be called inside an active app or request context (so ``current_app``
    is available).
    """
    client: NexusClient | None = current_app.extensions.get(_EXTENSION_KEY)
    if client is None:
        raise NexusError(
            "westyx_nexus.flask: client not initialised. "
            "Construct NexusExtension(app) (or .init_app(app)) at startup."
        )
    return client
