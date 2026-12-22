"""Django integration for the Westyx Nexus SDK.

Add ``westyx_nexus.django`` to ``INSTALLED_APPS``; every setting is optional:

.. code-block:: python

    # settings.py
    INSTALLED_APPS = [
        # ...
        "westyx_nexus.django",
    ]

    # In a deployment - locally, `westyx dev run` needs none of these:
    # NEXUS_BASE_URL = "https://blue-ocean-a5rx7.westyx.dev"  # else WESTYX_SERVICE_ENDPOINT
    # NEXUS_API_KEY  = "wxs_..."
    # NEXUS_WIF      = {"enabled": True, "provider": "kubernetes"}
    # NEXUS_TTL_SECONDS = 60.0
    # NEXUS_STREAM = True

With neither ``NEXUS_API_KEY`` nor ``NEXUS_WIF``, the app uses only the
Developer WIF session ``westyx dev setup`` wrote; set ``NEXUS_WIF`` to use a
cloud identity.

The client is created on the first :func:`get_client` call, not in
``AppConfig.ready()``: management commands (``migrate``, ``collectstatic``)
and a Gunicorn ``--preload`` master never open a connection, and each worker
creates its own client. Every ``NEXUS_*`` setting maps to the
:class:`~westyx_nexus.NexusConfig` field of the same name
(``NEXUS_TIMEOUT_SECONDS``, ``NEXUS_STREAM_IDLE_TIMEOUT``,
``NEXUS_STREAM_OBSERVER``, ``NEXUS_SSE_RECONNECT_COOLDOWN``,
``NEXUS_LOG_SYNC_ERRORS``, ``NEXUS_CLOSED_NETWORK``, ``NEXUS_PROXY_PORT``,
``NEXUS_PROXY_URL``, ``NEXUS_CA_CERT_FILE``, ``NEXUS_LOGGER`` as well).

.. code-block:: python

    # views.py
    from westyx_nexus.django import get_client

    def homepage(request):
        nexus = get_client()
        if nexus.get_flag("new.homepage"):
            return render(request, "homepage_v2.html")
        return render(request, "homepage.html")

The client is closed when the process exits, or by :func:`close_client`.
"""

from __future__ import annotations

import atexit
import threading

from django.apps import AppConfig
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured

from ._integration import config_from_settings
from .client import NexusClient
from .config import NexusConfig

_OWNER = "westyx_nexus.django"
_lock = threading.Lock()
_client: NexusClient | None = None


def _config() -> NexusConfig:
    try:
        return config_from_settings(lambda key, default: getattr(settings, key, default), _OWNER)
    except (TypeError, ValueError) as exc:
        raise ImproperlyConfigured(str(exc)) from exc


def get_client() -> NexusClient:
    """Return the Django-managed :class:`NexusClient`, creating it on first use.

    :raises ImproperlyConfigured: when the ``NEXUS_*`` settings are invalid.
    :raises NexusInitError: when the initial sync fails.
    """
    # One client per process behind a module accessor - the AppConfig contract.
    global _client  # noqa: PLW0603
    client = _client
    if client is not None:
        return client
    with _lock:
        if _client is None:
            _client = NexusClient.create(_config())
            atexit.register(close_client)
        return _client


def close_client() -> None:
    """Close the client (if one was created) and forget it; the next :func:`get_client` creates a new one."""
    global _client
    with _lock:
        client, _client = _client, None
    atexit.unregister(close_client)
    if client is not None:
        client.close()


class NexusAppConfig(AppConfig):
    """Validates the ``NEXUS_*`` settings at startup; the client itself is created lazily."""

    name = "westyx_nexus.django"
    label = "westyx_nexus"
    verbose_name = "Westyx Nexus"

    def ready(self) -> None:
        # Settings are checked here so a typo fails at startup, but no I/O happens:
        # ready() also runs for every management command and in a preload master.
        _config()
