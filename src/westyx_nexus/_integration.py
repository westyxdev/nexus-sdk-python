"""Settings handling shared by the integrations configured from a file (Flask, Django)."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

from .config import SERVICE_ENDPOINT_ENV, NexusConfig, service_endpoint_from_env
from .wif import WIFConfig, WIFProvider

ENDPOINT_HELP = f"set NEXUS_BASE_URL, or {SERVICE_ENDPOINT_ENV} in the environment"

_DEFAULTS = NexusConfig()


def endpoint_missing(base_url: object) -> bool:
    """Report whether neither the setting nor the environment names an endpoint."""
    return not base_url and not service_endpoint_from_env()


def integration_wif(api_key: str, setting: object) -> WIFConfig | None:
    """Return the WIF config for ``NEXUS_WIF``.

    With neither ``NEXUS_WIF`` nor a key, WIF with the ``developer`` provider
    only - what ``westyx dev setup`` wrote - so ``westyx dev run`` needs no Nexus
    settings, while a deployment that lost its key fails at startup instead of
    silently using an ambient cloud identity.
    """
    if setting is None:
        return None if api_key else WIFConfig(enabled=True, provider=WIFProvider.DEVELOPER)
    if isinstance(setting, WIFConfig):
        return setting
    if isinstance(setting, Mapping):
        try:
            return WIFConfig(**dict(setting))
        except TypeError as exc:
            raise TypeError(f"NEXUS_WIF is not a valid WIFConfig: {exc}") from exc
    raise TypeError(f"NEXUS_WIF must be a WIFConfig or a mapping of its fields, got {type(setting).__name__}")


def config_from_settings(get: Callable[[str, Any], Any], owner: str) -> NexusConfig:
    """Build a :class:`NexusConfig` from ``NEXUS_*`` settings; an unset one keeps the config default.

    ``owner`` names the integration in error messages. ``NEXUS_LOGGER`` unset
    stays ``None``, so ``WESTYX_NEXUS_LOG_STARTUP=1`` keeps working.

    :raises ValueError: no endpoint is configured.
    :raises TypeError: ``NEXUS_WIF`` is not a valid WIF configuration.
    """
    base_url = get("NEXUS_BASE_URL", None) or None
    if endpoint_missing(base_url):
        raise ValueError(f"{owner}: no endpoint - {ENDPOINT_HELP}")
    api_key = get("NEXUS_API_KEY", None) or ""
    try:
        wif = integration_wif(api_key, get("NEXUS_WIF", None))
    except TypeError as exc:
        raise TypeError(f"{owner}: {exc}") from exc
    return NexusConfig(
        base_url=base_url,
        api_key=api_key,
        wif=wif,
        ttl_seconds=get("NEXUS_TTL_SECONDS", None),
        stream=get("NEXUS_STREAM", _DEFAULTS.stream),
        logger=get("NEXUS_LOGGER", None),
        timeout_seconds=get("NEXUS_TIMEOUT_SECONDS", _DEFAULTS.timeout_seconds),
        stream_idle_timeout=get("NEXUS_STREAM_IDLE_TIMEOUT", None),
        stream_observer=get("NEXUS_STREAM_OBSERVER", None),
        sse_reconnect_cooldown=get("NEXUS_SSE_RECONNECT_COOLDOWN", None),
        log_sync_errors=get("NEXUS_LOG_SYNC_ERRORS", _DEFAULTS.log_sync_errors),
        closed_network=get("NEXUS_CLOSED_NETWORK", None),
        proxy_port=get("NEXUS_PROXY_PORT", None),
        proxy_url=get("NEXUS_PROXY_URL", None),
        ca_cert_file=get("NEXUS_CA_CERT_FILE", None),
    )
