"""Internal in-memory snapshot of a decoded ``GET /v1/sync`` response.

The snapshot is replaced atomically as a whole - readers always see either the
old or the new state, never a partial mix. Treat every field as read-only;
mutations are not supported.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any

from .errors import NexusResponseMalformedError

_SOURCE = "source"
_SECRET = "secret"  # a field and kind name, not a credential  # nosec B105  # noqa: S105

@dataclass(frozen=True, slots=True)
class ConfigEntry:
    value: Any
    source: str


@dataclass(frozen=True, slots=True)
class SecretEntry:
    value: str = field(repr=False)  # secret plaintext - kept out of repr/traceback
    version: int
    type: str
    source: str


@dataclass(frozen=True, slots=True)
class FlagEntry:
    is_active: bool
    source: str


@dataclass(frozen=True, slots=True)
class SyncError:
    """A resource the server reported it did not deliver, and why. Never carries a value."""

    #: ``secret_not_set``, ``config_unresolved_secret``, or a code a newer server adds.
    code: str
    #: ``secret`` or ``config``.
    resource_type: str
    #: The key of the resource that was not delivered.
    key: str
    #: ``config_unresolved_secret`` only: the secret the config references.
    secret: str | None
    #: A sentence explaining the omission.
    detail: str


@dataclass(frozen=True, slots=True)
class SyncSnapshot:
    key_type: str
    kind: str
    configs: Mapping[str, ConfigEntry]
    secrets: Mapping[str, SecretEntry]
    flags: Mapping[str, FlagEntry]
    synced_at: float  # wall-clock Unix seconds, the public synced_at
    etag: str | None
    errors: tuple[SyncError, ...] = ()
    #: When the sync landed on the monotonic clock; TTLs are measured from this.
    synced_monotonic: float = 0.0


_SSE_EVENT_TYPES = frozenset({
    "resync",
    "config.created", "config.updated", "config.deleted",
    "flag.created", "flag.updated", "flag.toggled", "flag.deleted",
    "secret.created", "secret.updated", "secret.deleted",
})


def _object(value: object, what: str) -> Mapping[str, Any]:
    """An absent collection is empty (the backend omits empty ones); anything but an object is refused."""
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise NexusResponseMalformedError(f"sync '{what}' was not an object")
    return value


def _field(entry: Mapping[str, Any], name: str, kind: type, what: str, default: Any) -> Any:
    value = entry.get(name, default)
    # bool is an int subclass; a version or a string field must not accept it.
    if not isinstance(value, kind) or (kind is not bool and isinstance(value, bool)):
        raise NexusResponseMalformedError(f"sync {what} field '{name}' has the wrong type")
    return value


def _entries(data: Mapping[str, Any], what: str) -> Iterator[tuple[str, Mapping[str, Any]]]:
    for key, entry in _object(data.get(what), what).items():
        if not isinstance(entry, Mapping):
            raise NexusResponseMalformedError(f"sync '{what}' entry was not an object")
        yield str(key), entry


def parse_sync_response(data: Mapping[str, Any]) -> tuple[
    str,
    str,
    Mapping[str, ConfigEntry],
    Mapping[str, SecretEntry],
    Mapping[str, FlagEntry],
]:
    """Decode a JSON sync response into read-only entry maps.

    Absent collections are empty (per the ``wxp_`` contract); an entry of the
    wrong shape raises :class:`NexusResponseMalformedError` - never naming a
    value - and the caller keeps its previous snapshot.

    Returns ``(key_type, service_kind, configs, secrets, flags)``. The
    ``service_kind`` field is ``""`` when the server doesn't include it.
    """
    key_type = _field(data, "key_type", str, "root", "sk")
    service_kind = _field(data, "service_kind", str, "root", "")
    configs = {
        k: ConfigEntry(value=v.get("value"), source=_field(v, _SOURCE, str, "config", ""))
        for k, v in _entries(data, "configs")
    }
    secrets = {
        k: SecretEntry(
            value=_field(v, "value", str, _SECRET, ""),
            version=_field(v, "version", int, _SECRET, 0),
            type=_field(v, "type", str, _SECRET, "text"),
            source=_field(v, _SOURCE, str, _SECRET, ""),
        )
        for k, v in _entries(data, "secrets")
    }
    flags = {
        k: FlagEntry(
            is_active=_field(v, "is_active", bool, "flag", False),
            source=_field(v, _SOURCE, str, "flag", ""),
        )
        for k, v in _entries(data, "flags")
    }
    return key_type, service_kind, MappingProxyType(configs), MappingProxyType(secrets), MappingProxyType(flags)


_MAX_SYNC_ERRORS = 200
_MAX_SYNC_ERROR_FIELD = 512


def _text(value: Any) -> str | None:
    return value[:_MAX_SYNC_ERROR_FIELD] if isinstance(value, str) and value else None


def parse_sync_errors(data: Mapping[str, Any]) -> tuple[SyncError, ...]:
    """Read the ``errors`` array, keeping only well-formed entries: it must never fail a sync."""
    raw = data.get("errors")
    if not isinstance(raw, list):
        return ()
    out: list[SyncError] = []
    for item in raw[:_MAX_SYNC_ERRORS]:
        if not isinstance(item, Mapping):
            continue
        code, resource_type, key = _text(item.get("code")), _text(item.get("resource_type")), _text(item.get("key"))
        if code is None or resource_type is None or key is None:
            continue
        out.append(SyncError(
            code=code,
            resource_type=resource_type,
            key=key,
            secret=_text(item.get(_SECRET)),
            detail=_text(item.get("detail")) or "",
        ))
    return tuple(out)


def new_sync_errors(previous: tuple[SyncError, ...], current: tuple[SyncError, ...]) -> list[SyncError]:
    """The entries of ``current`` that ``previous`` did not already report."""
    seen = {(e.code, e.resource_type, e.key, e.secret) for e in previous}
    return [e for e in current if (e.code, e.resource_type, e.key, e.secret) not in seen]
