"""RFC 8259 JSON decoding: ``NaN`` and ``Infinity`` are not JSON."""

from __future__ import annotations

import json
from typing import NoReturn

from .errors import NexusResponseMalformedError


def _reject(name: str) -> NoReturn:
    raise NexusResponseMalformedError(f"response carried the non-standard JSON constant {name}")


def loads(data: bytes | str) -> object:
    """Decode ``data``, refusing ``NaN`` / ``Infinity`` / ``-Infinity`` and invalid JSON."""
    try:
        return json.loads(data, parse_constant=_reject)
    except ValueError as ex:
        raise NexusResponseMalformedError("response was not valid JSON") from ex
