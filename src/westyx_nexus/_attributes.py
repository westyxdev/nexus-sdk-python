"""Validation for the ``attributes`` map sent to ``POST /v1/flags/evaluate-ab``.

Cohort conditions compare attribute values as strings with ``eq`` / ``neq`` /
``in``, so the endpoint accepts a string-to-string map and nothing else. The
check lives here rather than in each client so the sync and async paths cannot
drift, and it runs *before* the request: a value the service would reject is a
mistake at the call site, and saying so without a round trip is both faster and
clearer than relaying a 400.

Values are never stringified. No conversion is lossless - ``9007199254740993``
does not survive a float, ``True`` renders as ``"True"`` in Python and ``"1"``
in PHP - and a coerced value that matches no cohort rule is harder to diagnose
than one that was refused.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any


def validated_attributes(attributes: Mapping[str, Any] | None) -> dict[str, str]:
    """Return the attributes as a string-to-string map.

    ``None`` values are dropped rather than kept as ``""``: the service treats
    an absent attribute as "does not match", while an empty string can satisfy
    an ``eq ""`` rule, so dropping is the reading that cannot surprise anyone.

    :raises TypeError: a value that is not a string, naming the attribute and
        the type that arrived. Keys are visited in sorted order, so a call with
        several offending values always names the same one.
    """
    if not attributes:
        return {}

    validated: dict[str, str] = {}
    for name in sorted(attributes):
        value = attributes[name]
        if value is None:
            continue
        if not isinstance(value, str):
            raise TypeError(
                f"nexus: attribute {name!r} must be a str, got "
                f"{type(value).__name__} - targeting compares attributes as "
                "strings, so pass numbers and booleans in the exact string "
                "form the cohort rule is written against"
            )
        validated[name] = value
    return validated
