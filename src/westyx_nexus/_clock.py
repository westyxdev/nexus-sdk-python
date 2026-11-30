"""The only place the SDK reads time, so tests can drive it.

Deadlines, TTLs and holds use :func:`monotonic`; :func:`wall` is for values the
public API reports as Unix timestamps.
"""

from __future__ import annotations

import time


def monotonic() -> float:
    return time.monotonic()


def wall() -> float:
    return time.time()
