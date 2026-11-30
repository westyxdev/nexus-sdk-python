"""A fake clock for the SDK's single time seam (``westyx_nexus._clock``)."""

from __future__ import annotations

import pytest

from westyx_nexus import _clock


class FakeClock:
    """Monotonic and wall time that move only when a test says so."""

    def __init__(self, monotonic: float = 10_000.0, wall: float = 1_800_000_000.0) -> None:
        self.mono = monotonic
        self.wall_now = wall

    def monotonic(self) -> float:
        return self.mono

    def wall(self) -> float:
        return self.wall_now

    def advance(self, seconds: float) -> None:
        self.mono += seconds
        self.wall_now += seconds

    def install(self, monkeypatch: pytest.MonkeyPatch) -> FakeClock:
        monkeypatch.setattr(_clock, "monotonic", self.monotonic)
        monkeypatch.setattr(_clock, "wall", self.wall)
        return self


def wait_background(client: object, timeout: float = 5.0) -> None:
    """Join every background worker the sync client is tracking."""
    for worker in list(getattr(client, "_workers", ())):
        worker.join(timeout)
