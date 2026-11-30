"""A faulting observer must not break the SDK - and must not vanish silently.

The OpenTelemetry error-handling specification is the precedent for how an
SDK handles callbacks it did not write. It requires both halves:

    "API methods that accept external callbacks MUST handle all errors."
    "Whenever the library suppresses an error that would otherwise have been
     exposed to the user, the library SHOULD log the error using
     language-specific conventions."
"""

from __future__ import annotations

import pytest

from westyx_nexus.observer import _safe_call


class _RecordingLogger:
    def __init__(self) -> None:
        self.errors: list[tuple[str, BaseException | None]] = []

    def debug(self, message: str) -> None:
        return None

    def info(self, message: str) -> None:
        return None

    def error(self, message: str, cause: BaseException | None = None) -> None:
        self.errors.append((message, cause))


class _ExplodingObserver:
    def on_connected(self) -> None:
        raise RuntimeError("consumer callback is broken")


class _PartialObserver:
    """Implements one hook. The protocol is deliberately partial."""

    def __init__(self) -> None:
        self.connected = 0

    def on_connected(self) -> None:
        self.connected += 1


def test_observer_fault_is_absorbed() -> None:
    """A raising observer must not propagate into the SDK's stream loop."""
    _safe_call(_ExplodingObserver(), "on_connected", logger=_RecordingLogger())


def test_observer_fault_is_logged_with_the_cause() -> None:
    logger = _RecordingLogger()
    _safe_call(_ExplodingObserver(), "on_connected", logger=logger)

    assert len(logger.errors) == 1, "an absorbed observer fault must still be reported"
    message, cause = logger.errors[0]
    assert "on_connected" in message, "the message must name the failing hook"
    assert isinstance(cause, RuntimeError)
    assert str(cause) == "consumer callback is broken"


def test_missing_hook_is_not_an_error() -> None:
    """A partial observer is valid: absent hooks are skipped, not reported."""
    logger = _RecordingLogger()
    _safe_call(_PartialObserver(), "on_disconnected", None, logger=logger)
    assert logger.errors == []


def test_present_hook_is_called() -> None:
    observer = _PartialObserver()
    _safe_call(observer, "on_connected", logger=_RecordingLogger())
    assert observer.connected == 1


def test_no_logger_still_absorbs() -> None:
    """logger is optional - omitting it must not turn absorption into a crash."""
    _safe_call(_ExplodingObserver(), "on_connected")


def test_sdk_threads_the_logger_into_every_safe_call() -> None:
    """Every SDK call site must pass logger=, or the fault is silent again.

    Guards against a new _safe_call being added without the logger argument,
    which would silently reintroduce the swallow this test file exists for.
    """
    import inspect
    import re

    from westyx_nexus import async_client, client

    for module in (client, async_client):
        source = inspect.getsource(module)
        calls = re.findall(r"_safe_call\((?:[^()]|\([^()]*\))*\)", source)
        assert calls, f"expected _safe_call sites in {module.__name__}"
        for call in calls:
            assert "logger=" in call, f"{module.__name__}: missing logger= in {call}"


@pytest.mark.parametrize("hook", ["on_connected", "on_disconnected", "on_event"])
def test_every_hook_name_is_reported_by_name(hook: str) -> None:
    class _Exploding:
        def __getattr__(self, name: str):
            def _raise(*args: object) -> None:
                raise ValueError(name)

            return _raise

    logger = _RecordingLogger()
    _safe_call(_Exploding(), hook, logger=logger)
    assert hook in logger.errors[0][0]
