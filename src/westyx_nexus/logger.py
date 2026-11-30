"""Logger SPI for SDK diagnostic output.

By default every record goes to Python's :mod:`logging` under the
``westyx_nexus`` logger, which carries only a ``NullHandler``: silent until the
application configures logging, as the Logging HOWTO asks of a library.

Provide a custom :class:`NexusLogger` to pipe SDK output anywhere else
(structured logging, OpenTelemetry, etc.).
"""

from __future__ import annotations

import contextlib
import logging
import os
import sys
from collections.abc import Iterable
from typing import Protocol

LOGGER_NAME = "westyx_nexus"

logging.getLogger(LOGGER_NAME).addHandler(logging.NullHandler())


class NexusLogger(Protocol):
    """Structural interface for SDK-facing loggers.

    Any object with these methods can be passed as ``logger=`` to
    :class:`~westyx_nexus.NexusConfig`. A logger without ``warning`` still works:
    its warnings go to ``info``.
    """

    def debug(self, message: str) -> None: ...
    def info(self, message: str) -> None: ...
    def warning(self, message: str) -> None: ...
    def error(self, message: str, cause: BaseException | None = None) -> None: ...


class StdlibNexusLogger:
    """Adapter that forwards SDK log calls to the stdlib ``logging`` module."""

    def __init__(self, name: str = LOGGER_NAME) -> None:
        self._log = logging.getLogger(name)

    def debug(self, message: str) -> None:
        self._log.debug(message)

    def info(self, message: str) -> None:
        self._log.info(message)

    def warning(self, message: str) -> None:
        self._log.warning(message)

    def error(self, message: str, cause: BaseException | None = None) -> None:
        if cause is not None:
            self._log.error("%s: %s", message, cause, exc_info=cause)
        else:
            self._log.error(message)


class _NoopLogger:
    """No-op logger used when ``NexusConfig.logger`` is ``None``."""

    def debug(self, message: str) -> None: ...

    def info(self, message: str) -> None: ...

    def warning(self, message: str) -> None: ...

    def error(self, message: str, cause: BaseException | None = None) -> None: ...


NOOP_LOGGER: NexusLogger = _NoopLogger()


class _ContainedLogger:
    """Wraps a logger so a raising method cannot fail the SDK operation that logged."""

    def __init__(self, inner: NexusLogger) -> None:
        self._inner = inner

    def debug(self, message: str) -> None:
        with contextlib.suppress(Exception):
            self._inner.debug(message)

    def info(self, message: str) -> None:
        with contextlib.suppress(Exception):
            self._inner.info(message)

    def warning(self, message: str) -> None:
        with contextlib.suppress(Exception):
            # A custom logger written against the three-method protocol has no warning().
            getattr(self._inner, "warning", self._inner.info)(message)

    def error(self, message: str, cause: BaseException | None = None) -> None:
        with contextlib.suppress(Exception):
            self._inner.error(message, cause)


def contained_logger(inner: NexusLogger) -> NexusLogger:
    """Return a logger whose methods swallow their own exceptions."""
    if isinstance(inner, (_NoopLogger, _ContainedLogger)):
        return inner
    return _ContainedLogger(inner)


_MAX_LOGGED_FIELD = 512


def clean(text: object, limit: int | None = _MAX_LOGGED_FIELD) -> str:
    """A server-supplied value made safe for one log line: control characters become spaces, capped."""
    raw = str(text) if limit is None else str(text)[:limit]
    return "".join(" " if ord(ch) < 0x20 or 0x7F <= ord(ch) < 0xA0 else ch for ch in raw)


LOG_STARTUP_ENV = "WESTYX_NEXUS_LOG_STARTUP"
"""Set to ``1`` on a client created without ``logger``, writes the startup summary to stderr."""

STARTUP_NAMES_LIMIT = 50


def startup_names(keys: Iterable[str]) -> list[str]:
    """Sorted, capped at :data:`STARTUP_NAMES_LIMIT` with a ``+N more`` entry."""
    names = sorted(keys)
    if len(names) <= STARTUP_NAMES_LIMIT:
        return names
    return [*names[:STARTUP_NAMES_LIMIT], f"+{len(names) - STARTUP_NAMES_LIMIT} more"]


def startup_summary(configs: Iterable[str], secrets: Iterable[str], flags: Iterable[str]) -> str:
    """The startup record: names only, never a value, always one line."""

    def listed(keys: Iterable[str]) -> str:
        return clean(", ".join(startup_names(keys)), limit=None)

    return (
        f"nexus: client loaded configs=[{listed(configs)}] "
        f"secrets=[{listed(secrets)}] flags=[{listed(flags)}]"
    )


def report_startup(logger: NexusLogger, summary: str, *, logger_supplied: bool) -> None:
    """Log the summary; without a supplied logger, ``WESTYX_NEXUS_LOG_STARTUP=1`` also prints it."""
    logger.info(summary)
    if not logger_supplied and os.environ.get(LOG_STARTUP_ENV) == "1":
        print(summary.replace("nexus:", "westyx-nexus:", 1), file=sys.stderr, flush=True)
