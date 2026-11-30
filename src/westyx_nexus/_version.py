"""The installed distribution's version, the single source for ``__version__`` and ``X-Nexus-SDK``."""

from __future__ import annotations

from importlib import metadata

try:
    VERSION = metadata.version("westyx-nexus-sdk")
except metadata.PackageNotFoundError:
    VERSION = "0.0.0"

SDK_HEADER = "X-Nexus-SDK"
SDK_HEADER_VALUE = f"python/{VERSION}"
