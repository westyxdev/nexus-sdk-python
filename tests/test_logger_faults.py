"""A throwing consumer logger must never fail an SDK operation."""

from __future__ import annotations

import pytest

from westyx_nexus import AsyncNexusClient, NexusClient, NexusConfig
from westyx_nexus.logger import NOOP_LOGGER, contained_logger


class _BoomLogger:
    def debug(self, message: str) -> None:
        raise RuntimeError("logger sink down (debug)")

    def info(self, message: str) -> None:
        raise RuntimeError("logger sink down (info)")

    def error(self, message: str, cause: BaseException | None = None) -> None:
        raise RuntimeError("logger sink down (error)")


def _config(base_url: str, **kw: object) -> NexusConfig:
    return NexusConfig(base_url=base_url, api_key="wxs_test", stream=False, **kw)


def test_contained_logger_swallows_every_method() -> None:
    log = contained_logger(_BoomLogger())
    log.debug("m")
    log.info("m")
    log.error("m")
    log.error("m", cause=RuntimeError("cause"))


def test_contained_logger_returns_noop_unchanged() -> None:
    assert contained_logger(NOOP_LOGGER) is NOOP_LOGGER


def test_contained_logger_forwards_to_inner() -> None:
    seen: list[str] = []

    class _Capture:
        def debug(self, message: str) -> None:
            seen.append(f"debug:{message}")

        def info(self, message: str) -> None:
            seen.append(f"info:{message}")

        def error(self, message: str, cause: BaseException | None = None) -> None:
            seen.append(f"error:{message}")

    log = contained_logger(_Capture())
    log.info("hello")
    assert seen == ["info:hello"]


def test_sync_create_survives_a_throwing_logger(mock_server: str) -> None:
    with NexusClient.create(_config(mock_server, logger=_BoomLogger())) as client:
        assert client.get_config("anything") is None


@pytest.mark.asyncio
async def test_async_create_survives_a_throwing_logger(mock_server: str) -> None:
    async with await AsyncNexusClient.create(_config(mock_server, logger=_BoomLogger())) as client:
        assert client.get_config("anything") is None
