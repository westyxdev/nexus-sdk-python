"""What the client reports: sync omissions, the startup summary, its default logger."""

from __future__ import annotations

import threading
import time
from typing import Any

import pytest
from _scripted_server import SYNC_BODY, Reply, scripted_server

from westyx_nexus import AsyncNexusClient, NexusClient, NexusConfig, SyncError
from westyx_nexus.logger import LOG_STARTUP_ENV, STARTUP_NAMES_LIMIT, startup_names, startup_summary

ERRORS = [
    {"code": "secret_not_set", "resource_type": "secret", "key": "API_TOKEN", "detail": "no value yet"},
    {"code": "config_unresolved_secret", "resource_type": "config", "key": "db.url",
     "secret": "API_TOKEN", "detail": "references an unset secret"},
    {"code": "", "resource_type": "secret", "key": "dropped"},
    "not an object",
]


class Capture:
    def __init__(self) -> None:
        self.lines: list[tuple[str, str]] = []

    def debug(self, message: str) -> None:
        self.lines.append(("debug", message))

    def info(self, message: str) -> None:
        self.lines.append(("info", message))

    def warning(self, message: str) -> None:
        self.lines.append(("warning", message))

    def error(self, message: str, cause: BaseException | None = None) -> None:
        self.lines.append(("error", message))


def _body(**extra: Any) -> dict[str, Any]:
    return {**SYNC_BODY, **extra}


class TestSyncErrors:
    def test_well_formed_entries_are_listed_and_each_warned_once(self) -> None:
        log = Capture()
        with scripted_server() as srv:
            srv.reply("/v1/sync", Reply(200, _body(errors=ERRORS)))
            with NexusClient.create(NexusConfig(base_url=srv.url, api_key="wxs_t", stream=False, logger=log)) as c:
                c.sync()
                assert c.sync_errors == (
                    SyncError("secret_not_set", "secret", "API_TOKEN", None, "no value yet"),
                    SyncError("config_unresolved_secret", "config", "db.url", "API_TOKEN",
                              "references an unset secret"),
                )
                warnings = [m for level, m in log.lines if level == "warning"]
                assert len(warnings) == 2
                srv.reply("/v1/sync", Reply(200, _body()))
                c.sync()
                assert c.sync_errors == ()

    def test_the_warnings_can_be_turned_off(self) -> None:
        log = Capture()
        with scripted_server() as srv:
            srv.reply("/v1/sync", Reply(200, _body(errors=ERRORS)))
            with NexusClient.create(NexusConfig(
                base_url=srv.url, api_key="wxs_t", stream=False, logger=log, log_sync_errors=False,
            )) as c:
                assert len(c.sync_errors) == 2
                assert not [m for level, m in log.lines if level == "warning"]

    def test_log_sync_errors_must_be_a_bool(self) -> None:
        config = NexusConfig(base_url="https://x.westyx.dev", api_key="wxs_t",
                             log_sync_errors="no")  # type: ignore[arg-type]
        with pytest.raises(ValueError, match="log_sync_errors"):
            NexusClient.create(config)

    async def test_the_async_client_lists_them_too(self) -> None:
        with scripted_server() as srv:
            srv.reply("/v1/sync", Reply(200, _body(errors=ERRORS)))
            client = await AsyncNexusClient.create(
                NexusConfig(base_url=srv.url, api_key="wxs_t", stream=False, logger=Capture())
            )
            try:
                assert [e.key for e in client.sync_errors] == ["API_TOKEN", "db.url"]
            finally:
                await client.close()


class TestStartupSummary:
    def test_names_what_the_first_sync_delivered_never_a_value(self) -> None:
        log = Capture()
        with scripted_server() as srv, NexusClient.create(
            NexusConfig(base_url=srv.url, api_key="wxs_t", stream=False, logger=log)
        ):
            pass
        # Exact equality with a names-only line is itself the differential check: no value can be in it.
        expected = "nexus: client loaded configs=[greeting] secrets=[DB_PASSWORD] flags=[new.checkout]"
        assert ("info", expected) in log.lines

    def test_the_variable_prints_it_when_no_logger_is_given(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        monkeypatch.setenv(LOG_STARTUP_ENV, "1")
        with scripted_server() as srv, NexusClient.create(NexusConfig(base_url=srv.url, api_key="wxs_t", stream=False)):
            pass
        assert capsys.readouterr().err == (
            "westyx-nexus: client loaded configs=[greeting] secrets=[DB_PASSWORD] flags=[new.checkout]\n"
        )

    def test_silent_without_the_variable_or_with_a_logger(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        with scripted_server() as srv:
            with NexusClient.create(NexusConfig(base_url=srv.url, api_key="wxs_t", stream=False)):
                pass
            monkeypatch.setenv(LOG_STARTUP_ENV, "1")
            with NexusClient.create(NexusConfig(base_url=srv.url, api_key="wxs_t", stream=False, logger=Capture())):
                pass
        assert "client loaded" not in capsys.readouterr().err

    async def test_the_async_client_reports_it(self) -> None:
        log = Capture()
        with scripted_server() as srv:
            client = await AsyncNexusClient.create(
                NexusConfig(base_url=srv.url, api_key="wxs_t", stream=False, logger=log)
            )
            await client.close()
        assert any(m.startswith("nexus: client loaded") for _, m in log.lines)

    def test_a_long_list_is_capped_and_a_key_cannot_break_the_line(self) -> None:
        names = startup_names(f"k{i:03d}" for i in reversed(range(STARTUP_NAMES_LIMIT + 3)))
        assert names[0] == "k000"
        assert names[-1] == "+3 more"
        assert "\n" not in startup_summary(["a\nforged"], [], [])


def test_the_default_logger_is_the_stdlib_westyx_nexus_logger(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level("INFO", logger="westyx_nexus")
    with scripted_server() as srv, NexusClient.create(NexusConfig(base_url=srv.url, api_key="wxs_t", stream=False)):
        pass
    assert any(r.name == "westyx_nexus" and "client loaded" in r.getMessage() for r in caplog.records)


def test_a_logger_without_warning_still_receives_warnings() -> None:
    lines: list[str] = []

    class ThreeMethods:
        def debug(self, message: str) -> None: ...

        def info(self, message: str) -> None:
            lines.append(message)

        def error(self, message: str, cause: BaseException | None = None) -> None: ...

    with scripted_server() as srv:
        srv.reply("/v1/sync", Reply(200, _body(errors=ERRORS[:1])))
        with NexusClient.create(NexusConfig(base_url=srv.url, api_key="wxs_t", stream=False, logger=ThreeMethods())):  # type: ignore[arg-type]
            pass
    assert any("did not deliver" in line for line in lines)


def test_concurrent_syncs_apply_one_at_a_time() -> None:
    """An older response, answered slowly, must not replace a newer one."""
    calls = {"n": 0}
    lock = threading.Lock()

    def reply(_method: str, _headers: dict[str, str]) -> Reply:
        with lock:
            calls["n"] += 1
            n = calls["n"]
        if n == 1:  # the first concurrent call: old, and slow
            time.sleep(0.4)
            return Reply(200, _body(configs={"v": {"value": "old", "source": "s"}}))
        return Reply(200, _body(configs={"v": {"value": f"new-{n}", "source": "s"}}))

    with (
        scripted_server() as srv,
        NexusClient.create(NexusConfig(base_url=srv.url, api_key="wxs_t", stream=False)) as client,
    ):
        srv.reply("/v1/sync", reply)
        first = threading.Thread(target=client.sync)
        first.start()
        time.sleep(0.1)
        client.sync()
        first.join()
        assert client.get_config("v") == "new-2"
