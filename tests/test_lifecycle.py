"""Client lifecycle and file secrets (#184), a removed secret directory (#321)."""

from __future__ import annotations

import asyncio
import errno
import gc
import os
import stat
import threading
import warnings
from collections.abc import Iterator
from pathlib import Path

import pytest
from _clock import FakeClock
from _scripted_server import Reply, Scripted, scripted_server

from westyx_nexus import AsyncNexusClient, NexusClient, NexusClosedError, NexusConfig
from westyx_nexus import client as client_module
from westyx_nexus._snapshot import SecretEntry

posix_only = pytest.mark.skipif(os.name == "nt", reason="POSIX file semantics")


def _body(value: str) -> dict[str, object]:
    return {
        "key_type": "sk",
        "service_kind": "backend",
        "secrets": {"TLS": {"value": value, "version": 1, "type": "file", "source": "s"}},
    }


@pytest.fixture
def srv() -> Iterator[Scripted]:
    with scripted_server() as s:
        s.reply("/v1/sync", Reply(200, _body("cert-one")))
        yield s


def _client(srv: Scripted, **kw: object) -> NexusClient:
    cfg: dict[str, object] = {"base_url": srv.url, "api_key": "wxs_k", "stream": False, "ttl_seconds": 10}
    cfg.update(kw)
    return NexusClient.create(NexusConfig(**cfg))  # type: ignore[arg-type]


def _live_streams() -> set[threading.Thread]:
    """Stream threads alive now - compared before and after, so other tests' threads never count."""
    return {t for t in threading.enumerate() if t.name == "westyx-nexus-sse" and t.is_alive()}


# ── close() ──────────────────────────────────────────────────────────────────


def test_a_sync_that_finishes_after_close_writes_no_secret(srv: Scripted, monkeypatch: pytest.MonkeyPatch) -> None:
    clock = FakeClock().install(monkeypatch)
    monkeypatch.setattr(client_module, "_CLOSE_JOIN_S", 0.05)
    client = _client(srv)
    first = Path(client.get_secret_file_path("TLS") or "")
    directory = first.parent
    gate, started = threading.Event(), threading.Event()

    def slow(_m: str, _h: dict[str, str]) -> Reply:
        started.set()
        gate.wait(5)
        return Reply(200, _body("cert-two"))

    srv.reply("/v1/sync", slow)
    clock.advance(11)
    client.get_config("anything")  # starts a background sync that blocks in the server
    assert started.wait(5)
    workers = list(client._workers)
    client.close()
    gate.set()
    for worker in workers:
        worker.join(5)
    assert not directory.exists(), "no secret directory may be re-created after close()"


def test_calls_after_close_are_refused(srv: Scripted) -> None:
    client = _client(srv)
    client.close()
    client.close()  # idempotent
    for call in (client.sync, client.connect_stream, lambda: client.evaluate_ab(["a"], "u", {})):
        with pytest.raises(NexusClosedError):
            call()
    assert client.get_config("anything", "cached") == "cached"


def test_close_from_inside_a_stream_callback_does_not_hang(srv: Scripted) -> None:
    done = threading.Event()
    holder: list[NexusClient] = []

    class Obs:
        def on_fallback(self, _reason: str) -> None:
            if holder:
                holder[0].close()
                done.set()

    srv.reply("/v1/stream", Reply(423, {"error": "service_locked"}))
    holder.append(_client(srv, stream_observer=Obs()))
    holder[0].connect_stream()  # only once the observer can reach the client
    assert done.wait(10)


def test_concurrent_connect_stream_starts_one_stream(srv: Scripted) -> None:
    client = _client(srv)
    try:
        barrier = threading.Barrier(8)

        def connect() -> None:
            barrier.wait()
            client.connect_stream()

        before = _live_streams()
        threads = [threading.Thread(target=connect) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert len(_live_streams() - before) == 1
    finally:
        client.close()


def test_an_orphaned_stream_thread_cannot_mark_the_new_stream_active(srv: Scripted) -> None:
    client = _client(srv)
    try:
        before = _live_streams()
        client.connect_stream()
        old_thread = client._stream_thread
        old = client._stream_generation
        client.disconnect_stream()
        client.connect_stream()
        assert client._stream_generation > old
        assert old_thread is not None
        old_thread.join(5)
        assert not old_thread.is_alive(), "the previous generation's thread exited"
        assert _live_streams() - before == {client._stream_thread}
    finally:
        client.close()


# ── Async tasks ──────────────────────────────────────────────────────────────


async def test_a_background_task_survives_garbage_collection_and_close_awaits_it(srv: Scripted) -> None:
    from dataclasses import replace

    gate = threading.Event()

    def slow(_m: str, _h: dict[str, str]) -> Reply:
        gate.wait(5)
        return Reply(200, _body("x"))

    client = await AsyncNexusClient.create(NexusConfig(base_url=srv.url, api_key="wxs_k", stream=False, ttl_seconds=10))
    srv.reply("/v1/sync", slow)
    client._snapshot = replace(client._snapshot, synced_monotonic=0.0)  # past its TTL
    client.get_config("k")
    assert client._tasks, "the background task is strongly referenced"
    gc.collect()
    assert client._tasks
    gate.set()
    await client.close()
    assert not client._tasks


# ── File secrets ─────────────────────────────────────────────────────────────


def test_an_update_after_cleanup_writes_nothing(tmp_path: Path) -> None:
    manager = client_module._FileSecretManager()
    manager.cleanup()
    manager.update({"TLS": SecretEntry(value="v", version=1, type="file", source="s")})
    assert manager.path_for("TLS") is None


def test_a_failed_rotation_keeps_the_previous_file(monkeypatch: pytest.MonkeyPatch) -> None:
    manager = client_module._FileSecretManager()
    try:
        manager.update({"TLS": SecretEntry(value="one", version=1, type="file", source="s")})
        before = Path(manager.path_for("TLS") or "")

        def full(fd: int) -> None:
            raise OSError(errno.ENOSPC, "No space left on device")

        monkeypatch.setattr(os, "fsync", full)  # a full disk surfaces when the data is flushed
        manager.update({"TLS": SecretEntry(value="two", version=2, type="file", source="s")})
        monkeypatch.undo()
        assert manager.path_for("TLS") == str(before)
        assert before.read_text() == "one"
        assert sorted(p.name for p in before.parent.iterdir()) == [before.name], "no staged file left behind"
    finally:
        manager.cleanup()


def test_rotation_keeps_exactly_one_file() -> None:
    manager = client_module._FileSecretManager()
    try:
        for value in ("one", "two", "three"):
            manager.update({"TLS": SecretEntry(value=value, version=1, type="file", source="s")})
        path = Path(manager.path_for("TLS") or "")
        assert [p.name for p in path.parent.iterdir()] == [path.name]
        assert path.read_text() == "three"
    finally:
        manager.cleanup()


@posix_only
def test_a_removed_secret_directory_is_recreated(srv: Scripted) -> None:
    client = _client(srv)
    try:
        first = Path(client.get_secret_file_path("TLS") or "")
        for leftover in first.parent.iterdir():
            leftover.unlink()
        first.parent.rmdir()
        client.sync()  # the same value: the unchanged-digest path must notice the file is gone
        again = Path(client.get_secret_file_path("TLS") or "")
        assert again.read_text() == "cert-one"
        assert stat.S_IMODE(again.stat().st_mode) == 0o600
        assert stat.S_IMODE(again.parent.stat().st_mode) == 0o700
    finally:
        client.close()


def test_file_secrets_are_written_before_the_snapshot_is_published(
    srv: Scripted, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = _client(srv)
    try:
        published: list[bool] = []
        real_update = client._file_secrets.update

        def update(secrets):  # type: ignore[no-untyped-def]
            published.append(client._snapshot.secrets["TLS"].value == "cert-two")
            real_update(secrets)

        monkeypatch.setattr(client._file_secrets, "update", update)
        srv.reply("/v1/sync", Reply(200, _body("cert-two")))
        client.sync()
        assert published == [False]
    finally:
        client.close()


# ── fork() ───────────────────────────────────────────────────────────────────


@posix_only
@pytest.mark.skipif(not hasattr(os, "fork"), reason="needs fork()")
def test_a_forked_child_never_removes_the_parents_secret_files(srv: Scripted) -> None:
    client = _client(srv)
    try:
        path = Path(client.get_secret_file_path("TLS") or "")
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)  # fork() with threads alive
            pid = os.fork()
        if pid == 0:  # pragma: no cover - the child
            code = 0
            try:
                client_module._cleanup_live_managers()
                client.close()
                if not path.exists():
                    code = 3
            except BaseException:  # noqa: BLE001
                code = 4
            os._exit(code)
        _, status = os.waitpid(pid, 0)
        assert os.waitstatus_to_exitcode(status) == 0
        assert path.exists(), "the parent's secret file survived the child"
        client.sync()
    finally:
        client.close()


async def test_an_async_client_inherited_across_fork_is_closed() -> None:
    client = AsyncNexusClient.__new__(AsyncNexusClient)
    client._closed = False
    client._file_secrets = client_module._FileSecretManager()
    client._after_fork_in_child()
    assert client._closed
    await asyncio.sleep(0)


@posix_only
@pytest.mark.parametrize("substitute", ["symlink", "directory"])
def test_a_substituted_secret_directory_is_never_written_into(tmp_path: Path, substitute: str) -> None:
    manager = client_module._FileSecretManager()
    try:
        manager.update({"TLS": SecretEntry(value="one", version=1, type="file", source="s")})
        own = Path(manager.path_for("TLS") or "").parent
        for leftover in own.iterdir():
            leftover.unlink()
        own.rmdir()
        # Someone else takes the name: a symlink to their directory, or a directory of their own.
        theirs = tmp_path / "attacker"
        theirs.mkdir(mode=0o777)
        if substitute == "symlink":
            own.symlink_to(theirs)
        else:
            own.mkdir(mode=0o777)
            os.chmod(own, 0o777)  # noqa: S103 - simulates a directory another user planted
        manager.update({"TLS": SecretEntry(value="two", version=2, type="file", source="s")})
        written = Path(manager.path_for("TLS") or "")
        assert written.parent != own
        assert list(theirs.iterdir()) == []
        if substitute == "directory":
            assert list(own.iterdir()) == []
        assert written.read_text() == "two"
    finally:
        manager.cleanup()
        if own.is_symlink():
            own.unlink()
        elif own.is_dir():
            own.rmdir()


def test_close_on_a_live_stream_reports_a_clean_disconnect() -> None:
    attempts: list[int] = []
    causes: list[object] = []
    connected = threading.Event()

    class Obs:
        def on_connected(self) -> None:
            connected.set()

        def on_reconnect_attempt(self, attempt: int) -> None:
            attempts.append(attempt)

        def on_disconnected(self, cause: object) -> None:
            causes.append(cause)

    with scripted_server() as srv:
        stop = threading.Event()
        srv.reply(
            "/v1/stream",
            Reply(200, chunks=[b": ping\n\n"], pause=0.02, until=stop, headers={"Content-Type": "text/event-stream"}),
        )
        for _ in range(5):
            attempts.clear()
            causes.clear()
            connected.clear()
            client = NexusClient.create(
                NexusConfig(base_url=srv.url, api_key="wxs_k", stream=True, stream_observer=Obs())
            )
            assert connected.wait(5)
            client.close()
            assert attempts == [], "closing is not a transport failure"
            assert causes == [None]
        stop.set()
