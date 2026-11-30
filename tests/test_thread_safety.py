"""The sync client is safe to read from many threads while it re-syncs.

Readers take a lock-free atomic reference read of the immutable snapshot; a
sync() swaps that reference under a lock. A reader must never see a torn state
- a missing key, a None value, or an exception - while swaps happen underneath.
"""

from __future__ import annotations

import threading
import time

from westyx_nexus import NexusClient, NexusConfig


def test_concurrent_reads_during_repeated_sync(mock_server: str) -> None:
    errors: list[BaseException] = []
    stop = threading.Event()

    with NexusClient.create(
        NexusConfig(base_url=mock_server, api_key="wxs_test", stream=False)
    ) as client:

        def reader() -> None:
            try:
                while not stop.is_set():
                    config = client.get_config("database.url")
                    flag = client.get_flag("new.checkout")
                    secret = client.get_secret("DB_PASSWORD")
                    all_configs = set(client.get_all_configs())
                    if (
                        config != "postgres://localhost"
                        or flag is not True
                        or secret != "super-secret"
                        or not all_configs >= {"database.url", "max.items"}
                    ):
                        raise RuntimeError(
                            f"torn read: config={config!r} flag={flag!r} "
                            f"secret={secret!r} configs={sorted(all_configs)!r}"
                        )
                    time.sleep(0.0005)  # yield so the syncing thread is not starved
            except BaseException as ex:  # noqa: BLE001 -- surface any torn read to the assertion below
                errors.append(ex)

        readers = [threading.Thread(target=reader) for _ in range(4)]
        for t in readers:
            t.start()
        # Swap the snapshot under the readers many times.
        for _ in range(40):
            client.sync()
        stop.set()
        for t in readers:
            t.join(timeout=5.0)

    assert not errors, f"a concurrent read observed a torn state: {errors[0]!r}"
