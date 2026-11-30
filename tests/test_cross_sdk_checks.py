"""Cross-SDK anomaly checks from the audit playbook, answered by measurement."""

from __future__ import annotations

from _scripted_server import Reply, scripted_server

from westyx_nexus import NexusClient, NexusConfig


def test_a_multibyte_character_split_across_chunks_survives_a_sync_body() -> None:
    import json

    secret = "árvíztűrő tükörfúrógép"
    entry = {"value": secret, "version": 1, "type": "text", "source": "s"}
    body = json.dumps(
        {"key_type": "sk", "service_kind": "backend", "secrets": {"S": entry}}, ensure_ascii=False
    ).encode()
    split = body.index("ű".encode()) + 1  # inside the two-byte sequence
    with scripted_server() as srv:
        srv.reply("/v1/sync", Reply(200, chunks=[body[:split], body[split:]], pause=0.05))
        with NexusClient.create(NexusConfig(base_url=srv.url, api_key="wxs_k", stream=False)) as client:
            assert client.get_secret("S") == secret


def test_values_keep_their_identity_through_every_read_path() -> None:
    configs = {
        "big": {"value": 9007199254740993, "source": "s"},
        "nested": {"value": {"big": 9007199254740993, "none": None, "empty": "", "no": False}, "source": "s"},
        "null": {"value": None, "source": "s"},
        "empty": {"value": "", "source": "s"},
        "no": {"value": False, "source": "s"},
    }
    with scripted_server() as srv:
        srv.reply("/v1/sync", Reply(200, {"key_type": "sk", "service_kind": "backend", "configs": configs}))
        with NexusClient.create(NexusConfig(base_url=srv.url, api_key="wxs_k", stream=False)) as client:
            everything = client.get_all_configs()
            for key, entry in configs.items():
                assert client.get_config(key, "absent") == entry["value"]
                assert everything[key] == entry["value"]
                assert type(client.get_config(key, "absent")) is type(entry["value"])
