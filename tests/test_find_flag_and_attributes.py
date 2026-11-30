"""`find_flag` and the attribute contract of `evaluate_ab`, on both clients.

`get_flag` collapses "the flag does not exist" and "it exists and is off" into
one boolean. An OpenFeature provider has to tell them apart - it must answer
FLAG_NOT_FOUND rather than resolve the caller's default and report success - so
both clients expose `find_flag`, and `get_flag` is expressed in terms of it.
"""

from __future__ import annotations

import pytest

from westyx_nexus import AsyncNexusClient, NexusClient, NexusConfig


def _config(base_url: str, api_key: str = "wxs_test", **kw) -> NexusConfig:
    return NexusConfig(base_url=base_url, api_key=api_key, stream=False, **kw)


# ── find_flag ────────────────────────────────────────────────────────────────


def test_find_flag_distinguishes_absent_from_off(mock_server: str, mock_state) -> None:
    mock_state.body_override = {
        "synced_at": "2026-01-01T00:00:00Z",
        "key_type": "sk",
        "service_kind": "backend",
        "flags": {
            "on": {"is_active": True, "source": "service"},
            "off": {"is_active": False, "source": "service"},
        },
    }
    with NexusClient.create(_config(mock_server)) as client:
        assert client.find_flag("on") is True
        assert client.find_flag("off") is False
        assert client.find_flag("absent") is None

        # get_flag cannot express the difference, which is why find_flag exists:
        # both of these are false.
        assert client.get_flag("off") is False
        assert client.get_flag("absent") is False


def test_get_flag_still_honours_its_default(mock_server: str, mock_state) -> None:
    mock_state.body_override = {
        "synced_at": "2026-01-01T00:00:00Z",
        "key_type": "sk",
        "service_kind": "backend",
        "flags": {"off": {"is_active": False, "source": "service"}},
    }
    with NexusClient.create(_config(mock_server)) as client:
        # A present flag wins over the default; an absent one does not.
        assert client.get_flag("off", True) is False
        assert client.get_flag("absent", True) is True


@pytest.mark.asyncio
async def test_async_find_flag_matches_the_sync_client(mock_server: str, mock_state) -> None:
    mock_state.body_override = {
        "synced_at": "2026-01-01T00:00:00Z",
        "key_type": "sk",
        "service_kind": "backend",
        "flags": {"on": {"is_active": True, "source": "service"}},
    }
    async with await AsyncNexusClient.create(_config(mock_server)) as client:
        assert client.find_flag("on") is True
        assert client.find_flag("absent") is None


# ── evaluate_ab attribute values ─────────────────────────────────────────────


@pytest.mark.parametrize(
    ("value", "type_name"),
    [(30, "int"), (True, "bool"), (1.5, "float"), (["a"], "list"), ({"a": 1}, "dict")],
)
def test_evaluate_ab_refuses_a_non_string_attribute(
    mock_server: str, mock_state, value, type_name
) -> None:
    with NexusClient.create(_config(mock_server)) as client, pytest.raises(TypeError) as excinfo:
        client.evaluate_ab(keys=["x"], user_id="u", attributes={"age": value})

    message = str(excinfo.value)
    # The attribute and the type it received are the whole point of the message.
    assert "'age'" in message
    assert type_name in message
    # Refused before the request: relaying a 400 would be slower and vaguer.
    assert mock_state.evaluate_ab_calls == 0


def test_evaluate_ab_names_the_same_attribute_every_time(mock_server: str) -> None:
    # Dict order is insertion order in Python, but a caller building attributes
    # from a set or a comprehension has no order to rely on - so the check is
    # sorted, and the message is stable.
    with NexusClient.create(_config(mock_server)) as client:
        messages = set()
        for _ in range(5):
            with pytest.raises(TypeError) as excinfo:
                client.evaluate_ab(
                    keys=["x"],
                    user_id="u",
                    attributes={"zebra": 1, "age": 2, "middle": 3},
                )
            messages.add(str(excinfo.value))
    assert len(messages) == 1
    assert "'age'" in messages.pop()


def test_evaluate_ab_drops_a_none_attribute(mock_server: str, mock_state) -> None:
    mock_state.evaluate_ab_body = {"results": {"x": True}}
    with NexusClient.create(_config(mock_server)) as client:
        client.evaluate_ab(
            keys=["x"], user_id="u", attributes={"plan": "pro", "region": None}
        )
    # Kept as "" it could satisfy an `eq ""` cohort rule; absent, it follows the
    # documented "a missing attribute does not match" path.
    assert mock_state.last_evaluate_ab_request["attributes"] == {"plan": "pro"}


def test_evaluate_ab_accepts_no_attributes(mock_server: str, mock_state) -> None:
    mock_state.evaluate_ab_body = {"results": {"x": False}}
    with NexusClient.create(_config(mock_server)) as client:
        client.evaluate_ab(keys=["x"], user_id="u", attributes={})
    assert mock_state.last_evaluate_ab_request["attributes"] == {}


@pytest.mark.asyncio
async def test_async_evaluate_ab_refuses_a_non_string_attribute(
    mock_server: str, mock_state
) -> None:
    async with await AsyncNexusClient.create(_config(mock_server)) as client:
        with pytest.raises(TypeError):
            await client.evaluate_ab(keys=["x"], user_id="u", attributes={"age": 30})
    assert mock_state.evaluate_ab_calls == 0
