"""Shipped code must not rely on ``assert`` for invariants.

``python -O`` strips every assert statement. Code that guards a precondition
with one therefore behaves differently in an optimised deployment - the guard
simply is not there, and the failure resurfaces later as something opaque.

Both clients used ``assert self._wif_source is not None`` in
``_refresh_session_locked``. Under -O that vanished and the code reached the
exchange resolver with ``None``, raising a bare TypeError from deep inside the
call instead of naming the actual misuse.
"""

from __future__ import annotations

import ast
import pathlib

import pytest

from westyx_nexus import NexusClient, NexusConfig
from westyx_nexus.errors import NexusWIFTokenExchangeFailedError

_PACKAGE = pathlib.Path(__file__).resolve().parent.parent / "src" / "westyx_nexus"


def _assert_statements(path: pathlib.Path) -> list[int]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    return [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert)]


@pytest.mark.parametrize("module", sorted(_PACKAGE.glob("*.py")), ids=lambda p: p.name)
def test_no_assert_statements_in_shipped_code(module: pathlib.Path) -> None:
    """No module in the installed package may use assert for an invariant."""
    lines = _assert_statements(module)
    assert not lines, (
        f"{module.name} uses assert at line(s) {lines}; python -O strips these. "
        "Raise a NexusError subclass instead."
    )


def test_session_refresh_without_wif_raises_a_named_error(mock_server: str) -> None:
    """The replaced guard must produce an error that says what is wrong."""
    with NexusClient.create(
        NexusConfig(base_url=mock_server, api_key="wxs_test", stream=False)
    ) as client:
        assert client._credential is None  # test-side assert is fine
        with pytest.raises(NexusWIFTokenExchangeFailedError, match="WIFConfig"):
            client._refresh_session()
