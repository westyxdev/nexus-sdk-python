"""Unit tests for the file-secret materialisation contract.

_write_secret_file must deliver the secret at 0600 whatever is already at the
target path, and the process-exit backstop must remove whatever a process
leaves behind without close(). The four planted shapes mirror the .NET SDK's
measurement: nothing, a 0644 file, a live symlink, and a dangling symlink -
the dangling one is the nastiest, because following it *creates* a file at a
path the attacker chose.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from westyx_nexus._snapshot import SecretEntry
from westyx_nexus.client import (
    _LIVE_MANAGERS,
    _cleanup_live_managers,
    _FileSecretManager,
    _write_secret_file,
)

_SECRET = "-----BEGIN " + "PRIVATE KEY-----\nMIIB\n-----END " + "PRIVATE KEY-----\n"


def _entry(value: str = _SECRET, type_: str = "file") -> SecretEntry:
    return SecretEntry(value=value, version=1, type=type_, source="service")


def _assert_secret_landed_0600(path: Path) -> None:
    assert path.read_text() == _SECRET
    assert not path.is_symlink()
    mode = os.stat(path).st_mode & 0o777
    assert mode == 0o600, f"expected 0600, got {mode:#o}"


def test_write_to_empty_path(tmp_path: Path) -> None:
    target = tmp_path / "secret"
    _write_secret_file(target, _SECRET)
    _assert_secret_landed_0600(target)


def test_planted_0644_file_does_not_keep_its_mode(tmp_path: Path) -> None:
    """A pre-existing world-readable file must not receive the secret."""
    target = tmp_path / "secret"
    target.write_text("planted")
    os.chmod(target, 0o644)
    _write_secret_file(target, _SECRET)
    _assert_secret_landed_0600(target)


def test_planted_live_symlink_is_not_followed(tmp_path: Path) -> None:
    """The secret must not be written into an attacker-owned file."""
    attacker_file = tmp_path / "attacker"
    attacker_file.write_text("attacker-owned")
    target = tmp_path / "secret"
    target.symlink_to(attacker_file)
    _write_secret_file(target, _SECRET)
    _assert_secret_landed_0600(target)
    assert attacker_file.read_text() == "attacker-owned"


def test_planted_dangling_symlink_is_not_followed(tmp_path: Path) -> None:
    """Following a dangling link would create a file at the attacker's path."""
    attacker_path = tmp_path / "attacker-chosen-location"
    target = tmp_path / "secret"
    target.symlink_to(attacker_path)
    _write_secret_file(target, _SECRET)
    _assert_secret_landed_0600(target)
    assert not attacker_path.exists()


def test_two_managers_same_secret_are_isolated() -> None:
    """Different paths, and one manager's cleanup leaves the other's file."""
    first = _FileSecretManager()
    second = _FileSecretManager()
    try:
        first.update({"KEY": _entry()})
        second.update({"KEY": _entry()})
        first_path, second_path = first.path_for("KEY"), second.path_for("KEY")
        assert first_path is not None
        assert second_path is not None
        assert first_path != second_path
        second.cleanup()
        assert Path(first_path).exists()
        assert not Path(second_path).exists()
    finally:
        first.cleanup()
        second.cleanup()


# ── Process-exit backstop ─────────────────────────────────────────────────────


def test_exit_hook_removes_still_registered_files() -> None:
    manager = _FileSecretManager()
    manager.update({"KEY": _entry()})
    path = manager.path_for("KEY")
    assert path is not None
    assert Path(path).exists()
    assert manager in _LIVE_MANAGERS

    _cleanup_live_managers()
    assert not Path(path).exists()
    assert not Path(path).parent.exists()
    assert manager not in _LIVE_MANAGERS


def test_cleanup_deregisters_so_hook_has_nothing_to_do() -> None:
    manager = _FileSecretManager()
    manager.update({"KEY": _entry()})
    manager.cleanup()
    assert manager not in _LIVE_MANAGERS
    _cleanup_live_managers()  # must not raise on the empty registry


def test_exit_hook_twice_is_a_noop() -> None:
    manager = _FileSecretManager()
    manager.update({"KEY": _entry()})
    _cleanup_live_managers()
    _cleanup_live_managers()  # second run finds nothing registered
    assert manager.path_for("KEY") is None


def test_text_only_manager_registers_nothing() -> None:
    manager = _FileSecretManager()
    manager.update({"KEY": _entry(type_="text")})
    assert manager not in _LIVE_MANAGERS
    assert manager._dir is None


def test_failed_write_leaves_manager_retryable(monkeypatch: pytest.MonkeyPatch) -> None:
    """An OSError mid-write must drop tracking so a later sync retries."""
    manager = _FileSecretManager()
    try:
        def _boom(path: Path, value: str) -> None:
            raise OSError("disk full")

        monkeypatch.setattr("westyx_nexus.client._write_secret_file", _boom)
        manager.update({"KEY": _entry()})
        assert manager.path_for("KEY") is None

        monkeypatch.undo()
        manager.update({"KEY": _entry()})
        path = manager.path_for("KEY")
        assert path is not None
        assert Path(path).read_text() == _SECRET
    finally:
        manager.cleanup()
