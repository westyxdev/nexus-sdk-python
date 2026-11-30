"""Differential leak checks: mask a secret and require the output not to change.

A substring search misses an encoded, truncated or partially formatted secret,
and passes when the secret happens to appear as a different word; rendering the
same scenario with a same-length mask and comparing the outputs catches any
dependence on the value at all.
"""

from __future__ import annotations


def mask(value: str, keep_prefix: str = "") -> str:
    """A same-shape stand-in: ASCII letters become x/X and digits 7; whitespace, control
    and non-ASCII characters stay, so a masked invalid value is still invalid the same way.
    """
    kept = keep_prefix if keep_prefix and value.startswith(keep_prefix) else ""
    return kept + "".join(_mask_char(ch) for ch in value[len(kept):])


def _mask_char(ch: str) -> str:
    if not ch.isascii() or not ch.isalnum():
        return ch
    if ch.isdigit():
        return "7"
    return "X" if ch.isupper() else "x"
