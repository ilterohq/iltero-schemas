"""The order of a record's evidence register: its entries are listed in order of their paths.

Paths are compared as bytes of their UTF-8 text, so every reader, in any language or locale, puts the same entry in
the same place; entries of one path are ordered by their names. A record as uploaded names each path once; a record
package keeps a file by its digest, so two entries of a packaged record may name one path, and such entries sit next
to each other.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import Final, TypeVar

__all__ = [
    "Entry",
    "REGISTER_OUT_OF_ORDER",
    "REGISTER_REPEATS_A_PATH",
    "has_a_repeated_path",
    "in_register_order",
    "is_in_register_order",
    "register_order_key",
]

REGISTER_OUT_OF_ORDER: Final = (
    "the evidence register lists its entries in order of their paths, in the bytes of their UTF-8 text"
)
REGISTER_REPEATS_A_PATH: Final = "the evidence register lists its entries in order of their paths, each path once"

Entry = TypeVar("Entry")


def register_order_key(path: str, name: str) -> tuple[bytes, bytes]:
    """The key an entry is ordered by: the bytes of its path's UTF-8 text, then of its name."""
    return path.encode("utf-8"), name.encode("utf-8")


def in_register_order(entries: Iterable[Entry], order_of: Callable[[Entry], tuple[str, str]]) -> list[Entry]:
    """``entries`` in the order a register lists them. ``order_of`` gives an entry's path and name."""
    return sorted(entries, key=lambda entry: register_order_key(*order_of(entry)))


def is_in_register_order(entries: Iterable[Entry], order_of: Callable[[Entry], tuple[str, str]]) -> bool:
    """Whether ``entries`` are already in the order a register lists them (entries of one path, by their names)."""
    keys = [register_order_key(*order_of(entry)) for entry in entries]
    return keys == sorted(keys)


def has_a_repeated_path(paths: Iterable[str]) -> bool:
    """Whether any path appears more than once in ``paths``."""
    listed = list(paths)
    return len(set(listed)) != len(listed)
