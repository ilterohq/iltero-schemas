"""Reading a value from parsed JSON through nested objects."""

from __future__ import annotations

from typing import Any

__all__ = ["value_at"]


def value_at(document: Any, keys: tuple[str, ...]) -> Any:
    """What ``document`` holds at ``keys`` in nested objects; None when a key is missing or leads through a value that
    is not an object."""
    for key in keys:
        if not isinstance(document, dict):
            return None
        document = document.get(key)
    return document
