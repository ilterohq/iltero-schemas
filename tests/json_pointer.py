"""Changes to a JSON document by JSON Pointer (RFC 6901), as the conformance vectors' cases make them."""

from __future__ import annotations

from typing import Any

from iltero_schemas.vectors.plans import set_pointer


def _step(document: Any, token: str) -> Any:
    return document[int(token)] if isinstance(document, list) else document[token]


def change_at_pointer(document: Any, pointer: str, value: Any, *, remove: bool) -> None:
    """Set (``set_pointer``) or remove the value at a JSON Pointer whose parent exists; ``~1`` reads as ``/`` and ``~0``
    as ``~`` in each token."""
    if not remove:
        set_pointer(document, pointer, value)
        return
    *parents, last = [token.replace("~1", "/").replace("~0", "~") for token in pointer.split("/")[1:]]
    for token in parents:
        document = _step(document, token)
    del document[int(last) if isinstance(document, list) else last]
