"""The JSON Pointer (RFC 6901) edits the cases of the conformance vectors make: values set first, in order, then
pointers removed. ``-`` as the last token of a list's pointer appends to it."""

from __future__ import annotations

from typing import Any

__all__ = ["APPEND", "remove_pointer", "set_pointer"]

# The last token of a JSON Pointer that names the place after a list's last item (RFC 6901): setting it appends.
APPEND = "-"


def _tokens(pointer: str) -> list[str]:
    return [token.replace("~1", "/").replace("~0", "~") for token in pointer.split("/")[1:]]


def _parent(document: Any, tokens: list[str]) -> Any:
    for token in tokens:
        document = document[int(token)] if isinstance(document, list) else document[token]
    return document


def set_pointer(document: Any, pointer: str, value: Any) -> None:
    """Set the value at a JSON Pointer (RFC 6901) whose parent exists; ``-`` as the last token of a list appends."""
    *parents, last = _tokens(pointer)
    holder = _parent(document, parents)
    if isinstance(holder, list) and last == APPEND:
        holder.append(value)
    else:
        holder[int(last) if isinstance(holder, list) else last] = value


def remove_pointer(document: Any, pointer: str) -> None:
    """Remove the value at the JSON Pointer ``pointer`` of ``document``."""
    *parents, last = _tokens(pointer)
    holder = _parent(document, parents)
    del holder[int(last) if isinstance(holder, list) else last]
