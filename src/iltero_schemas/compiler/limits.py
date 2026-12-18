"""How large an answer from a compiled module can be, and what a consumer may refuse.

The runtime bounds every value it records (short scalars, lists of at most
four short scalars, everything else by shape), so the size of an answer is a
function of the language's own limits: at most 128 checks, each with a path
of at most 16 names of 64 characters. The caps below hold for every
assertion the parser accepts; a consumer that receives more than this from a
policy is looking at something the compiler did not produce and refuses it.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any, Final

__all__ = [
    "LITERAL_LIST_MAX_ITEMS",
    "LITERAL_STRING_MAX_CHARS",
    "OBSERVATIONS_MAX_BYTES",
    "OBSERVATIONS_MAX_DEPTH",
    "REASON_MAX_BYTES",
    "SUBJECT_FIELD_MAX_CHARS",
    "nesting_depth",
]

# Strings longer than this, and lists longer than LITERAL_LIST_MAX_ITEMS, are recorded
# by shape (`{"type": "string", "length": n}`); mirrors `_short` in runtime.rego.
LITERAL_STRING_MAX_CHARS = 128
LITERAL_LIST_MAX_ITEMS = 4
# `subject` is echoed as {kind, key}, each bounded like any recorded value.
SUBJECT_FIELD_MAX_CHARS = LITERAL_STRING_MAX_CHARS
# reason: "<path>: <marker reason>" at most 16 names of 64 chars plus a
# 64-char token, or a fixed sentence naming one predicate; 2 KiB is ample.
REASON_MAX_BYTES = 2 * 1024
# observations: at most 125 predicate entries (128 expressions less the
# combinators that hold them), each under 4 KiB in the worst case (a long
# path, two lists of four 128-char strings, a scalar and the fixed keys) in
# canonical JSON — about 390 KiB measured; `tests/common/test_limits.py` pins it.
OBSERVATIONS_MAX_BYTES = 512 * 1024
# observations -> predicates[] -> entry -> a list or object value -> scalar.
OBSERVATIONS_MAX_DEPTH = 4


def nesting_depth(value: Any) -> int:
    """How deeply objects and arrays nest in ``value``; a scalar is 0. Walked without recursion, so a value nested
    deeper than Python allows nested calls is measured instead of raising an error; the walk holds one open object or
    array per level, however wide the value is."""
    if not isinstance(value, (dict, list)):
        return 0
    deepest = 1
    open_containers: list[Iterator[Any]] = [_children(value)]
    while open_containers:
        child = next(open_containers[-1], _DONE)
        if child is _DONE:
            open_containers.pop()
        elif isinstance(child, (dict, list)):
            open_containers.append(_children(child))
            deepest = max(deepest, len(open_containers))
    return deepest


# What ``next`` gives for an object or array with no more children.
_DONE: Final = object()


def _children(container: dict[str, Any] | list[Any]) -> Iterator[Any]:
    return iter(container.values() if isinstance(container, dict) else container)
