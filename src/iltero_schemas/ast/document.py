"""Strict loading of one assertion document from YAML text.

Only plain data is accepted: one document, string keys, no duplicate keys,
no anchors, aliases, tags or merge keys, no value written other than as
``null`` where YAML would read null, bounded size and nesting. Anything
else is an error that names the line and the problem — never the text
around it, which may hold values that must not reach a log — and never a
silently different document.
"""

from __future__ import annotations

import copy
import hashlib
import os
import sys
import threading
from collections import OrderedDict
from typing import Any

import yaml

__all__ = [
    "DocumentError",
    "MAX_CACHED_DOCUMENTS",
    "MAX_CACHED_DOCUMENT_BYTES",
    "MAX_DOCUMENT_BYTES",
    "MAX_NESTING",
    "clear_document_cache",
    "load_document",
]

# An assertion is a few hundred bytes; this leaves room for a long list literal.
MAX_DOCUMENT_BYTES = 256 * 1024
# Deeper than any assertion the language allows; checked before the
# recursive composer runs, so a hostile document cannot exhaust the stack.
MAX_NESTING = 32
# The cache of read documents holds at most this many bytes of document text, and at most this many documents. The
# limit counts text, not the memory the parsed documents use, which is several times larger.
MAX_CACHED_DOCUMENT_BYTES = 512 * 1024
MAX_CACHED_DOCUMENTS = 256
_MERGE_TAG = "tag:yaml.org,2002:merge"
_NULL_TAG = "tag:yaml.org,2002:null"
# The one spelling of no value: YAML also reads an empty value, ``~``, ``Null`` and ``NULL`` as null, so a forgotten
# value would otherwise read as a comparison with null.
_NULL = "null"


class DocumentError(ValueError):
    """The text is not one plain YAML mapping."""


def _line(mark: Any) -> int:
    return int(mark.line) + 1 if mark is not None else 0


def _check_events(text: str) -> None:
    """Walk the (iterative) event stream: bound nesting, refuse anchors, aliases and tags."""
    depth = 0
    for event in yaml.parse(text, Loader=yaml.SafeLoader):
        if isinstance(event, yaml.AliasEvent):
            raise DocumentError(f"line {_line(event.start_mark)}: aliases are not allowed")
        if isinstance(event, yaml.NodeEvent) and event.anchor is not None:
            raise DocumentError(f"line {_line(event.start_mark)}: anchors are not allowed")
        if isinstance(event, yaml.NodeEvent) and getattr(event, "tag", None) is not None:
            raise DocumentError(f"line {_line(event.start_mark)}: tags are not allowed")
        if isinstance(event, yaml.CollectionStartEvent):
            depth += 1
            if depth > MAX_NESTING:
                raise DocumentError(f"line {_line(event.start_mark)}: nested deeper than {MAX_NESTING}")
        elif isinstance(event, yaml.CollectionEndEvent):
            depth -= 1


def _describe(exc: yaml.MarkedYAMLError) -> str:
    """The line and what the parser was reading. The parser's account of the problem may quote the document, so it is
    left out."""
    where = exc.problem_mark if exc.problem_mark is not None else exc.context_mark
    return f"line {_line(where)}: not valid YAML" + (f": {exc.context}" if exc.context else "")


class _Loader(yaml.SafeLoader):
    def construct_yaml_null(self, node: yaml.ScalarNode) -> None:
        if node.value != _NULL:
            spellings = "an empty value, ~, Null or NULL"
            raise DocumentError(f"line {_line(node.start_mark)}: no value is written as {_NULL}, never as {spellings}")

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
        seen: set[str] = set()
        for key_node, _ in node.value:
            line = _line(key_node.start_mark)
            if key_node.tag == _MERGE_TAG:
                raise DocumentError(f"line {line}: merge keys are not allowed")
            key = self.construct_object(key_node, deep=True)
            if not isinstance(key, str):
                raise DocumentError(f"line {line}: mapping keys must be strings")
            if key in seen:
                raise DocumentError(f"line {line}: duplicate key")
            seen.add(key)
        return super().construct_mapping(node, deep)


_Loader.add_constructor(_NULL_TAG, _Loader.construct_yaml_null)


# Documents already read, by the SHA-256 of their text, with the size of that text; least recently used first.
_cache: OrderedDict[str, tuple[int, dict[str, Any]]] = OrderedDict()
_cached_bytes = 0
_cache_lock = threading.Lock()


def _remember(key: str, size: int, document: dict[str, Any]) -> None:
    global _cached_bytes
    with _cache_lock:
        if key in _cache:
            _cache.move_to_end(key)
            return
        _cache[key] = (size, copy.deepcopy(document))
        _cached_bytes += size
        while _cached_bytes > MAX_CACHED_DOCUMENT_BYTES or len(_cache) > MAX_CACHED_DOCUMENTS:
            _, (evicted_size, _evicted) = _cache.popitem(last=False)
            _cached_bytes -= evicted_size


def _reset_cache_after_fork() -> None:
    """A forked child may have inherited the lock held by another thread; it starts with a new lock and no documents."""
    global _cache_lock, _cached_bytes
    _cache_lock = threading.Lock()
    _cache.clear()
    _cached_bytes = 0


# Windows has no fork, and no os.register_at_fork.
if sys.platform != "win32":
    os.register_at_fork(after_in_child=_reset_cache_after_fork)


def clear_document_cache() -> None:
    """Forget every document read so far."""
    global _cached_bytes
    with _cache_lock:
        _cache.clear()
        _cached_bytes = 0


def load_document(text: str) -> dict[str, Any]:
    """Parse ``text`` as one YAML mapping.

    A document that was read before is not parsed again; each caller gets its own copy. A refused document is never
    remembered, so it is refused again in the same words.
    """
    encoded = text.encode("utf-8", errors="surrogatepass")
    size = len(encoded)
    if size > MAX_DOCUMENT_BYTES:
        raise DocumentError(f"document larger than {MAX_DOCUMENT_BYTES} bytes")
    key = hashlib.sha256(encoded).hexdigest()
    with _cache_lock:
        known = _cache.get(key)
        if known is not None:
            _cache.move_to_end(key)
            return copy.deepcopy(known[1])
    document = _parse(text)
    _remember(key, size, document)
    return document


def _parse(text: str) -> dict[str, Any]:
    try:
        _check_events(text)
        document = yaml.load(text, Loader=_Loader)  # noqa: S506 - _Loader derives from SafeLoader
    except DocumentError:
        raise
    except yaml.MarkedYAMLError as exc:
        raise DocumentError(_describe(exc)) from None
    except (yaml.YAMLError, ValueError):
        # A value the loader cannot construct, such as a date that does not exist, is refused like any other.
        raise DocumentError("not valid YAML") from None
    if not isinstance(document, dict):
        raise DocumentError("the document must be a mapping")
    return document
