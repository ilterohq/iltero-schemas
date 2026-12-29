"""Canonical bytes and digests.

Every payload that is hashed or signed is first serialized with the RFC 8785
JSON Canonicalization Scheme, so two independent implementations produce the
same bytes for the same value. Digests are written as ``sha256:<hex>`` and
nothing else. Both functions are pure: no clock, no randomness, no
environment.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

import rfc8785

__all__ = [
    "CANONICALIZATION",
    "CanonicalizationError",
    "DIGEST_PREFIX",
    "INT_MAX",
    "INT_MIN",
    "canonical_bytes",
    "digest",
    "digest_of",
    "is_written_as_a_refused_integer",
]

# Named by every entry of a record's evidence register that cites these bytes.
CANONICALIZATION = "RFC8785"
DIGEST_PREFIX = "sha256:"

# JSON numbers are IEEE 754 doubles; an integer outside this range cannot be
# represented exactly and is refused rather than rounded.
INT_MAX = 2**53 - 1
INT_MIN = -INT_MAX
# RFC 8785 writes a whole float smaller than this as plain digits, and one of this size or more with an exponent
# (``1e+21``). Every float beyond INT_MAX is whole, so one below this size would be written as an integer every reader
# refuses.
_FIRST_FLOAT_WRITTEN_WITH_AN_EXPONENT = 1e21


# The first character whose UTF-16 order differs from its code point order. RFC 8785 sorts keys by UTF-16 code
# units; Python sorts by code points. They agree for every key made only of characters below this one.
_FIRST_ORDER_DIFFERING_CHARACTER = "\ue000"


class CanonicalizationError(ValueError):
    """The value has no canonical form (a non-finite float, an integer beyond 2**53, a float that would be written as
    one, a non-string key)."""


def _is_plain_json(value: Any) -> bool:
    """Whether ``value`` holds only types, numbers and keys the standard library writes exactly as RFC 8785 does.

    Floats, other types, integers outside the exact range and keys with a character at or above U+E000 are not plain:
    they take the full canonicalizer, which also gives every refusal.
    """
    kind = type(value)
    if kind is str or kind is bool or value is None:
        return True
    if kind is int:
        return bool(INT_MIN <= value <= INT_MAX)
    if kind is list:
        for item in value:
            if not _is_plain_json(item):
                return False
        return True
    if kind is dict:
        for key, item in value.items():
            if type(key) is not str or (not key.isascii() and max(key) >= _FIRST_ORDER_DIFFERING_CHARACTER):
                return False
            if not _is_plain_json(item):
                return False
        return True
    return False


def _plain_json_bytes(value: Any) -> bytes | None:
    """The canonical bytes of plain JSON written by the standard library, or ``None`` when ``value`` is not plain."""
    try:
        if not _is_plain_json(value):
            return None
        text = json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True, allow_nan=False)
        return text.encode("utf-8")
    except (RecursionError, UnicodeError):
        return None


def is_written_as_a_refused_integer(number: float) -> bool:
    """Whether RFC 8785 writes the float ``number`` as an integer outside the range JSON numbers hold exactly, as it
    writes ``1e20`` as ``100000000000000000000``."""
    return INT_MAX < abs(number) < _FIRST_FLOAT_WRITTEN_WITH_AN_EXPONENT


def _holds_a_float_written_as_a_refused_integer(value: Any) -> bool:
    """Whether a float anywhere in ``value`` is one ``is_written_as_a_refused_integer`` names. Call only on a value the
    canonicalizer accepts."""
    if isinstance(value, float):
        return is_written_as_a_refused_integer(value)
    if isinstance(value, dict):
        value = value.values()
    elif not isinstance(value, list | tuple):
        return False
    # A plain loop takes one stack frame for each level, as the canonicalizer does.
    for item in value:
        if _holds_a_float_written_as_a_refused_integer(item):
            return True
    return False


def canonical_bytes(value: Any) -> bytes:
    """Return the RFC 8785 canonical JSON bytes of ``value``.

    ``value`` is JSON data: ``None``, ``bool``, ``int``, ``float``, ``str``,
    lists and string-keyed dicts. Array order is kept as given: the caller
    sorts any array whose order is not meaningful before calling.

    Reading the bytes and writing them again always gives the same bytes. So a float that would be written as an integer
    outside ``INT_MIN`` to ``INT_MAX``, such as ``1e20``, is refused, as that integer is, with
    ``CanonicalizationError``.
    """
    plain = _plain_json_bytes(value)
    if plain is not None:
        return plain
    try:
        written = rfc8785.dumps(value)
    except rfc8785.IntegerDomainError:
        raise CanonicalizationError("an integer is outside the range JSON numbers hold exactly") from None
    except rfc8785.FloatDomainError:
        raise CanonicalizationError("a number is not finite") from None
    except rfc8785.CanonicalizationError:
        raise CanonicalizationError("the value has no canonical form") from None
    except TypeError:
        raise CanonicalizationError("not JSON data: null, booleans, numbers, strings, lists, objects") from None
    except UnicodeError:
        raise CanonicalizationError("a string holds a character with no canonical form") from None
    if _holds_a_float_written_as_a_refused_integer(value):
        raise CanonicalizationError(
            "a number would be written as an integer outside the range JSON numbers hold exactly"
        )
    return written


def digest(data: bytes) -> str:
    """Return ``sha256:<lowercase hex>`` over ``data``."""
    return DIGEST_PREFIX + hashlib.sha256(data).hexdigest()


def digest_of(value: Any) -> str:
    """Return the digest of the canonical bytes of ``value``."""
    return digest(canonical_bytes(value))
