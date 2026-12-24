"""The envelope every signed statement of the contract is kept in: Dead Simple Signing Envelope (DSSE), version 1.

An envelope is a JSON object with exactly three fields: ``payloadType``, always ``application/vnd.in-toto+json``;
``payload``, the statement's bytes in standard base64 with padding; and ``signatures``, a list of exactly one object
with exactly a ``keyid`` and a ``sig``, the signature in standard base64. The payload is the canonical JSON (RFC 8785)
of the statement, and the statement's digest is the sha256 digest of the payload bytes. Each kind of statement sets
the largest envelope a reader reads, and a signer writes no larger one (``check_payload_size``). A refusal of the
envelope's size or shape names the kind of statement (``what``); a refusal of its base64 or signature names the field.
``EnvelopeError.reason`` gives each refusal's code.

The key signs the DSSE pre-authentication encoding of the payload type and payload (``dsse_signing_input``) with
ES256. An envelope carries the signature in ASN.1 DER form (the Distinguished Encoding Rules of Abstract Syntax
Notation One), as in-toto tools write it; ``raw_signature`` reads it as the raw 64 bytes ``r‖s`` a ``SignatureCheck``
takes, and ``der_signature`` writes raw bytes back as DER, for a signer that returns raw bytes. A signature is
accepted in its low-S form only, as every signature of the contract (``signature.check_low_s``).
"""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
from typing import Any, Final, Literal

from iltero_schemas.canonical.common.encoding import canonical_bytes
from iltero_schemas.models.common.strict_json import strict_json
from iltero_schemas.signing.signature import SIGNATURE_BYTES, SignatureError, check_low_s, split_raw_signature

__all__ = [
    "ANOTHER_PAYLOAD_TYPE",
    "Envelope",
    "EnvelopeError",
    "NOT_AN_ENVELOPE",
    "NOT_EXACTLY_ONE_SIGNATURE",
    "NOT_JSON",
    "PAYLOAD_NOT_BASE64",
    "PAYLOAD_NOT_CANONICAL",
    "PAYLOAD_TYPE",
    "SIGNATURE_INVALID",
    "TOO_LARGE",
    "check_payload_size",
    "der_signature",
    "dsse_signing_input",
    "envelope",
    "envelope_size",
    "max_payload_bytes",
    "raw_signature",
    "read_envelope",
]

PAYLOAD_TYPE: Final[Literal["application/vnd.in-toto+json"]] = "application/vnd.in-toto+json"

TOO_LARGE: Final = "too_large"
NOT_JSON: Final = "not_json"
NOT_AN_ENVELOPE: Final = "not_an_envelope"
ANOTHER_PAYLOAD_TYPE: Final = "another_payload_type"
PAYLOAD_NOT_BASE64: Final = "payload_not_base64"
NOT_EXACTLY_ONE_SIGNATURE: Final = "not_exactly_one_signature"
SIGNATURE_INVALID: Final = "signature_invalid"
# A payload that is a statement but not exactly the canonical JSON of it: each kind of statement refuses with it.
PAYLOAD_NOT_CANONICAL: Final = "payload_not_canonical"

_ENVELOPE_FIELDS = frozenset({"payloadType", "payload", "signatures"})
_SIGNATURE_FIELDS = frozenset({"keyid", "sig"})
_HALF = SIGNATURE_BYTES // 2
# The longest key id (``trust.keys.KEY_ID_PATTERN``) and the longest DER signature, in base64.
_MAX_KEY_ID_LENGTH = 128
_MAX_DER_SIGNATURE_BASE64 = 96
_SEQUENCE = 0x30
_INTEGER = 0x02


class EnvelopeError(ValueError):
    """An envelope refused: ``reason`` is its code, and the message says why in a sentence. Each kind of statement
    refuses with its own subclass."""

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason


@dataclass(frozen=True)
class Envelope:
    """An envelope as read: the payload's bytes, and the one signature's key id and raw ``r‖s`` bytes, still to
    verify."""

    payload: bytes
    key_id: str
    signature: bytes


def dsse_signing_input(payload: bytes) -> bytes:
    """The bytes a key signs: DSSE's pre-authentication encoding of ``PAYLOAD_TYPE`` and ``payload``,
    ``DSSEv1 <length> <type> <length> <payload>``, each length the byte count in ASCII decimal."""
    kind = PAYLOAD_TYPE.encode("ascii")
    return b"DSSEv1 %d %s %d %s" % (len(kind), kind, len(payload), payload)


def _integer(value: int) -> bytes:
    """``value``, a positive integer, as a DER INTEGER: its shortest big-endian bytes, with a zero byte first when the
    top bit is set, so it does not read as negative."""
    body = value.to_bytes((value.bit_length() + 7) // 8, "big")
    if body[0] & 0x80:
        body = b"\x00" + body
    return bytes([_INTEGER, len(body)]) + body


def der_signature(signature: bytes) -> bytes:
    """The raw 64-byte ``r‖s`` ES256 ``signature`` in ASN.1 DER form: a SEQUENCE of the two INTEGERs."""
    r, s = split_raw_signature(signature)
    body = _integer(r) + _integer(s)
    return bytes([_SEQUENCE, len(body)]) + body


def _read_integer(data: bytes, start: int) -> tuple[int, int]:
    """The DER INTEGER at ``start`` of ``data`` and where it ends: refused unless it is written in its one shortest
    form, is positive and fits in 32 bytes."""
    if len(data) < start + 2 or data[start] != _INTEGER:
        raise SignatureError("a DER signature holds two INTEGERs")
    length = data[start + 1]
    body = data[start + 2 : start + 2 + length]
    if length == 0 or length > _HALF + 1 or len(body) != length:
        raise SignatureError("a DER signature's INTEGER holds 1 to 33 bytes")
    if body[0] & 0x80:
        raise SignatureError("a DER signature's INTEGER is positive")
    if length > 1 and body[0] == 0 and not body[1] & 0x80:
        raise SignatureError("a DER signature's INTEGER is written in its shortest form")
    value = int.from_bytes(body, "big")
    if value.bit_length() > _HALF * 8:
        raise SignatureError("a DER signature's INTEGER fits in 32 bytes")
    return value, start + 2 + length


def raw_signature(der: bytes) -> bytes:
    """The raw 64-byte ``r‖s`` form of an ES256 signature in strict ASN.1 DER: a SEQUENCE of two positive INTEGERs,
    each in its shortest form, with nothing after it. Raises ``SignatureError`` for any other bytes."""
    # The SEQUENCE holds at most 70 bytes, so its length is one byte under 128: the long form would not be the shortest.
    if len(der) < 2 or der[0] != _SEQUENCE or der[1] >= 0x80 or der[1] != len(der) - 2:
        raise SignatureError("a DER signature is one SEQUENCE, its length in one byte, with nothing after it")
    r, end = _read_integer(der, 2)
    s, end = _read_integer(der, end)
    if end != len(der):
        raise SignatureError("a DER signature's SEQUENCE holds two INTEGERs and nothing else")
    raw = r.to_bytes(_HALF, "big") + s.to_bytes(_HALF, "big")
    split_raw_signature(raw)
    return raw


def _base64(text: Any, reason: str, field: str) -> bytes:
    """The bytes standard base64 ``text`` spells, refused unless ``text`` is their one spelling, padding included."""
    try:
        data = base64.b64decode(text, validate=True) if isinstance(text, str) else None
    except (ValueError, binascii.Error):
        data = None
    if data is None or base64.b64encode(data).decode("ascii") != text:
        raise EnvelopeError(reason, f"the envelope's {field} is standard base64, with padding, spelled one way")
    return data


def read_envelope(data: bytes, *, what: str, max_bytes: int) -> Envelope:
    """The envelope in ``data``, read strictly; raises ``EnvelopeError`` naming why it is refused. ``what`` names the
    kind of statement ("a run statement") in each refusal of the envelope's size or shape, and ``max_bytes`` is the
    largest envelope read.

    The signature is read but not verified: the reader of each kind of statement does that.
    """
    if len(data) > max_bytes:
        raise EnvelopeError(TOO_LARGE, f"{what} is at most {max_bytes} bytes")
    try:
        document = strict_json(data, what)
    except ValueError as error:
        raise EnvelopeError(NOT_JSON, str(error)) from None
    if not isinstance(document, dict) or set(document) != _ENVELOPE_FIELDS:
        raise EnvelopeError(NOT_AN_ENVELOPE, f"{what} is an envelope with exactly payloadType, payload and signatures")
    if document["payloadType"] != PAYLOAD_TYPE:
        raise EnvelopeError(ANOTHER_PAYLOAD_TYPE, f"{what}'s payloadType is {PAYLOAD_TYPE}")
    payload = _base64(document["payload"], PAYLOAD_NOT_BASE64, "payload")
    signatures = document["signatures"]
    if not isinstance(signatures, list) or not all(
        isinstance(entry, dict) and set(entry) == _SIGNATURE_FIELDS for entry in signatures
    ):
        raise EnvelopeError(NOT_AN_ENVELOPE, f"{what}'s signatures are a list of objects with exactly keyid and sig")
    if len(signatures) != 1:
        raise EnvelopeError(NOT_EXACTLY_ONE_SIGNATURE, f"{what} carries exactly one signature")
    (entry,) = signatures
    if not isinstance(entry["keyid"], str):
        raise EnvelopeError(NOT_AN_ENVELOPE, f"{what}'s signature names its key by a keyid")
    der = _base64(entry["sig"], SIGNATURE_INVALID, "signature")
    try:
        signature = raw_signature(der)
        check_low_s(signature)
    except SignatureError as error:
        raise EnvelopeError(SIGNATURE_INVALID, str(error)) from None
    return Envelope(payload, entry["keyid"], signature)


def _envelope_overhead() -> int:
    """The bytes an envelope takes besides its payload's base64, at the longest key id and signature."""
    return len(
        canonical_bytes(
            {
                "payloadType": PAYLOAD_TYPE,
                "payload": "",
                "signatures": [{"keyid": "k" * _MAX_KEY_ID_LENGTH, "sig": "s" * _MAX_DER_SIGNATURE_BASE64}],
            }
        )
    )


def max_payload_bytes(max_bytes: int) -> int:
    """The largest payload whose envelope a reader reads: its base64 and the envelope around it fit ``max_bytes``."""
    return (max_bytes - _envelope_overhead()) // 4 * 3


def envelope_size(payload_bytes: int) -> int:
    """The largest envelope a payload of ``payload_bytes`` bytes makes: its base64 and the envelope around it, at the
    longest key id and signature. ``max_payload_bytes`` is its inverse, rounded down to whole base64 groups."""
    return _envelope_overhead() + (payload_bytes + 2) // 3 * 4


def check_payload_size(payload: bytes, *, what: str, limit: int) -> None:
    """Raise ``EnvelopeError`` (``too_large``) when ``payload`` is longer than ``limit``, the largest payload a reader
    reads (``max_payload_bytes``), so a signer never writes a statement a reader refuses."""
    if len(payload) > limit:
        raise EnvelopeError(TOO_LARGE, f"{what}'s payload is at most {limit} bytes")


def envelope(payload: bytes, *, what: str, key_id: str, signature: bytes, max_bytes: int) -> bytes:
    """The envelope of ``payload`` signed by ``key_id`` with the raw 64-byte ``r‖s`` ``signature``, as canonical JSON
    (RFC 8785), the signature in DER form. Raises ``EnvelopeError`` (``too_large``) when a reader that reads at most
    ``max_bytes`` would refuse it for its size, and ``signature.SignatureError`` for a signature not in its low-S form
    (``signature.normalized_signature`` gives it)."""
    check_payload_size(payload, what=what, limit=max_payload_bytes(max_bytes))
    check_low_s(signature)
    if len(key_id) > _MAX_KEY_ID_LENGTH:
        raise ValueError(f"a key id is at most {_MAX_KEY_ID_LENGTH} characters")
    return canonical_bytes(
        {
            "payloadType": PAYLOAD_TYPE,
            "payload": base64.b64encode(payload).decode("ascii"),
            "signatures": [{"keyid": key_id, "sig": base64.b64encode(der_signature(signature)).decode("ascii")}],
        }
    )
