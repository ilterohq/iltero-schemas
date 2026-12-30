"""The trusted signing keys: which public keys may sign what the server serves, and which no longer may.

A server signs everything it serves with one key: assertion bundles, scanner check mappings, run statements, run lists
and audit packages. Each signature names the kind of document it is over, so a signature over one kind is never accepted
for another. A new key is added to the file only to replace the one in use.

Each server has one signing keys file (``kind: SigningKeys``): who operates the server (``operator``), the server the
keys belong to (``server``), when the file was issued (``issued_at``), when it stops being current (``expires_at``, null
for a file with no such date) and its keys. This package ships no such file and names no key it trusts: a tool is given
the file of the server whose signatures it checks, hands its bytes to ``read_signing_keys_file``, and passes the keys to
the checkers. The file is downloaded from the server over HTTPS, or given to the tool by a person; nothing here checks
where it came from.

A key has one of three statuses:

- ``active``: documents may be signed with it, and its signatures verify;
- ``retired``: nothing new is signed with it, but what it signed still verifies;
- ``revoked``: its signatures never verify again, whenever they were made.

A signature carries no trusted time, so revocation applies to every signature
the key ever made, and ``revoked_at`` records when trust was withdrawn, not a
cut-off. A key is revoked only when it is lost or compromised; routine
rotation retires it. Keys are never removed from the file, only moved forward
(``active`` to ``retired`` or ``revoked``, ``retired`` to ``revoked``), and a
revoked key keeps its ``retired_at``, so the history of what was trusted stays
readable. ``retired_at`` and ``revoked_at`` are never later than the file's
``issued_at``: a retirement is not announced before it happens. ``valid_from``
may be later, so a new key can be listed before it is used.

A key whose id starts with ``dev-`` is a local development key and is refused
here: only a development tool, reading its own file, may accept one.

The digest of a file's exact bytes (``SigningKeysFile.file_digest``) is what a stage records as the signing keys
file it checked its assertion bundle against.
An operator issues the file as UTF-8 JSON with line feeds and exactly one final newline, and it is copied unchanged: a
copy with other bytes lists the same keys but has another digest.
"""

from __future__ import annotations

import base64
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from types import MappingProxyType
from typing import Any, Literal, cast, get_args

from iltero_schemas.canonical.common.encoding import digest
from iltero_schemas.models.common.base import API_VERSION as API_VERSION
from iltero_schemas.models.common.fields import DIGEST_PATTERN, TIMESTAMP_PATTERN, nanoseconds_between
from iltero_schemas.models.common.strict_json import strict_json

__all__ = [
    "DEVELOPMENT_KEY_PREFIX",
    "FIXED_KEY_FIELDS",
    "FORWARD_STATUS_MOVES",
    "KEY_ID_PATTERN",
    "KeyNotHeldError",
    "KeyStatus",
    "MAX_OPERATOR_NAME_LENGTH",
    "MAX_SERVER_NAME_LENGTH",
    "MAX_SIGNING_KEYS_FILE_BYTES",
    "SERVER_NAME_PATTERN",
    "SIGNING_KEYS_FILE_KIND",
    "SigningKey",
    "SigningKeysFile",
    "SigningKeysFileError",
    "WRITTEN_ONCE_KEY_FIELDS",
    "held_key",
    "key_history_problems",
    "key_valid_at",
    "operator_name",
    "read_signing_keys_file",
]

SIGNING_KEYS_FILE_KIND = "SigningKeys"
# The largest signing keys file a tool reads: room for about a hundred keys, far more than one server rotates through.
MAX_SIGNING_KEYS_FILE_BYTES = 64 * 1024
# The longest operator name: a display name, as long as a server's name may be.
MAX_OPERATOR_NAME_LENGTH = 253
# Local development keys carry this prefix, and only a development tool accepts them.
DEVELOPMENT_KEY_PREFIX = "dev-"
KeyStatus = Literal["active", "retired", "revoked"]
_STATUSES: frozenset[str] = frozenset(get_args(KeyStatus))
# The longest server name: that of the longest host name, since a server is named by its host.
MAX_SERVER_NAME_LENGTH = 253
# A server's name is a lower-case host name: labels of letters, digits and '-', not starting or ending with '-', joined
# by '.', with no dot at the end.
SERVER_NAME_PATTERN = r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$"
_SERVER_NAME = re.compile(SERVER_NAME_PATTERN)
# The history of a key, kept the same between two issues of a signing keys file: what never changes once a key is
# listed, what never changes once it is written, and the moves a status may make besides staying the same.
FIXED_KEY_FIELDS = ("algorithm", "public_key_der", "server", "valid_from")
WRITTEN_ONCE_KEY_FIELDS = ("retired_at", "revoked_at", "revocation_reason")
FORWARD_STATUS_MOVES = frozenset({("active", "retired"), ("active", "revoked"), ("retired", "revoked")})
_FILE_FIELDS = ("apiVersion", "kind", "operator", "server", "issued_at", "expires_at", "keys")
_FIELDS = frozenset(
    {
        "key_id",
        "algorithm",
        "public_key",
        "spki_sha256",
        "status",
        "valid_from",
        "retired_at",
        "revoked_at",
        "revocation_reason",
    }
)
# The form of a signing key's id, wherever one is named: a signing keys file, a signed document, a record, a run's
# settings.
# Anchored, like every pattern a consumer may put in a model field, which matches anywhere in a string.
KEY_ID_PATTERN = r"^[a-z0-9][a-z0-9._-]{0,127}$"
_KEY_ID = re.compile(KEY_ID_PATTERN)
_REASON = re.compile(r"[a-z][a-z0-9_]{0,63}")
_DIGEST = re.compile(DIGEST_PATTERN)
_TIMESTAMP = re.compile(TIMESTAMP_PATTERN)
# Every P-256 public key in SubjectPublicKeyInfo form (the standard DER, Distinguished Encoding Rules, form of a
# public key) starts with these bytes — the EC key type and the P-256 curve — then 0x04 and the 64-byte point.
_P256_SPKI_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")
_P256_SPKI_LENGTH = len(_P256_SPKI_PREFIX) + 65


class SigningKeysFileError(ValueError):
    """The signing keys file breaks one of its rules; the message names the key and the rule."""


class KeyNotHeldError(LookupError):
    """The signing keys file given lists no key with the id a document names."""


@dataclass(frozen=True)
class SigningKey:
    """One public key, the server it belongs to, its status, and when that status began."""

    key_id: str
    algorithm: Literal["ES256"]
    # The key in SubjectPublicKeyInfo DER form, as Open Policy Agent (OPA) and most libraries read it.
    public_key_der: bytes
    spki_sha256: str
    server: str
    status: KeyStatus
    valid_from: str
    retired_at: str | None
    revoked_at: str | None
    revocation_reason: str | None

    @property
    def can_sign(self) -> bool:
        """Whether a new document may be signed with this key."""
        return self.status == "active"

    @property
    def can_verify(self) -> bool:
        """Whether a signature made with this key may be accepted."""
        return self.status != "revoked"


def held_key(keys: Mapping[str, SigningKey], key_id: str) -> SigningKey:
    """The key ``key_id`` names in the trust set ``keys``, whatever its status; raises ``KeyNotHeldError`` when ``keys``
    holds no such key."""
    key = keys.get(key_id)
    if key is None:
        raise KeyNotHeldError(key_id)
    return key


def key_valid_at(key: SigningKey, moment: str) -> bool:
    """Whether ``moment`` is no earlier than ``key``'s status began and, for a retired key, no later than it was
    retired."""
    return nanoseconds_between(key.valid_from, moment) >= 0 and (
        key.retired_at is None or nanoseconds_between(moment, key.retired_at) >= 0
    )


def key_history_problems(before: SigningKey, after: SigningKey) -> list[str]:
    """Every way ``after`` breaks the history of ``before``, the same key in an earlier issue of a signing keys file: a
    field of ``FIXED_KEY_FIELDS`` changed, a field of ``WRITTEN_ONCE_KEY_FIELDS`` changed once written, or a status
    moved other than forward."""
    problems = [f"{field} changed" for field in FIXED_KEY_FIELDS if getattr(before, field) != getattr(after, field)]
    if before.status != after.status and (before.status, after.status) not in FORWARD_STATUS_MOVES:
        problems.append(f"status moved from {before.status} to {after.status}")
    for field in WRITTEN_ONCE_KEY_FIELDS:
        written = getattr(before, field)
        if written is not None and getattr(after, field) != written:
            problems.append(f"{field} changed after it was written")
    return problems


def _server_name(value: Any, where: str) -> str:
    """``value`` as a server's name: a lower-case host name (``SERVER_NAME_PATTERN``) of at most
    ``MAX_SERVER_NAME_LENGTH`` characters."""
    if not isinstance(value, str) or len(value) > MAX_SERVER_NAME_LENGTH or not _SERVER_NAME.fullmatch(value):
        raise SigningKeysFileError(
            f"{where}: must be a lower-case host name of at most {MAX_SERVER_NAME_LENGTH} characters: labels of "
            "letters, digits and '-', not starting or ending with '-', joined by '.'"
        )
    return value


def _timestamp(value: Any, where: str) -> str:
    if not isinstance(value, str) or not _TIMESTAMP.fullmatch(value):
        raise SigningKeysFileError(f"{where}: must be an RFC 3339 UTC timestamp ending in Z")
    try:
        datetime.fromisoformat(value)
    except ValueError:
        raise SigningKeysFileError(f"{where}: must be a real date and time") from None
    return value


def _optional_timestamp(value: Any, where: str) -> str | None:
    return None if value is None else _timestamp(value, where)


def _public_key(entry: dict[str, Any], where: str) -> bytes:
    try:
        der = base64.b64decode(entry["public_key"], validate=True)
    except (ValueError, TypeError):
        raise SigningKeysFileError(f"{where}.public_key: must be standard base64") from None
    if len(der) != _P256_SPKI_LENGTH or not der.startswith(_P256_SPKI_PREFIX) or der[len(_P256_SPKI_PREFIX)] != 4:
        raise SigningKeysFileError(f"{where}.public_key: must be an uncompressed P-256 SubjectPublicKeyInfo")
    if not isinstance(entry["spki_sha256"], str) or not _DIGEST.fullmatch(entry["spki_sha256"]):
        raise SigningKeysFileError(f"{where}.spki_sha256: must be sha256: and 64 lowercase hex digits")
    if digest(der) != entry["spki_sha256"]:
        raise SigningKeysFileError(f"{where}.spki_sha256: is not the digest of public_key")
    return der


def _status_dates(key: SigningKey, where: str) -> None:
    """The dates a status needs are present, the others absent, and in the order the statuses were reached."""
    if key.status == "retired" and key.retired_at is None:
        raise SigningKeysFileError(f"{where}: a retired key has a retired_at")
    if key.status == "active" and key.retired_at is not None:
        raise SigningKeysFileError(f"{where}: an active key has no retired_at")
    revoked = key.status == "revoked"
    if (key.revoked_at is not None) != revoked or (key.revocation_reason is not None) != revoked:
        raise SigningKeysFileError(f"{where}: revoked_at and revocation_reason are present exactly when revoked")
    reason = key.revocation_reason
    if reason is not None and not (isinstance(reason, str) and _REASON.fullmatch(reason)):
        raise SigningKeysFileError(f"{where}.revocation_reason: must be a short lower-case token")
    order = [key.valid_from, *(moment for moment in (key.retired_at, key.revoked_at) if moment is not None)]
    moments = [datetime.fromisoformat(moment) for moment in order]
    if moments != sorted(moments):
        raise SigningKeysFileError(f"{where}: valid_from, retired_at and revoked_at must be in that order")


def _key(entry: Any, where: str, *, server: str, development: bool) -> SigningKey:
    if not isinstance(entry, dict) or set(entry) != _FIELDS:
        raise SigningKeysFileError(f"{where}: must have exactly the fields {', '.join(sorted(_FIELDS))}")
    key_id = entry["key_id"]
    if not isinstance(key_id, str) or not _KEY_ID.fullmatch(key_id):
        raise SigningKeysFileError(f"{where}.key_id: must be lower-case letters, digits, '.', '_' or '-', at most 128")
    if key_id.startswith(DEVELOPMENT_KEY_PREFIX) != development:
        rule = (
            "only a development key"
            if development
            else f"a development key ({DEVELOPMENT_KEY_PREFIX}…) is not trusted here"
        )
        raise SigningKeysFileError(f"{where}.key_id: {rule}")
    if entry["algorithm"] != "ES256":
        raise SigningKeysFileError(f"{where}.algorithm: must be ES256")
    if not isinstance(entry["status"], str) or entry["status"] not in _STATUSES:
        raise SigningKeysFileError(f"{where}.status: must be one of {', '.join(sorted(_STATUSES))}")
    key = SigningKey(
        key_id=key_id,
        algorithm="ES256",
        public_key_der=_public_key(entry, where),
        spki_sha256=entry["spki_sha256"],
        server=server,
        status=cast(KeyStatus, entry["status"]),
        valid_from=_timestamp(entry["valid_from"], f"{where}.valid_from"),
        retired_at=_optional_timestamp(entry["retired_at"], f"{where}.retired_at"),
        revoked_at=_optional_timestamp(entry["revoked_at"], f"{where}.revoked_at"),
        revocation_reason=entry["revocation_reason"],
    )
    _status_dates(key, where)
    return key


def operator_name(value: str) -> str:
    """``value`` as an operator's name: printable text of at most ``MAX_OPERATOR_NAME_LENGTH`` characters, with no
    space at either end; raises ``ValueError`` otherwise."""
    if not 0 < len(value) <= MAX_OPERATOR_NAME_LENGTH or not value.isprintable() or value != value.strip():
        raise ValueError(f"must be 1 to {MAX_OPERATOR_NAME_LENGTH} printable characters, with no space at either end")
    return value


def _operator(value: Any) -> str:
    try:
        return operator_name(value if isinstance(value, str) else "")
    except ValueError as error:
        raise SigningKeysFileError(f"operator: {error}") from None


def _document(raw: bytes) -> dict[str, Any]:
    """The JSON object of the signing keys file ``raw``, read strictly, with exactly the fields of one."""
    if len(raw) > MAX_SIGNING_KEYS_FILE_BYTES:
        raise SigningKeysFileError(f"a signing keys file is at most {MAX_SIGNING_KEYS_FILE_BYTES} bytes")
    try:
        document = strict_json(raw, "a signing keys file")
    except ValueError as error:
        raise SigningKeysFileError(str(error)) from None
    if not isinstance(document, dict) or set(document) != set(_FILE_FIELDS):
        raise SigningKeysFileError(
            f"must have exactly the fields {', '.join(_FILE_FIELDS[:-1])} and {_FILE_FIELDS[-1]}"
        )
    if document["apiVersion"] != API_VERSION:
        raise SigningKeysFileError(f"apiVersion: must be {API_VERSION}")
    if document["kind"] != SIGNING_KEYS_FILE_KIND:
        raise SigningKeysFileError(f"kind: must be {SIGNING_KEYS_FILE_KIND}")
    return document


def _keys(entries: Any, *, server: str, development: bool) -> Mapping[str, SigningKey]:
    """The keys of a signing keys file's ``keys`` list, by key id, read-only: at least one, in key-id order, with no
    key id or public key twice."""
    if not isinstance(entries, list) or not entries:
        raise SigningKeysFileError("keys: must be a list of at least one key")
    keys = [
        _key(entry, f"keys[{index}]", server=server, development=development) for index, entry in enumerate(entries)
    ]
    ids = [key.key_id for key in keys]
    if any(earlier >= later for earlier, later in zip(ids, ids[1:], strict=False)):
        raise SigningKeysFileError("keys: must be in key-id order, with no key id twice")
    if len({key.spki_sha256 for key in keys}) != len(keys):
        raise SigningKeysFileError("keys: no public key may appear under two key ids")
    return MappingProxyType({key.key_id: key for key in keys})


@dataclass(frozen=True)
class SigningKeysFile:
    """A server's signing keys file as read: who operates the server, the server's name, when the file was issued and
    when it expires (None when it has no such date), its keys by key id, and the digest of its exact bytes."""

    operator: str
    server: str
    issued_at: str
    expires_at: str | None
    keys: Mapping[str, SigningKey]
    file_digest: str

    def has_expired(self, moment: str) -> bool:
        """Whether the file is no longer current at ``moment``. A tool about to open a run, or to admit an image, asks
        this first and needs a newer file when it is true, since a key may have been withdrawn since. The file's
        expiry stops no signature from verifying: a record never expires because its server's file did."""
        return self.expires_at is not None and nanoseconds_between(self.expires_at, moment) >= 0


def read_signing_keys_file(raw: bytes, *, development: bool) -> SigningKeysFile:
    """The signing keys file ``raw``; raises ``SigningKeysFileError`` naming the first rule it breaks.

    ``development`` is true only for a development tool reading its own local file: then every key must be a ``dev-``
    key, and otherwise none may be. A tool applies ``MAX_SIGNING_KEYS_FILE_BYTES`` before it reads the file, and this
    function applies it too.
    """
    document = _document(raw)
    issued_at = _timestamp(document["issued_at"], "issued_at")
    expires_at = _optional_timestamp(document["expires_at"], "expires_at")
    if expires_at is not None and nanoseconds_between(issued_at, expires_at) <= 0:
        raise SigningKeysFileError("expires_at: must be later than issued_at")
    server = _server_name(document["server"], "server")
    keys = _keys(document["keys"], server=server, development=development)
    for key in keys.values():
        for field, moment in (("retired_at", key.retired_at), ("revoked_at", key.revoked_at)):
            if moment is not None and nanoseconds_between(moment, issued_at) < 0:
                raise SigningKeysFileError(f"key {key.key_id}.{field}: must not be later than the file's issued_at")
    return SigningKeysFile(
        operator=_operator(document["operator"]),
        server=server,
        issued_at=issued_at,
        expires_at=expires_at,
        keys=keys,
        file_digest=digest(raw),
    )
