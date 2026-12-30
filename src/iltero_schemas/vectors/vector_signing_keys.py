"""The development keys the conformance vectors' signatures are checked with, which no signing keys file but a
development one may hold.

``VECTOR_SIGNING_KEYS_FILE`` is the development server's signing keys file, ``signing_keys/development.json``: every key
that server signs the vectors with, and the file whose digest every vector record's stages name. A key is worked out
from its id, so signing a vector again never changes the file, nor the records. ``LATER_VECTOR_SIGNING_KEYS_FILE`` is
the same server's file issued later, ``signing_keys/development_issued_later.json``, with a new key added.
``VECTOR_KEYS_FILE_WITHOUT_THE_BUNDLE_KEY`` is a copy of the development server's file that does not list the key that
signed the served bundles. ``ANOTHER_SERVER_KEYS_FILE`` is the file of a second server,
``signing_keys/another_server.json``, for the cases of a document another server signed.
``DEVELOPMENT_SERVER`` and ``DEVELOPMENT_OPERATOR`` name the development server and its
operator, ``OPERATOR_SERVER`` and ``SAMPLE_OPERATOR`` the second.
None of these keys is secret: anyone can sign with them, so they check the vectors only and no real document.
``vector_signing_keys`` reads the keys of ``signing_keys/development.json``, by key id.
``vector_signing_keys_file_digest`` gives the digest of the signing keys file a stage of a vector record checked the
server's bundle against.
``active_key_entry`` writes the entry of an active key in a signing keys file, and ``signing_keys_file`` the file.
"""

from __future__ import annotations

import base64
from collections.abc import Mapping, Sequence
from typing import Any

from iltero_schemas.canonical.common.encoding import digest
from iltero_schemas.models.common.base import API_VERSION
from iltero_schemas.trust import SIGNING_KEYS_FILE_KIND, SigningKey, read_signing_keys_file
from iltero_schemas.vectors.paths import VECTORS

__all__ = [
    "ANOTHER_SERVER_KEYS_FILE",
    "DEVELOPMENT_OPERATOR",
    "DEVELOPMENT_SERVER",
    "LATER_VECTOR_SIGNING_KEYS_FILE",
    "OPERATOR_KEY_ID",
    "OPERATOR_SERVER",
    "SAMPLE_OPERATOR",
    "SECOND_SUCCESSOR_KEY_ID",
    "SERVER_KEY_ID",
    "SUCCESSOR_KEY_ID",
    "VECTOR_KEYS_FILE_WITHOUT_THE_BUNDLE_KEY",
    "VECTOR_SIGNING_KEYS_FILE",
    "active_key_entry",
    "signing_keys_file",
    "vector_signing_keys",
    "vector_signing_keys_file_digest",
]

VECTOR_SIGNING_KEYS_FILE = VECTORS / "signing_keys" / "development.json"
LATER_VECTOR_SIGNING_KEYS_FILE = VECTORS / "signing_keys" / "development_issued_later.json"
VECTOR_KEYS_FILE_WITHOUT_THE_BUNDLE_KEY = VECTORS / "signing_keys" / "development_without_the_bundle_key.json"
ANOTHER_SERVER_KEYS_FILE = VECTORS / "signing_keys" / "another_server.json"
# The server the development keys belong to.
DEVELOPMENT_SERVER = "development"
DEVELOPMENT_OPERATOR = "Iltero conformance vectors"
# The key the development server signs every document of the vectors with but the served bundles and scanner check
# mappings, which two other keys signed. The file lists several active keys only so that the cases can use them.
SERVER_KEY_ID = "dev-server-signing-key"
# The keys that followed it, one after the other: each signs again what the one before it signed once that is revoked.
SUCCESSOR_KEY_ID = "dev-server-signing-key-successor"
SECOND_SUCCESSOR_KEY_ID = "dev-server-signing-key-second-successor"
# The second server, and the name its file gives its operator.
OPERATOR_SERVER = "iltero.operator.example"
SAMPLE_OPERATOR = "Example Operator"
# The second server's key: a document it signs names that server.
OPERATOR_KEY_ID = "dev-operator-signing-key"


def vector_signing_keys() -> Mapping[str, SigningKey]:
    """The development keys of ``signing_keys/development.json``, by key id."""
    return read_signing_keys_file(VECTOR_SIGNING_KEYS_FILE.read_bytes(), development=True).keys


def vector_signing_keys_file_digest() -> str:
    """The digest of the signing keys file a stage of a vector record checked the server's bundle against."""
    return digest(VECTOR_SIGNING_KEYS_FILE.read_bytes())


def active_key_entry(public_key_der: bytes, *, key_id: str, valid_from: str) -> dict[str, Any]:
    """The entry, in a signing keys file, of an active key whose SubjectPublicKeyInfo DER bytes are
    ``public_key_der``."""
    return {
        "key_id": key_id,
        "algorithm": "ES256",
        "public_key": base64.b64encode(public_key_der).decode("ascii"),
        "spki_sha256": digest(public_key_der),
        "status": "active",
        "valid_from": valid_from,
        "retired_at": None,
        "revoked_at": None,
        "revocation_reason": None,
    }


def signing_keys_file(
    entries: Sequence[Mapping[str, Any]],
    *,
    issued_at: str,
    operator: str = DEVELOPMENT_OPERATOR,
    server: str = DEVELOPMENT_SERVER,
) -> dict[str, Any]:
    """The signing keys file of ``server`` that lists ``entries``, in the order given, and has no expiry date."""
    return {
        "apiVersion": API_VERSION,
        "kind": SIGNING_KEYS_FILE_KIND,
        "operator": operator,
        "server": server,
        "issued_at": issued_at,
        "expires_at": None,
        "keys": list(entries),
    }
