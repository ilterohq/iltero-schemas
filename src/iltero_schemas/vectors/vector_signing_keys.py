"""The development keys the conformance vectors' served bundles are read back under, which no shipped trust set accepts.

``VECTOR_SIGNING_KEYS_FILE`` is the development trust file, ``signing_keys/development.json``, which holds the key of
the served bundles and whose digest every vector record's stages name. ``SCANNER_CHECK_MAPPING_KEYS_FILE`` is the
development trust file of the key that signed the sample served scanner check mapping,
``signing_keys/scanner_check_mappings.json``: kept apart, so signing that mapping again never changes the records.
``DEVELOPMENT_SERVER`` is the server the development keys belong to.
None of these keys is secret: anyone can sign with them, so they check the vectors only and no real document.
``vector_signing_keys`` reads the keys of ``signing_keys/development.json``, by key id: the keys every reader of the
records and their served bundles trusts. ``scanner_check_mapping_keys`` reads the scanner check mapping key, which
only the checks of the sample descriptor trust.
``vector_trust_data_digest`` gives the digest of the trust data a stage of a vector record checked the server's
bundle against.
``active_key_entry`` writes the trust file entry of an active key.
``scanner_check_mapping_keys_file`` writes the trust file of the scanner check mapping key.
"""

from __future__ import annotations

import base64
from collections.abc import Mapping
from typing import Any

from iltero_schemas.canonical.common.encoding import digest
from iltero_schemas.models.common.base import API_VERSION
from iltero_schemas.trust import TRUST_FILE_KIND, KeyPurpose, SigningKey, parse_signing_keys, trust_data_digest
from iltero_schemas.vectors.paths import VECTORS

__all__ = [
    "DEVELOPMENT_SERVER",
    "SCANNER_CHECK_MAPPING_KEYS_FILE",
    "VECTOR_SIGNING_KEYS_FILE",
    "active_key_entry",
    "scanner_check_mapping_keys",
    "scanner_check_mapping_keys_file",
    "vector_signing_keys",
    "vector_trust_data_digest",
]

VECTOR_SIGNING_KEYS_FILE = VECTORS / "signing_keys" / "development.json"
SCANNER_CHECK_MAPPING_KEYS_FILE = VECTORS / "signing_keys" / "scanner_check_mappings.json"
# The server the development keys belong to.
DEVELOPMENT_SERVER = "development"


def vector_signing_keys() -> Mapping[str, SigningKey]:
    """The development keys of ``signing_keys/development.json``, by key id."""
    return parse_signing_keys(VECTOR_SIGNING_KEYS_FILE.read_bytes(), development=True)


def scanner_check_mapping_keys() -> Mapping[str, SigningKey]:
    """The development key of ``signing_keys/scanner_check_mappings.json``, which signed the sample served scanner
    check mapping, by key id."""
    return parse_signing_keys(SCANNER_CHECK_MAPPING_KEYS_FILE.read_bytes(), development=True)


def vector_trust_data_digest() -> str:
    """The digest of the trust data a stage of a vector record checked the server's bundle against: the development
    keys' file alone, with no operator trust file."""
    return trust_data_digest(digest(VECTOR_SIGNING_KEYS_FILE.read_bytes()), None)


def active_key_entry(
    public_key_der: bytes, *, key_id: str, purpose: KeyPurpose, server: str, valid_from: str
) -> dict[str, Any]:
    """The trust file entry of an active key whose SubjectPublicKeyInfo DER bytes are ``public_key_der``."""
    return {
        "key_id": key_id,
        "algorithm": "ES256",
        "public_key": base64.b64encode(public_key_der).decode("ascii"),
        "spki_sha256": digest(public_key_der),
        "purpose": purpose,
        "server": server,
        "status": "active",
        "valid_from": valid_from,
        "retired_at": None,
        "revoked_at": None,
        "revocation_reason": None,
    }


def scanner_check_mapping_keys_file(entry: dict[str, Any]) -> dict[str, Any]:
    """The trust file ``signing_keys/scanner_check_mappings.json`` holding only ``entry``, the key that signs the
    sample served scanner check mapping."""
    return {"apiVersion": API_VERSION, "kind": TRUST_FILE_KIND, "keys": [entry]}
