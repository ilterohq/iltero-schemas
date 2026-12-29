"""Write the sample signing keys files.

- ``vectors/signing_keys/development.json``: the file of the development server, with every key the vectors are signed
  with. Its key ``dev-signing-key-vectors``, which signed the served bundles, is kept as the file lists it; every other
  is worked out from its id (``vector_keys.py``), so writing the file again changes nothing.
- ``vectors/signing_keys/development_issued_later.json``: that file as the server issues it again once a new key is
  added, for a reader that holds a later issue than the one the records name.
- ``vectors/signing_keys/development_without_the_bundle_key.json``: the development server's file without the key that
  signed the served bundles, for a reader whose file does not list it.
- ``vectors/signing_keys/another_server.json``: the file of a second server, for the cases of a document it signed.
- ``vectors/signing_keys/self_hosted_server.json``: the file of a self-hosted server whose keys are not development
  keys. It is written only when it is missing, with new P-256 keys whose private halves are forgotten: nothing is signed
  with them.

Usage: python scripts/write_trust_vectors.py
"""

from __future__ import annotations

import json
from importlib.resources.abc import Traversable
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from vector_keys import VectorKey

from iltero_schemas.trust import file_history_problems, read_signing_keys_file
from iltero_schemas.vectors.vector_signing_keys import (
    ANOTHER_SERVER_KEYS_FILE,
    LATER_VECTOR_SIGNING_KEYS_FILE,
    OPERATOR_KEY_ID,
    OPERATOR_SERVER,
    SAMPLE_OPERATOR,
    SECOND_SUCCESSOR_KEY_ID,
    SERVER_KEY_ID,
    SUCCESSOR_KEY_ID,
    VECTOR_KEYS_FILE_WITHOUT_THE_BUNDLE_KEY,
    VECTOR_SIGNING_KEYS_FILE,
    active_key_entry,
    signing_keys_file,
)

ROOT = Path(__file__).resolve().parent.parent
SELF_HOSTED_SERVER_FILE = ROOT / "src" / "iltero_schemas" / "vectors" / "signing_keys" / "self_hosted_server.json"
# The key that signed the sample served bundles, and when the development file that lists it was issued.
BUNDLE_KEY_ID = "dev-signing-key-vectors"
ISSUED_AT = "2026-09-01T00:00:00Z"
# When the status of the first keys and of their successors began. A successor's begins after the runs whose statements
# it signs again ended, and before the key it replaces is revoked; a file may list a key whose status begins later.
FIRST_VALID_FROM = "2026-01-01T00:00:00Z"
SUCCESSOR_VALID_FROM = "2026-11-26T00:00:00Z"
# Each key by its id, with when its status began. The file keeps every key the server signed with, so what each signed
# still verifies.
Key = tuple[str, str]
DEVELOPMENT_KEYS: tuple[Key, ...] = (
    ("dev-scanner-check-mapping-vectors", "2026-11-01T00:00:00Z"),
    (SERVER_KEY_ID, FIRST_VALID_FROM),
    (SUCCESSOR_KEY_ID, SUCCESSOR_VALID_FROM),
    (SECOND_SUCCESSOR_KEY_ID, "2026-11-28T00:00:00Z"),
)
ANOTHER_SERVER_KEYS: tuple[Key, ...] = ((OPERATOR_KEY_ID, FIRST_VALID_FROM),)
# The self-hosted server's one key.
SELF_HOSTED_KEY_ID = "operator-signing-key"
# When the self-hosted server's key's status began and its file was issued.
VALID_FROM = "2026-11-24T00:00:00Z"
NEW_KEY_ID = "dev-signing-key-new"
NEW_KEY_VALID_FROM = "2026-09-15T00:00:00Z"


def _new_public_key() -> bytes:
    """The SubjectPublicKeyInfo DER bytes of a new P-256 key, whose private half is forgotten."""
    return (
        ec.generate_private_key(ec.SECP256R1())
        .public_key()
        .public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    )


def _bytes(document: Any) -> bytes:
    return (json.dumps(document, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def self_hosted_server() -> bytes:
    """The self-hosted server's file, read back as its reader reads it."""
    entries = [active_key_entry(_new_public_key(), key_id=SELF_HOSTED_KEY_ID, valid_from=VALID_FROM)]
    written = _bytes(signing_keys_file(entries, issued_at=VALID_FROM, operator=SAMPLE_OPERATOR, server=OPERATOR_SERVER))
    read_signing_keys_file(written, development=False)
    return written


def _entries(keys: tuple[Key, ...]) -> list[dict[str, Any]]:
    return [
        active_key_entry(VectorKey(key_id).public_der, key_id=key_id, valid_from=valid_from)
        for key_id, valid_from in keys
    ]


def _in_key_order(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(entries, key=lambda entry: str(entry["key_id"]))


def development(listed: bytes) -> bytes:
    """The development server's file, given ``listed``, the file as it is, for its bundle key."""
    bundle_key = next(entry for entry in json.loads(listed)["keys"] if entry["key_id"] == BUNDLE_KEY_ID)
    written = _bytes(signing_keys_file(_in_key_order([bundle_key, *_entries(DEVELOPMENT_KEYS)]), issued_at=ISSUED_AT))
    read_signing_keys_file(written, development=True)
    return written


def development_issued_later(earlier: bytes) -> bytes:
    """The development server's file ``earlier`` issued again with a new key, which must keep its history."""
    added = _entries(((NEW_KEY_ID, NEW_KEY_VALID_FROM),))
    entries = _in_key_order([*json.loads(earlier)["keys"], *added])
    written = _bytes(signing_keys_file(entries, issued_at=NEW_KEY_VALID_FROM))
    problems = file_history_problems(
        read_signing_keys_file(earlier, development=True), read_signing_keys_file(written, development=True)
    )
    if problems:
        raise ValueError("; ".join(problems))
    return written


def development_without_the_bundle_key() -> bytes:
    """The development server's file without the key that signed the served bundles."""
    written = _bytes(signing_keys_file(_in_key_order(_entries(DEVELOPMENT_KEYS)), issued_at=ISSUED_AT))
    read_signing_keys_file(written, development=True)
    return written


def another_server() -> bytes:
    """The second server's file."""
    written = _bytes(
        signing_keys_file(
            _entries(ANOTHER_SERVER_KEYS), issued_at=FIRST_VALID_FROM, operator=SAMPLE_OPERATOR, server=OPERATOR_SERVER
        )
    )
    read_signing_keys_file(written, development=True)
    return written


def files() -> dict[Traversable, bytes]:
    """Every file but the self-hosted server's, as written now."""
    issued = development(VECTOR_SIGNING_KEYS_FILE.read_bytes())
    return {
        VECTOR_SIGNING_KEYS_FILE: issued,
        LATER_VECTOR_SIGNING_KEYS_FILE: development_issued_later(issued),
        VECTOR_KEYS_FILE_WITHOUT_THE_BUNDLE_KEY: development_without_the_bundle_key(),
        ANOTHER_SERVER_KEYS_FILE: another_server(),
    }


def main() -> int:
    for path, written in files().items():
        Path(str(path)).write_bytes(written)
    if not SELF_HOSTED_SERVER_FILE.exists():
        SELF_HOSTED_SERVER_FILE.write_bytes(self_hosted_server())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
