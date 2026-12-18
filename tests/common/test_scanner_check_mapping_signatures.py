"""Every signature on a scanner check mapping that a vector holds verifies with the key the vector names, unless the
vector is meant to carry a bad one (the refused descriptor cases, which this test does not read)."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.serialization import load_der_public_key

from iltero_schemas.signing.signature import (
    SCANNER_CHECK_MAPPING_SIGNING_SCOPE,
    from_base64url,
    signing_input,
    split_raw_signature,
)
from iltero_schemas.vectors.vector_signing_keys import scanner_check_mapping_keys, vector_signing_keys
from tests.conftest import VECTORS

# The development keys the vectors sign with: the one that signs the sample servers' bundles and mappings, and the one
# that signs the sample descriptor of its own file.
KEYS = {**vector_signing_keys(), **scanner_check_mapping_keys()}
DESCRIPTORS_FOLDER = "scanner_check_mapping_descriptors"
# The refused descriptor cases hold bad signatures on purpose.
BAD_ON_PURPOSE_FOLDER = "scanner_check_mapping_descriptors_invalid"
VECTOR_FILES = sorted(
    path
    for path in VECTORS.rglob("*.json")
    if path.name != "digests.json" and BAD_ON_PURPOSE_FOLDER not in path.relative_to(VECTORS).parts
)
# The number of served mapping entries the vectors name; a vector that adds or drops one changes it here.
SERVED_ENTRIES = 24


def _verifies(key_id: str, mapping_digest: str, signature: str) -> bool:
    key = load_der_public_key(KEYS[key_id].public_key_der)
    assert isinstance(key, ec.EllipticCurvePublicKey)
    r, s = split_raw_signature(from_base64url(signature))
    signed = signing_input(key_id=key_id, scope=SCANNER_CHECK_MAPPING_SIGNING_SCOPE, payload={"digest": mapping_digest})
    try:
        key.verify(encode_dss_signature(r, s), signed, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return False
    return True


def _served_entries(value: Any) -> Iterator[dict[str, Any]]:
    """Every entry of a record that names a served scanner check mapping."""
    if isinstance(value, dict):
        if value.get("origin") == "served":
            yield value
        for item in value.values():
            yield from _served_entries(item)
    elif isinstance(value, list):
        for item in value:
            yield from _served_entries(item)


def _is_descriptor(path: Path) -> bool:
    return path.relative_to(VECTORS).parts[0] == DESCRIPTORS_FOLDER


@pytest.mark.parametrize("path", [path for path in VECTOR_FILES if _is_descriptor(path)], ids=lambda path: path.name)
def test_the_signature_of_a_sample_descriptor_verifies_over_the_digest_of_its_mapping(path: Path) -> None:
    document = json.loads(path.read_text(encoding="utf-8"))
    assert _verifies(document["key_id"], document["digest"], document["signature"])


@pytest.mark.parametrize("path", VECTOR_FILES, ids=lambda path: path.relative_to(VECTORS).as_posix())
def test_the_signature_of_each_served_scanner_check_mapping_a_vector_names_verifies(path: Path) -> None:
    for entry in _served_entries(json.loads(path.read_text(encoding="utf-8"))):
        assert entry["signature"] is not None, entry["digest"]
        assert _verifies(entry["key_id"], entry["digest"], entry["signature"]), entry["digest"]


def test_the_vectors_name_served_scanner_check_mappings_to_check() -> None:
    names = sum(1 for path in VECTOR_FILES for _ in _served_entries(json.loads(path.read_text(encoding="utf-8"))))
    assert names == SERVED_ENTRIES
