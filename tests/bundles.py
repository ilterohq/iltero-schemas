"""The assertion bundle the bundle tests share: the starter assertions built and signed under one test key, and
the files and descriptors built from it."""

from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Mapping
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from iltero_schemas.assertions.paths import SHIPPED_DOCUMENTS
from iltero_schemas.bundle import descriptor, signing_input, unsigned_bundle
from iltero_schemas.bundle.build import SIGNATURES, signatures_file, tarball
from iltero_schemas.canonical import digest
from iltero_schemas.models.common.bundle import BundleDescriptor
from iltero_schemas.signing.signature import P256_ORDER
from iltero_schemas.trust import SigningKey, read_signing_keys_file

SOURCES = [path.read_text(encoding="utf-8") for path in SHIPPED_DOCUMENTS.values()]
KEY_ID = "iltero-signing-test"
MINIMUM_CLI_VERSION = "0.2.0"
# One key for every bundle test: nothing here depends on which key it is.
PRIVATE_KEY = ec.generate_private_key(ec.SECP256R1())


def bundle_keys(status: str = "active") -> Mapping[str, SigningKey]:
    der = PRIVATE_KEY.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    dates: dict[str, Any] = {
        "active": {},
        "retired": {"retired_at": "2026-10-01T00:00:00Z"},
        "revoked": {"revoked_at": "2026-10-01T00:00:00Z", "revocation_reason": "compromised"},
    }[status]
    entry = {
        "key_id": KEY_ID,
        "algorithm": "ES256",
        "public_key": base64.b64encode(der).decode("ascii"),
        "spki_sha256": "sha256:" + hashlib.sha256(der).hexdigest(),
        "status": status,
        "valid_from": "2026-09-01T00:00:00Z",
        "retired_at": None,
        "revoked_at": None,
        "revocation_reason": None,
        **dates,
    }
    document = {
        "apiVersion": "iltero.com/v1",
        "kind": "SigningKeys",
        "operator": "Example Operator",
        "server": "iltero.example",
        "issued_at": "2026-12-01T00:00:00Z",
        "expires_at": None,
        "keys": [entry],
    }
    return read_signing_keys_file(json.dumps(document).encode(), development=False).keys


def raw_signature(der_signature: bytes) -> bytes:
    """A DER-encoded ECDSA signature, as signing services return it, written as r then low-S s, 32 bytes each."""
    r, s = decode_dss_signature(der_signature)
    return r.to_bytes(32, "big") + min(s, P256_ORDER - s).to_bytes(32, "big")


def high_s_signature(signature: bytes) -> bytes:
    """The same signature with s replaced by order - s: still valid ECDSA, but not the one form accepted."""
    s = int.from_bytes(signature[32:], "big")
    return signature[:32] + (P256_ORDER - s).to_bytes(32, "big")


BUNDLE = unsigned_bundle(SOURCES, minimum_cli_version=MINIMUM_CLI_VERSION)
SIGNED = signing_input(BUNDLE, key_id=KEY_ID)
SIGNATURE = raw_signature(PRIVATE_KEY.sign(SIGNED, ec.ECDSA(hashes.SHA256())))
DESCRIPTOR = descriptor(BUNDLE, key_id=KEY_ID, signature=SIGNATURE)
TARBALL = base64.b64decode(DESCRIPTOR.tarball)
FIRST_MODULE = f"{BUNDLE.members[0].id}.rego"


def signed_files() -> dict[str, bytes]:
    return {**BUNDLE.files, SIGNATURES: signatures_file(SIGNED, SIGNATURE)}


def serving(files: Mapping[str, bytes]) -> BundleDescriptor:
    """The genuine descriptor, serving a tarball of ``files`` instead of its own."""
    packed = tarball(files)
    document = DESCRIPTOR.model_dump(by_alias=True)
    return BundleDescriptor.model_validate(
        {**document, "tarball": base64.b64encode(packed).decode("ascii"), "tarball_digest": digest(packed)}
    )


def changed_module() -> dict[str, bytes]:
    """The signed files with one module changed in a way that still compiles."""
    files = signed_files()
    return {**files, FIRST_MODULE: files[FIRST_MODULE] + b"\n# changed\n"}
