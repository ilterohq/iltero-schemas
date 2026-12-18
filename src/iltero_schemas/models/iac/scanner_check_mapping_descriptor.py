"""``ScannerCheckMappingDescriptor`` v1: a scanner check mapping the server serves, signed.

A scanner check mapping says which check of which scanner decides which assertion. In a run the server opens, the
stages apply only the mapping the server serves. The descriptor carries that mapping as a JSON object, its digest, the
key that signed it and the signature. A tool checks it with ``check_scanner_check_mapping_descriptor`` and verifies
the signature before it reads any scanner result with the mapping. The record then names the mapping by its digest,
the digest of this descriptor, the key id and the signature. A run applies only the mapping fixed when the server
opened it.
"""

from __future__ import annotations

import math
from typing import Annotated, Any, Final, Literal

from pydantic import Field, model_validator

from iltero_schemas.canonical import CanonicalizationError, canonical_bytes
from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.fields import Digest, Identifier
from iltero_schemas.signing.signature import SIGNATURE_BYTES

__all__ = ["DESCRIPTOR_KIND", "MAX_SERVED_SCANNER_CHECK_MAPPING_BYTES", "ScannerCheckMappingDescriptor", "Signature"]

DESCRIPTOR_KIND: Final = "ScannerCheckMappingDescriptor"
# A catalog mapping holds an entry for each assertion the server serves: far more than a project's file, whose YAML
# is capped at the size of one document.
MAX_SERVED_SCANNER_CHECK_MAPPING_BYTES: Final = 8 * 1024 * 1024
# The characters of a 64-byte signature in base64url with no padding: four for every three bytes, the last rounded up.
_SIGNATURE_CHARACTERS = math.ceil(SIGNATURE_BYTES * 4 / 3)
# The raw r then s of an ES256 signature, in base64url with no padding.
Signature = Annotated[
    str, Field(min_length=_SIGNATURE_CHARACTERS, max_length=_SIGNATURE_CHARACTERS, pattern=r"^[A-Za-z0-9_-]+$")
]


class ScannerCheckMappingDescriptor(StrictModel):
    """A scanner check mapping as the server serves it: the mapping, its digest, the signing key and the signature."""

    api_version: Literal["iltero.com/v1"] = Field(alias="apiVersion")
    """The version of the document format, always ``iltero.com/v1``."""
    kind: Literal["ScannerCheckMappingDescriptor"]
    """Always ``ScannerCheckMappingDescriptor``, which tells this document apart from other kinds."""
    mapping: dict[str, Any]
    """The served scanner check mapping document, as a JSON object of at most 8 MiB of canonical JSON."""
    digest: Digest
    """The digest of the mapping's canonical JSON, which the signature covers."""
    key_id: Identifier
    """The id of the key that signed the mapping: a key of the trust set held for signing check definitions."""
    algorithm: Literal["ES256"]
    """Always ``ES256``: the Elliptic Curve Digital Signature Algorithm (ECDSA) with the P-256 curve and SHA-256."""
    signature: Signature
    """The signature over a JSON Web Signature header and a payload naming the mapping's digest, as base64url text
    with no padding, in its low-S form; a reader verifies it with the signing key's public key."""

    @model_validator(mode="after")
    def _within_its_size(self) -> ScannerCheckMappingDescriptor:
        try:
            size = len(canonical_bytes(self.mapping))
        except (CanonicalizationError, RecursionError):
            raise ValueError("the mapping is a JSON object that has a canonical form") from None
        if size > MAX_SERVED_SCANNER_CHECK_MAPPING_BYTES:
            raise ValueError(f"the mapping is at most {MAX_SERVED_SCANNER_CHECK_MAPPING_BYTES} bytes of canonical JSON")
        return self
