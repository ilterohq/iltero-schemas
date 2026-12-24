"""The development keys that sign the conformance vectors: the same key, and the same signatures, on every run.

Each private key is worked out from its key id, so anyone can make it: it is no secret, and its signature proves
nothing outside the vectors. Only a development key, one whose id starts ``dev-``, is ever made. Iltero's signing keys
file (``trust/signing-keys.json``) and an operator's trust file refuse every such key; the files under
``vectors/signing_keys/`` list them for checking the vectors only. The key of the sample served bundles,
``dev-signing-key-vectors``, is not made here. Signing follows RFC 6979, which gives one input one signature, so
signing the vectors again changes only those whose content changed.
"""

from __future__ import annotations

import hashlib

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from es256 import HALF

from iltero_schemas.signing.signature import P256_ORDER, normalized_signature
from iltero_schemas.trust import DEVELOPMENT_KEY_PREFIX

# What every key is worked out from, before its key id.
_KEY_LABEL = "iltero-schemas conformance vector key: "


class VectorKey:
    """The P-256 development key of the vectors named ``key_id``; ``ValueError`` when the id is not a development
    key's."""

    def __init__(self, key_id: str) -> None:
        if not key_id.startswith(DEVELOPMENT_KEY_PREFIX):
            raise ValueError(f"{key_id}: only a development key ({DEVELOPMENT_KEY_PREFIX}…) may sign the vectors")
        seed = int.from_bytes(hashlib.sha256(f"{_KEY_LABEL}{key_id}".encode()).digest(), "big")
        # A P-256 private key is a number from 1 to the order less one.
        self._key = ec.derive_private_key(seed % (P256_ORDER - 1) + 1, ec.SECP256R1())
        self.public_der = self._key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )

    def sign(self, data: bytes) -> bytes:
        """The raw ``r‖s`` signature of ``data``, in its low-S form."""
        r, s = decode_dss_signature(self._key.sign(data, ec.ECDSA(hashes.SHA256(), deterministic_signing=True)))
        return normalized_signature(r.to_bytes(HALF, "big") + s.to_bytes(HALF, "big"))
