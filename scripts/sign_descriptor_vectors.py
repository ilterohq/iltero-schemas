"""Sign the sample served scanner check mapping again, with the same development key as before.

``refresh_vectors.py`` signs nothing; this script signs ``vectors/scanner_check_mappings/iac/served_catalog.json``
with a development key worked out from its key id (``vector_keys.py``), so signing an unchanged mapping again changes
nothing. The key is listed in ``vectors/signing_keys/development.json``. It writes the signed
descriptor to ``vectors/scanner_check_mapping_descriptors/iac/served_catalog.json`` and every refusal case whose value
is derived from the signature. Run ``refresh_vectors.py`` afterwards to update the digests.

Usage: python scripts/sign_descriptor_vectors.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from es256 import HALF, verify_es256
from vector_keys import VectorKey

from iltero_schemas.scanner_check_mappings.iac.descriptor import (
    check_scanner_check_mapping_descriptor,
    descriptor,
    signing_input,
)
from iltero_schemas.signing.signature import P256_ORDER, base64url, from_base64url
from iltero_schemas.vectors.vector_signing_keys import vector_signing_keys

ROOT = Path(__file__).resolve().parent.parent
VECTORS = ROOT / "src" / "iltero_schemas" / "vectors"
MAPPING = VECTORS / "scanner_check_mappings" / "iac" / "served_catalog.json"
DESCRIPTOR = VECTORS / "scanner_check_mapping_descriptors" / "iac" / "served_catalog.json"
CASES = VECTORS / "scanner_check_mapping_descriptors_invalid" / "iac" / "cases.json"
KEY_ID = "dev-scanner-check-mapping-vectors"
BASE64URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def _write(path: Path, document: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _signature_cases(written: str) -> dict[str, str]:
    """The signature each signature-derived refusal case sets, by case name, from the sample's own signature."""
    raw = from_base64url(written)
    s = int.from_bytes(raw[HALF:], "big")
    # 64 bytes leave four spare bits in the last character: setting the lowest spells the same bytes another way.
    respelled = written[:-1] + BASE64URL_ALPHABET[BASE64URL_ALPHABET.index(written[-1]) | 1]
    return {
        "descriptor_with_a_signature_in_its_high_s_form": base64url(
            raw[:HALF] + (P256_ORDER - s).to_bytes(HALF, "big")
        ).decode("ascii"),
        "descriptor_with_a_signature_whose_r_is_zero": base64url(bytes(HALF) + raw[HALF:]).decode("ascii"),
        "descriptor_with_a_signature_spelled_another_way": respelled,
        "descriptor_with_a_signature_written_with_padding": written[:-2] + "==",
    }


def main() -> int:
    key = VectorKey(KEY_ID)
    mapping = json.loads(MAPPING.read_text(encoding="utf-8"))
    signed = descriptor(mapping, key_id=KEY_ID, signature=key.sign(signing_input(mapping, key_id=KEY_ID)))
    written = signed.model_dump(mode="json", by_alias=True)
    # The signer checks its own output, as a server does before it serves a descriptor.
    checked = check_scanner_check_mapping_descriptor(signed, vector_signing_keys())
    if not verify_es256(key.public_der, checked.signed, checked.signature):
        raise ValueError(f"the descriptor's signature does not verify with {KEY_ID}")
    _write(DESCRIPTOR, written)
    derived = _signature_cases(written["signature"])
    cases = json.loads(CASES.read_text(encoding="utf-8"))
    for case in cases:
        if case["name"] in derived:
            case["set"] = {"/signature": derived[case["name"]]}
    missing = set(derived) - {case["name"] for case in cases}
    if missing:
        print(f"{CASES} has no case {', '.join(sorted(missing))}", file=sys.stderr)
        return 1
    _write(CASES, cases)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
