"""The admission decision vectors: where they are, and how a case gives its inputs.

``admission/image/cases.json`` holds the cases of ``admit_image``. Each case names the image asked about
(``image_digest``) and gives, as JSON documents, the attached build record's manifest (``manifest``), the record the
manifest's first layer names (``record_vector``, a path under ``records/``, or ``record``, the document itself) and the
run statement's envelope the second layer names (``run_statement``). The bytes of each document are its canonical JSON
(RFC 8785), which the manifest's layer digests and sizes are taken from, and ``trust_set`` names the trust set of
``run_statements_valid/trust_sets.json`` the statement is checked under. ``expectations`` is the JSON form of
``AdmissionExpectations``, and ``expected`` every field of the decision the case gives.
"""

from __future__ import annotations

from typing import Any

from iltero_schemas.admission import AdmissionExpectations
from iltero_schemas.canonical import canonical_bytes
from iltero_schemas.vectors.paths import VECTORS

__all__ = ["ADMISSION_CASES", "case_inputs", "expectations_of"]

ADMISSION_CASES = VECTORS / "admission" / "image" / "cases.json"


def expectations_of(document: dict[str, Any]) -> AdmissionExpectations:
    """The expectations ``document`` writes in JSON: its sets as lists, and ``null`` for a field left open. Read as JSON
    is, so a list gives a set; every other rule of the model holds."""
    return AdmissionExpectations.model_validate_json(canonical_bytes(document))


def case_inputs(case: dict[str, Any]) -> tuple[bytes, bytes, bytes]:
    """The manifest, the record and the run statement of ``case``, as the bytes ``admit_image`` takes."""
    record = (
        (VECTORS / "records" / case["record_vector"]).read_bytes()
        if "record_vector" in case
        else canonical_bytes(case["record"])
    )
    return canonical_bytes(case["manifest"]), record, canonical_bytes(case["run_statement"])
