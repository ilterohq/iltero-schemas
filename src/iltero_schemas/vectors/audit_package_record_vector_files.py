"""The files of a run of a population vector made of record vectors: its record, the other accepted records of its
unit (held by the package, given beside it, or neither) and the package that lists them.

Like ``audit_package_run_inputs``, this module is for reproducing the vectors, not for verifying a package.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from iltero_schemas.audit_package import (
    VerifiedAuditPackageStatement,
    audit_package_payload,
    other_record_path,
    record_store_key,
)
from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.models.common.audit_package import AuditPackagePredicate, PackageFile
from iltero_schemas.trust import SigningKey
from iltero_schemas.vectors.audit_package_run_inputs import changed_byte, sample_package_statement
from iltero_schemas.vectors.earlier_records import earlier_records_by_digest, replaced_records_by_digest
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.plans import set_pointer
from iltero_schemas.vectors.vector_run_statement_cases import case_record

__all__ = [
    "OTHER_RECORDS",
    "RECORDS",
    "changed_record",
    "other_records_of",
    "package_read_without_checking_a_signature",
]

RECORDS = VECTORS / "records"
OTHER_RECORDS = (
    "in_the_package",
    "in_the_package_without_the_replaced_ones",
    "not_held",
    "given_beside",
    "given_beside_with_a_changed_byte",
)


def other_records_of(entry: Mapping[str, Any]) -> tuple[dict[str, bytes], dict[str, bytes]]:
    """The other accepted records of the unit of a ``record_vectors`` run ``entry``, as ``entry["other_records"]``
    says: the files the package holds, by path, and the files given beside it, by store key. They are the records of
    the stages before the latest of the record the run statement names: the record vector's own, or the changed record
    when the entry signs a statement for it, and the records ``entry["replaced"]`` describes (``earlier_records.
    replaced_records_by_digest``), which ``in_the_package_without_the_replaced_ones`` leaves out. A run with no run
    statement has none."""
    if entry["other_records"] not in OTHER_RECORDS:
        raise RuntimeError(
            f"a run holds its other records in one of the ways of OTHER_RECORDS, not {entry['other_records']}"
        )
    if not entry["with_run_statement"] or entry["other_records"] == "not_held":
        return {}, {}
    named = {"record": entry["record"], **({"record_set": entry["record_set"]} if entry["statement_envelope"] else {})}
    car = case_record(named)
    others = earlier_records_by_digest(car)
    if entry["other_records"] != "in_the_package_without_the_replaced_ones":
        others |= replaced_records_by_digest(car, entry["replaced"])
    if entry["other_records"] in ("in_the_package", "in_the_package_without_the_replaced_ones"):
        return {other_record_path(entry["run_id"], car.unit, record): data for record, data in others.items()}, {}
    changed = entry["other_records"] == "given_beside_with_a_changed_byte"
    return {}, {
        record_store_key(entry["run_id"], record): changed_byte(data) if changed and number == 0 else data
        for number, (record, data) in enumerate(others.items())
    }


def changed_record(entry: Mapping[str, Any]) -> bytes:
    """The bytes of the record vector ``entry["record"]`` with each JSON Pointer of ``entry["record_set"]`` set; the
    vector's own bytes when none is."""
    data: bytes = (RECORDS / entry["record"]).read_bytes()
    if not entry["record_set"]:
        return data
    document = json.loads(data)
    for pointer, value in entry["record_set"].items():
        set_pointer(document, pointer, value)
    return canonical_bytes(document)


def package_read_without_checking_a_signature(
    files: Mapping[str, bytes], predicate: AuditPackagePredicate
) -> VerifiedAuditPackageStatement[SigningKey]:
    """The signed-kind statement that lists ``files`` under ``predicate``, taken as read without any signature being
    checked, because the vectors made of record vectors have no key to sign with. A package made from it reads as
    signed."""
    listed = [
        PackageFile.model_validate(
            {
                "name": name,
                "digest": {"sha256": digest(data).removeprefix("sha256:")},
                "annotations": {"size": len(data)},
            }
        )
        for name, data in sorted(files.items())
    ]
    payload = audit_package_payload(listed, predicate)
    return VerifiedAuditPackageStatement(
        payload.statement, payload.payload, payload.digest, sample_package_statement().key
    )
