"""The inputs of the audit package run cases (``vectors/audit_package_runs/cases.json``) and what each gives.

The cases build their inputs from the sample audit package (``vectors/audit_packages``): its signed statement, the run
statement and the record it holds. A case names the paths the package lists, what was read of each unit folder's
record, or the cited files the package holds, and the changes to the sample's package statement it is checked
against. ``packaged_runs_of``, ``run_problems_of`` and ``cited_files_of`` give what each function returns for a case,
as the JSON the case file holds.

This module builds the verified statement types without checking any signature, only to reproduce the vectors. It must
never be used to verify a package: a reader verifies with ``verify_audit_package_statement`` and
``verify_run_statement``.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from iltero_schemas.audit_package import (
    MAX_OTHER_RECORD_BYTES,
    PackagedRun,
    ReadAuditPackage,
    RecordNotRead,
    RecordRead,
    VerifiedAuditPackageStatement,
    cited_file_store_key,
    cited_files,
    given_files_not_cited,
    other_record_path,
    packaged_runs,
    read_audit_package_statement,
    read_envelope,
    run_problems,
    server_files,
)
from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.models.common.audit_package import AuditPackagePredicate, AuditPackageStatement, PackageFile
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.run_statement import RecordListing, RunStatement
from iltero_schemas.statement import RecordComparison, VerifiedRunStatement, read_run_statement
from iltero_schemas.statement import read_envelope as read_run_statement_envelope
from iltero_schemas.trust import SigningKey
from iltero_schemas.vectors.earlier_records import NOT_A_RECORD, earlier_records_by_digest
from iltero_schemas.vectors.kept_files import kept_files_of
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.vector_run_statements import run_statement_vector_keys
from iltero_schemas.vectors.vector_trust_sets import AUDIT_PACKAGE_TRUST_SETS, vector_trust_sets

__all__ = [
    "CITING_RECORD",
    "RUN_FOLDER",
    "RUN_ID",
    "SAMPLE",
    "UNCITED_FILE",
    "UNCITED_FILE_PATH",
    "changed_byte",
    "cited_files_of",
    "given_files_of",
    "package_listing",
    "package_statement_with_cited_files",
    "packaged_runs_of",
    "run_problems_of",
    "sample_package_statement",
    "sample_record",
    "sample_record_digest",
    "sample_run_statement",
]

SAMPLE = VECTORS / "audit_packages"
RUN_ID = "0b9f3c52-6c1e-4d3a-9f0e-2a7d5b1c8e43"
RUN_FOLDER = f"runs/{RUN_ID}"


def sample_package_statement() -> VerifiedAuditPackageStatement[SigningKey]:
    """The sample package's signed statement, read without checking its signature: the cases check the functions that
    read a statement already verified."""
    data = (SAMPLE / "statements" / "valid.json").read_bytes()
    envelope = read_envelope(data)
    keys = vector_trust_sets(AUDIT_PACKAGE_TRUST_SETS)["development"]
    return VerifiedAuditPackageStatement(
        read_audit_package_statement(envelope.payload),
        envelope.payload,
        digest(envelope.payload),
        keys[envelope.key_id],
    )


def package_statement_with_cited_files() -> ReadAuditPackage:
    """The signed statement of the package that holds the sample run, its record and every file the record cites
    (``vectors/audit_package_with_cited_files``), read without checking its signature, as
    ``sample_package_statement`` is."""
    data = (VECTORS / "audit_package_with_cited_files" / "statement.json").read_bytes()
    envelope = read_envelope(data)
    keys = vector_trust_sets(AUDIT_PACKAGE_TRUST_SETS)["development"]
    return ReadAuditPackage(
        VerifiedAuditPackageStatement(
            read_audit_package_statement(envelope.payload),
            envelope.payload,
            digest(envelope.payload),
            keys[envelope.key_id],
        )
    )


def sample_run_statement() -> VerifiedRunStatement[SigningKey]:
    """The run statement of the sample package, read without checking its signature."""
    data = (SAMPLE / "files" / RUN_FOLDER / "run-statement.json").read_bytes()
    envelope = read_run_statement_envelope(data)
    statement: RunStatement = read_run_statement(envelope.payload)
    return VerifiedRunStatement(
        statement, envelope.payload, digest(envelope.payload), run_statement_vector_keys()[envelope.key_id]
    )


def sample_record() -> CAR:
    """The record of the sample package."""
    return CAR.model_validate(json.loads((SAMPLE / "files" / RUN_FOLDER / "units" / "root" / "car.json").read_bytes()))


def sample_record_digest() -> str:
    """The digest of the sample record, which the sample run statement lists as its unit's subject."""
    return sample_run_statement().statement.subject[0].record_digest


def _package_file(path: str, file_digest: str, size: int) -> PackageFile:
    return PackageFile.model_validate(
        {"name": path, "digest": {"sha256": file_digest.removeprefix("sha256:")}, "annotations": {"size": size}}
    )


def package_listing(
    files: Mapping[str, tuple[str, int]],
) -> ReadAuditPackage:
    """The sample package's statement listing exactly ``files``, each path with its digest and size, in sorted order."""
    sample = sample_package_statement()
    document = sample.statement.model_dump(mode="json", by_alias=True)
    document["subject"] = [_package_file(path, *files[path]).model_dump(mode="json") for path in sorted(files)]
    return ReadAuditPackage(
        VerifiedAuditPackageStatement(
            AuditPackageStatement.model_validate(document), sample.payload, sample.digest, sample.key
        )
    )


def _empty_files(paths: list[str]) -> dict[str, tuple[str, int]]:
    return {path: (digest(b""), 0) for path in paths}


def _run_json(packaged: PackagedRun) -> dict[str, Any]:
    return {
        "run_id": packaged.run_id,
        "statement_path": packaged.statement_path,
        "record_paths": packaged.record_paths,
        "other_record_paths": {
            unit: [file.name for file in files] for unit, files in packaged.other_record_files.items()
        },
        "other_file_paths": list(packaged.other_file_paths),
    }


def packaged_runs_of(case: Mapping[str, Any]) -> dict[str, Any]:
    """The runs and the server's files of the package that lists ``case["listed_paths"]``."""
    listing = package_listing(_empty_files(case["listed_paths"]))
    return {
        "runs": [_run_json(packaged) for packaged in packaged_runs(listing)],
        "server_files": [file.name for file in server_files(listing.verified)],
    }


def _record_read(unit_folder: Mapping[str, Any]) -> RecordRead | RecordNotRead:
    if unit_folder.get("not_read"):
        return RecordNotRead()
    listed_as: RecordListing = unit_folder["listed_as"]
    comparison = RecordComparison(sample_record_digest(), listed_as, None, [], [], [])
    return RecordRead(unit_folder["unit"], comparison, frozenset(unit_folder["cited_paths"]))


def _other_record_bytes(what: str, named: str) -> bytes:
    """The bytes of an other record file of a run problems case: ``the_record`` is the sample's own record ``named``
    (an earlier one or the one that counts); ``not_a_record`` bytes that are no record; ``too_large`` more bytes than a
    record may hold; ``fails_integrity`` the sample's record with its change digest forged; ``another_record`` the
    sample's record that counts, whatever the file is named."""
    if what == "not_a_record":
        return NOT_A_RECORD
    if what == "too_large":
        return b" " * (MAX_OTHER_RECORD_BYTES + 1)
    record = sample_record()
    counting = canonical_bytes(record.model_dump(mode="json", by_alias=True))
    if what == "the_record":
        return {**earlier_records_by_digest(record), digest(counting): counting}[named]
    if what == "fails_integrity":
        forged = json.loads(counting)
        forged["change"]["digest"] = "sha256:" + "e" * 64
        return canonical_bytes(forged)
    if what == "another_record":
        return counting
    raise RuntimeError(
        'an other record file of a case holds "the_record", "not_a_record", "too_large", "fails_integrity" or '
        '"another_record"'
    )


def run_problems_of(case: Mapping[str, Any]) -> list[dict[str, str]]:
    """The problems of the run folder ``case["run_folder"]``, with the sample run statement unless
    ``case["has_run_statement"]`` is false, in the sample package with ``case["package"]``'s fields in place of its own.
    ``case["listed_records"]`` gives the digest the package lists for the record file of each unit folder,
    ``case["other_files"]`` the other files listed in the run folder (by the path under it), ``case["other_records"]``
    the other accepted records the package holds (each unit's files, each as the digest its name gives, the digest the
    package lists it by and what the file holds: ``the_record``, the sample's own record of that digest, or
    ``not_a_record``, bytes that are no record), and ``case["records"]`` what was read of each unit folder's record: its
    ``unit``, how the statement lists it (``listed_as``) and the paths it cites (``cited_paths``), or ``not_read``."""
    predicate = AuditPackagePredicate.model_validate(
        {**sample_package_statement().statement.predicate.model_dump(mode="json"), **case["package"]}
    )
    folder = f"runs/{case['run_folder']}"
    packaged = PackagedRun(
        case["run_folder"],
        f"{folder}/run-statement.json" if case["has_run_statement"] else None,
        {
            unit: _package_file(f"{folder}/units/{unit}/car.json", file_digest, 0)
            for unit, file_digest in case["listed_records"].items()
        },
        {
            unit: tuple(
                _package_file(other_record_path(case["run_folder"], unit, named), listed, 0)
                for named, listed, _ in files
            )
            for unit, files in case["other_records"].items()
        },
        tuple(f"{folder}/{path}" for path in case["other_files"]),
    )
    statement = sample_run_statement() if case["has_run_statement"] else None
    records = {unit: _record_read(read) for unit, read in case["records"].items()}
    files = {
        other_record_path(case["run_folder"], unit, named): _other_record_bytes(what, named)
        for unit, held in case["other_records"].items()
        for named, _, what in held
    }
    found = run_problems(packaged, statement, predicate, records, files=files)
    return [{"reason": p.reason, "problem": p.problem} for p in found]


# The record whose cited files the cited file cases give, and the bytes of a file nothing cites.
CITING_RECORD = "iac/tracked_run_post_verify.json"
UNCITED_FILE = b"a file no record cites"
# The path a file nothing cites is given at.
UNCITED_FILE_PATH = "units/root/plan/not_cited.txt"


def changed_byte(data: bytes) -> bytes:
    """``data`` with its first byte changed: the same size and another digest."""
    return bytes([data[0] ^ 1]) + data[1:]


def given_files_of(case: Mapping[str, Any]) -> dict[str, bytes]:
    """The files a reader gives beside the package for ``case``: by store key, the bytes of each cited file named in
    ``case["given"]`` (``"all"`` for every one) and, for each in ``case["given_changed"]``, the bytes with the first
    byte changed, and a file nothing cites when ``case["given_a_file_nothing_cites"]`` is true."""
    kept = kept_files_of(CITING_RECORD)
    by_path = {ref.path: ref for ref in sample_record().evidence_refs}
    named = list(by_path) if case["given"] == "all" else list(case["given"])
    files = {cited_file_store_key(RUN_ID, by_path[path].digest, path): kept[path] for path in named}
    for path in case["given_changed"]:
        files[cited_file_store_key(RUN_ID, by_path[path].digest, path)] = changed_byte(kept[path])
    if case["given_a_file_nothing_cites"]:
        files[cited_file_store_key(RUN_ID, digest(UNCITED_FILE), UNCITED_FILE_PATH)] = UNCITED_FILE
    return files


def cited_files_of(case: Mapping[str, Any]) -> dict[str, Any]:
    """What ``cited_files`` gives for the sample record and a package that holds each file the record cites except
    those of ``case["left_out"]`` (``"all"`` for every one), with ``case["changed"]``'s digest or size (by path) in
    place of the record's, and the files ``given_files_of(case)`` given beside it. ``given_not_cited`` lists the given
    keys no record cites."""
    car = sample_record()
    left_out = {ref.path for ref in car.evidence_refs} if case["left_out"] == "all" else set(case["left_out"])
    changed: Mapping[str, Mapping[str, Any]] = case["changed"]
    held: dict[str, tuple[str, int]] = {}
    for ref in car.evidence_refs:
        if ref.path not in left_out:
            fields = {"digest": ref.digest, "size": ref.size_bytes, **changed.get(ref.path, {})}
            held[f"{RUN_FOLDER}/{ref.path}"] = (fields["digest"], fields["size"])
    given = given_files_of(case)
    found = cited_files(car, PackagedRun(RUN_ID, None, {}, {}, ()), package_listing(held), given)
    return {
        "problems": [{"reason": p.reason, "problem": p.problem, "path": p.path} for p in found.problems],
        "not_held": [{"path": f.path, "digest": f.digest, "size": f.size} for f in found.not_held],
        "sources": dict(found.sources),
        "complete": found.complete,
        "given_not_cited": list(
            given_files_not_cited({RUN_ID: {(ref.digest, ref.path) for ref in car.evidence_refs}}, list(given))
        ),
        "listing": found.listing,
    }
