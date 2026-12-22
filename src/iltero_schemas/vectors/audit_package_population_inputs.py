"""The inputs of the population table and period report vectors (``vectors/audit_package_population_tables``,
``vectors/audit_package_period_reports``) and what each gives.

A case names where its package comes from, in ``case["source"]`` under a ``kind``:

- ``archive``: an archive of ``audit_package_archives`` (``archive``), read as a reader reads it, with the cited files
  of the records taken from another archive (``given_from``) given beside it: ``given`` is ``"all"`` or the paths the
  records name.
- ``run_lists_case``: a case of ``audit_packages_with_run_lists`` (``case``), whose package holds run statements and run
  lists and whose reader was given the run lists the case names.
- ``record_vectors``: the records of ``vectors/records`` (``runs``), each in a run folder of its own named by
  ``run_id``, with its run statement of ``vectors/run_statements`` (``with_run_statement``; ``statement_changed_byte``
  changes its first byte, so a reader refuses it; ``statement_envelope``, when it is not null, is the signed statement
  to use instead, for a record the case changes) and the records' cited files given beside the package (``given`` of
  the source is ``"all"`` or the paths the records name). ``record_set`` changes the record by JSON Pointer first, as
  the run statement cases do; ``unit_folder``, when it is not null, names the unit folder the record is put in instead
  of its own unit's; ``other_files`` are paths of files in the run's folder that no record cites;
  ``check_did_not_finish`` says the reader could not finish checking the run. The package that lists them is built for
  the case, from the sample package's statement, changed by ``package_set`` (a map of its field names to values) and the
  case's period (``period``), and it is not signed. ``case_package_inputs`` gives the files, the audit package statement
  predicate and the given files of such a case, for a reader's tests that pack and sign a package of their own.

``case_inputs`` reads a case as a reader reads a package: it verifies each run statement, reads each record, finds the
run's problems, and only then checks the records of a run that holds and writes their verification reports. It gives
what it found as ``RunReading`` values with the comparison of the package with its run lists. ``case_csv`` and
``case_period_report`` give the bytes the vectors hold.

This module is for reproducing the vectors, not for verifying a package: a package it builds is not signed.
"""

from __future__ import annotations

import io
import json
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from pydantic import ValidationError

from iltero_schemas.audit_package import (
    RUN_CHECK_DID_NOT_FINISH_PROBLEM,
    CitedFiles,
    PackagedRun,
    RecordNotRead,
    RecordRead,
    RecordReading,
    RunReading,
    VerifiedAuditPackageStatement,
    audit_package_payload,
    cited_file_store_key,
    cited_files,
    packaged_runs,
    period_report_facts,
    period_report_facts_json,
    population_csv,
    population_rows,
    read_audit_package,
    record_path,
    run_problems,
    run_statement_path,
    verify_audit_package_statement,
)
from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.models.common.audit_package import AuditPackagePredicate, PackageFile
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.run_list import PackagePopulation, RunListError, package_population, verify_run_list
from iltero_schemas.statement import (
    RecordComparison,
    RunStatementError,
    VerifiedRunStatement,
    compare_record,
    verify_run_statement,
)
from iltero_schemas.trust import SigningKey
from iltero_schemas.trust.signature_check import SignatureCheck
from iltero_schemas.vectors.audit_package_run_inputs import changed_byte, sample_package_statement
from iltero_schemas.vectors.kept_files import kept_files_of
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.plans import set_pointer
from iltero_schemas.vectors.reader_files import reader_kept_files
from iltero_schemas.vectors.vector_reports import (
    REPORT_VERIFIED_AT,
    REPORT_VERIFIER_VERSION,
    vector_reader_trust_file,
)
from iltero_schemas.vectors.vector_run_statements import run_statement_vector_keys
from iltero_schemas.vectors.vector_trust_sets import AUDIT_PACKAGE_TRUST_SETS, RUN_LIST_TRUST_SETS, vector_trust_sets
from iltero_schemas.verifier import verification_report

__all__ = [
    "PERIOD_REPORT_VECTORS",
    "POPULATION_TABLE_VECTORS",
    "PopulationInputs",
    "RunFiles",
    "archive_files",
    "case_csv",
    "case_inputs",
    "case_package_inputs",
    "case_period_report",
    "run_reading",
]

POPULATION_TABLE_VECTORS = VECTORS / "audit_package_population_tables"
PERIOD_REPORT_VECTORS = VECTORS / "audit_package_period_reports"
_ARCHIVES = VECTORS / "audit_package_archives"
_RUN_LIST_CASES = VECTORS / "audit_packages_with_run_lists" / "cases.json"
_RECORDS = VECTORS / "records"
_RUN_STATEMENTS = VECTORS / "run_statements"
# The bytes of a file in a run's folder that no record cites.
_OTHER_FILE = b"a file that no record cites\n"


@dataclass(frozen=True)
class PopulationInputs:
    """What a reader found for a case: the verified package, what it found in each run folder, and what comparing the
    package with its run lists gave."""

    package: VerifiedAuditPackageStatement[SigningKey]
    runs: tuple[RunReading, ...]
    population: PackagePopulation


@dataclass(frozen=True)
class RunFiles:
    """What a run folder holds as the reader has it: the files of the package by path, and the files given beside it by
    their store key."""

    files: Mapping[str, bytes]
    given: Mapping[str, bytes]


def _read_record(data: bytes, skip_integrity: bool) -> tuple[CAR, dict[str, Any]] | None:
    """The record in ``data`` and its document, or None when it is not a record the reader reads."""
    try:
        document = json.loads(data)
        return CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True} if skip_integrity else None), document
    except (ValueError, ValidationError):
        return None


class _OpenedGiven(Mapping[str, bytes]):
    """The files given beside a package as a reader opens them: each is asked for at most once, and the bytes it was
    given are kept for the reader's own later use, so that nothing asks for a file a second time."""

    def __init__(self, given: Mapping[str, bytes]) -> None:
        self._given = given
        self.opened: dict[str, bytes] = {}

    def __getitem__(self, key: str) -> bytes:
        if key in self.opened:
            raise RuntimeError("a file given beside the package is asked for once")
        self.opened[key] = self._given[key]
        return self.opened[key]

    def __iter__(self) -> Iterator[str]:
        return iter(self._given)

    def __len__(self) -> int:
        return len(self._given)


def _held_files(
    car: CAR, packaged: PackagedRun, files: Mapping[str, bytes], opened: Mapping[str, bytes], sources: Mapping[str, str]
) -> dict[str, bytes]:
    """The cited files the reader holds, by the path the record names them by: from the package or from what was given
    beside it and opened, as ``sources`` says."""
    return {
        ref.path: files[f"{packaged.folder}/{ref.path}"]
        if sources[ref.path] == "package"
        else opened[cited_file_store_key(packaged.run_id, ref.digest)]
        for ref in car.evidence_refs
        if ref.path in sources
    }


@dataclass(frozen=True)
class _UnitRead:
    """What a reader found of one unit folder's record before any check of the record: the record (None when the bytes
    are not a record), the cited files (None for a record that fails its own integrity checks, whose cited files are
    never opened), the files the reader holds for the checks, and what comparing the record with the run statement
    gave."""

    listed: str
    car: CAR | None
    found: CitedFiles | None
    kept: KeptFiles | None
    read_as: RecordRead | RecordNotRead


def _read_unit(
    packaged: PackagedRun,
    unit: str,
    package: VerifiedAuditPackageStatement[SigningKey],
    held: RunFiles,
    statement: VerifiedRunStatement[SigningKey] | None,
) -> _UnitRead:
    """The record of ``unit`` as a reader reads it: with its integrity checks on, and when it fails them, without, as a
    record that failed its own integrity check."""
    listed = packaged.record_files[unit].prefixed_digest
    data = held.files[packaged.record_files[unit].name]
    read = _read_record(data, False)
    integrity_holds = read is not None
    if read is None:
        read = _read_record(data, True)
    if read is None:
        return _UnitRead(listed, None, None, None, RecordNotRead())
    car, document = read
    keys = run_statement_vector_keys()
    if not integrity_holds:
        kept = reader_kept_files(document, {})
        comparison = None if statement is None else compare_record(car, statement, keys, kept)
        return _UnitRead(listed, car, None, kept, _read_as(car, comparison))
    given = _OpenedGiven(held.given)
    found = cited_files(car, packaged, package, given)
    kept = reader_kept_files(document, _held_files(car, packaged, held.files, given.opened, found.sources))
    comparison = None if statement is None else compare_record(car, statement, keys, kept)
    return _UnitRead(listed, car, found, kept, _read_as(car, comparison))


def _read_as(car: CAR, comparison: RecordComparison | None) -> RecordRead | RecordNotRead:
    return RecordNotRead() if comparison is None else RecordRead.of(car, comparison)


def _record_reading(
    unit: str,
    read: _UnitRead,
    relied_on: bool,
    unfinished: bool,
    statement_bytes: bytes | None,
    signature_check: SignatureCheck,
) -> RecordReading:
    """What a reader finds in the record of ``unit``, once the run's problems are known: a record of a run that is not
    relied on is not checked, and keeps the more exact reason when it has one."""
    car, kept, found = read.car, read.kept, read.found
    if car is None or kept is None:
        return RecordReading(unit, read.listed, None, None, "record_not_read", 0)
    not_held = 0 if found is None else len(found.not_held)
    if unfinished:
        return RecordReading(unit, read.listed, car, None, "check_did_not_finish", not_held)
    if not relied_on:
        return RecordReading(unit, read.listed, car, None, "run_not_checked", not_held)
    if found is not None and found.not_held and not found.problems:
        return RecordReading(unit, read.listed, car, None, "cited_files_not_held", not_held)
    report = verification_report(
        car,
        kept,
        reader_checks_hold=found is not None and found.complete,
        unpackaged_paths=None,
        statement=statement_bytes,
        iltero=vector_reader_trust_file(run_statement_vector_keys()),
        operator=None,
        other_records=(),
        signature_check=signature_check,
        verifier_version=REPORT_VERIFIER_VERSION,
        verified_at=REPORT_VERIFIED_AT,
    ).report
    return RecordReading(unit, read.listed, car, report, None, not_held)


def run_reading(
    packaged: PackagedRun,
    package: VerifiedAuditPackageStatement[SigningKey],
    held: RunFiles,
    unfinished: bool,
    signature_check: SignatureCheck,
) -> RunReading:
    """What a reader finds in one run folder of ``package``, whose files and given files are ``held``, in the order the
    contract gives: it verifies the run statement, reads each record and compares it with the statement, finds the run's
    problems, and only then checks the records, none of which it checks when the run is not relied on. ``unfinished``
    says the reader could not finish checking the run, which it reports as a problem of the run."""
    statement: VerifiedRunStatement[SigningKey] | None = None
    statement_bytes = None if packaged.statement_path is None else held.files[packaged.statement_path]
    refusal: str | None = None
    if statement_bytes is not None:
        try:
            statement = verify_run_statement(statement_bytes, run_statement_vector_keys(), signature_check)
        except RunStatementError as refused:
            refusal = refused.reason
    units = sorted(packaged.record_files)
    reads = {unit: _read_unit(packaged, unit, package, held, statement) for unit in units}
    problems = (
        run_problems(
            packaged, statement, package.statement.predicate, {unit: read.read_as for unit, read in reads.items()}
        )
        if refusal is None
        else []  # a refused statement is reported by its reason, and nothing in the folder is relied on
    )
    if unfinished:
        problems.append(RUN_CHECK_DID_NOT_FINISH_PROBLEM)
    relied_on = statement is not None and not problems
    readings = tuple(
        _record_reading(unit, reads[unit], relied_on, unfinished, statement_bytes, signature_check) for unit in units
    )
    return RunReading(packaged, statement, refusal, tuple(problems), readings)


def _given_files(
    runs: Sequence[PackagedRun],
    records: Mapping[str, bytes],
    source: Mapping[str, bytes],
    given: Any,
) -> dict[str, bytes]:
    """The cited files given beside a package: for each record of ``runs``, the file the record names at each path of
    ``given`` (``"all"``, or the paths), taken from ``source`` by its path under the run's folder."""
    found: dict[str, bytes] = {}
    for packaged in runs:
        for file in packaged.record_files.values():
            read = _read_record(records[file.name], skip_integrity=True)
            if read is None:
                continue
            for ref in read[0].evidence_refs:
                data = source.get(f"{packaged.folder}/{ref.path}")
                if data is not None and (given == "all" or ref.path in given):
                    found[cited_file_store_key(packaged.run_id, ref.digest)] = data
    return found


def archive_files(
    name: str, trust_set: str, signature_check: SignatureCheck
) -> tuple[VerifiedAuditPackageStatement[SigningKey], dict[str, bytes]]:
    """The verified statement of the archive ``name`` of ``audit_package_archives``, read with the trust set
    ``trust_set``, and every file of it, by path."""
    keys = vector_trust_sets(AUDIT_PACKAGE_TRUST_SETS)[trust_set]
    opened = read_audit_package(io.BytesIO((_ARCHIVES / name).read_bytes()), keys, signature_check)
    files = {file.path: b"".join(file.chunks) for file in opened.files()}
    if not opened.complete:
        raise RuntimeError(f"the archive {name} is not complete")
    return opened.verified_statement, files


def _statements(runs: Sequence[RunReading]) -> dict[str, VerifiedRunStatement[SigningKey]]:
    return {run.packaged.run_id: run.statement for run in runs if run.statement is not None}


def _archive_inputs(source: Mapping[str, Any], signature_check: SignatureCheck) -> PopulationInputs:
    package, files = archive_files(source["archive"], "development", signature_check)
    _, given_source = archive_files(source["given_from"], "development", signature_check)
    packaged = packaged_runs(package)
    given = _given_files(packaged, files, given_source, source["given"])
    runs = tuple(run_reading(each, package, RunFiles(files, given), False, signature_check) for each in packaged)
    return PopulationInputs(package, runs, package_population(package, packaged, _statements(runs), {}))


def _run_lists_case_inputs(source: Mapping[str, Any], signature_check: SignatureCheck) -> PopulationInputs:
    case = next(
        each for each in json.loads(_RUN_LIST_CASES.read_text(encoding="utf-8")) if each["name"] == source["case"]
    )
    encoded = {path: json.dumps(document).encode("utf-8") for path, document in case["files"].items()}
    keys = vector_trust_sets(AUDIT_PACKAGE_TRUST_SETS)["development"]
    package = verify_audit_package_statement(json.dumps(case["package"]).encode("utf-8"), keys, signature_check)
    packaged = packaged_runs(package)
    runs = tuple(run_reading(each, package, RunFiles(encoded, {}), False, signature_check) for each in packaged)
    list_keys = vector_trust_sets(RUN_LIST_TRUST_SETS)["development"]
    lists: dict[str, Any] = {}
    for path in sorted(path for path in encoded if path.startswith("run-lists/")):
        try:
            lists[path] = verify_run_list(encoded[path], list_keys, signature_check)
        except RunListError as error:
            lists[path] = error
    given = [
        verify_run_list(json.dumps(each).encode("utf-8"), list_keys, signature_check)
        for each in case["given_run_lists"]
    ]
    return PopulationInputs(package, runs, package_population(package, packaged, _statements(runs), lists, given))


def _changed_record(entry: Mapping[str, Any]) -> bytes:
    """The bytes of the record vector ``entry["record"]`` with each JSON Pointer of ``entry["record_set"]`` set; the
    vector's own bytes when none is."""
    data: bytes = (_RECORDS / entry["record"]).read_bytes()
    if not entry["record_set"]:
        return data
    document = json.loads(data)
    for pointer, value in entry["record_set"].items():
        set_pointer(document, pointer, value)
    return canonical_bytes(document)


def _unsigned_package(
    files: Mapping[str, bytes], predicate: AuditPackagePredicate
) -> VerifiedAuditPackageStatement[SigningKey]:
    """The package that lists ``files`` under ``predicate``, not signed."""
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


def _record_vectors_package(
    source: Mapping[str, Any],
) -> tuple[dict[str, bytes], AuditPackagePredicate, dict[str, bytes], VerifiedAuditPackageStatement[SigningKey]]:
    """What a ``record_vectors`` source is made of: the files of the package by path, the predicate of its audit package
    statement, the files given beside it by their store key, and the package, built once and not signed."""
    if source["kind"] != "record_vectors":
        raise RuntimeError("only a case made of record vectors gives the inputs of a package")
    files: dict[str, bytes] = {}
    given_source: dict[str, bytes] = {}
    for entry in source["runs"]:
        data = _changed_record(entry)
        unit = entry["unit_folder"] or json.loads(data)["unit"]
        files[record_path(entry["run_id"], unit)] = data
        files |= {f"runs/{entry['run_id']}/{path}": _OTHER_FILE for path in entry["other_files"]}
        if entry["with_run_statement"]:
            statement = (
                (_RUN_STATEMENTS / entry["record"]).read_bytes()
                if entry["statement_envelope"] is None
                else json.dumps(entry["statement_envelope"]).encode("utf-8")
            )
            files[run_statement_path(entry["run_id"])] = (
                changed_byte(statement) if entry["statement_changed_byte"] else statement
            )
        for path, kept in kept_files_of(entry["record"]).items():
            given_source[f"runs/{entry['run_id']}/{path}"] = kept
    document = sample_package_statement().statement.predicate.model_dump(mode="json")
    start, end = source["period"]
    document.update(period_start=start, period_end=end, issued_at=end, **source["package_set"])
    predicate = AuditPackagePredicate.model_validate(document)
    package = _unsigned_package(files, predicate)
    return files, predicate, _given_files(packaged_runs(package), files, given_source, source["given"]), package


def case_package_inputs(case: Mapping[str, Any]) -> tuple[dict[str, bytes], AuditPackagePredicate, dict[str, bytes]]:
    """What a ``record_vectors`` case is made of, for a reader's tests that pack and sign a package of their own: the
    files of the package by path, the predicate of its audit package statement (the sample package's, changed by the
    case's ``package_set`` and period), and the files given beside it by their store key. Raises ``RuntimeError`` for a
    case whose source is another kind."""
    files, predicate, given, _ = _record_vectors_package(case["source"])
    return files, predicate, given


def _record_vectors_inputs(source: Mapping[str, Any], signature_check: SignatureCheck) -> PopulationInputs:
    files, _, given, package = _record_vectors_package(source)
    unfinished = {entry["run_id"] for entry in source["runs"] if entry["check_did_not_finish"]}
    packaged = packaged_runs(package)
    runs = tuple(
        run_reading(each, package, RunFiles(files, given), each.run_id in unfinished, signature_check)
        for each in packaged
    )
    return PopulationInputs(package, runs, package_population(package, packaged, _statements(runs), {}))


def case_inputs(case: Mapping[str, Any], signature_check: SignatureCheck) -> PopulationInputs:
    """What a reader finds for ``case``, checking signatures with ``signature_check``. Raises ``AuditPackageError`` when
    the case's archive is refused, and ``RuntimeError`` for a case that names a source this module does not read."""
    source = case["source"]
    readers = {
        "archive": _archive_inputs,
        "run_lists_case": _run_lists_case_inputs,
        "record_vectors": _record_vectors_inputs,
    }
    if source["kind"] not in readers:
        raise RuntimeError("a population case names its source as an archive, a run lists case or record vectors")
    return readers[source["kind"]](source, signature_check)


def case_csv(case: Mapping[str, Any], signature_check: SignatureCheck) -> bytes:
    """The bytes of the population table of ``case``."""
    found = case_inputs(case, signature_check)
    return population_csv(population_rows(found.package, found.runs, found.population))


def case_period_report(case: Mapping[str, Any], signature_check: SignatureCheck) -> bytes:
    """The canonical JSON of the period report facts of ``case``."""
    found = case_inputs(case, signature_check)
    return period_report_facts_json(period_report_facts(found.package, found.runs, found.population))
