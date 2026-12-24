"""The cases of ``vectors/audit_packages_with_given_files/cases.json``: the sample package, whose archive holds the run
statement and the record but none of the files the record cites, read with the cited files given beside it.

A case names the archive of the package, the archive the cited files are taken from (the package that holds every file
its record cites), which of them are given (``"all"`` or record paths), which of those are given with their first
byte changed, and what is also given beside the package for the record the run statement lists as accepted at the unit's
first stage (``earlier_stage_record``), as a store export holds it: ``"not_given"``; ``"not_a_record"``, bytes that are
no record; ``"too_large"``, more bytes than a record may hold; ``"fails_integrity"``, the package's record with its
change digest forged; or ``"another_record"``, the package's own record. The sample package holds that record itself, so
a file given for it is never read, unless the case leaves the package's other records out
(``other_records``: ``"held"``, or ``"left_out"`` for the same package without the files under ``other-records/``, as a
package that holds only the records that count would be). ``case_result``
reads the package as a reader does (``audit_package_population_inputs.run_reading``), checks the cited files, and
writes the problems of the run and the verification report of the record with the run statement. A reader supplies the
signature check.

Like ``audit_package_run_inputs``, this module is for reproducing the vectors, not for verifying a package.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import replace
from typing import Any

from iltero_schemas.audit_package import (
    MAX_OTHER_RECORD_BYTES,
    cited_file_store_key,
    cited_files,
    given_files_not_cited,
    other_record_path,
    packaged_runs,
    record_store_key,
    run_store_files,
    unit_records_given,
)
from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.models.common.car import CAR
from iltero_schemas.statement import verify_run_statement
from iltero_schemas.trust.signature_check import SignatureCheck
from iltero_schemas.vectors.audit_package_population_inputs import RunFiles, archive_files, run_reading
from iltero_schemas.vectors.audit_package_run_inputs import RUN_ID, changed_byte
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.vector_run_statements import run_statement_vector_keys

__all__ = ["EARLIER_STAGE_RECORDS", "GIVEN_FILES_VECTORS", "PACKAGE_ARCHIVE", "SOURCE_ARCHIVE", "case_result"]

# The ways a case gives the record listed as accepted at the unit's first stage.
EARLIER_STAGE_RECORDS = ("not_given", "not_a_record", "too_large", "fails_integrity", "another_record")
GIVEN_FILES_VECTORS = VECTORS / "audit_packages_with_given_files"
PACKAGE_ARCHIVE = "a_package_with_its_files.tar.gz"
SOURCE_ARCHIVE = "a_package_with_every_file_its_record_cites.tar.gz"


def case_result(case: Mapping[str, Any], signature_check: SignatureCheck) -> dict[str, Any]:
    """What reading the package ``case["archive"]`` with the files given beside it gives: the problems of the cited
    files, those not held, where each held file came from, the files given that nothing in the run's store cites, the
    problems of the run as a reader reads it, and the trust level of the record with its run statement, or None when
    a cited file is neither held nor given or the run has a problem, and the record is therefore not checked."""
    package, files = archive_files(case["archive"], case["trust_set"], signature_check)
    _, source = archive_files(case["given_from"], case["trust_set"], signature_check)
    (packaged,) = packaged_runs(package)
    held_others = {file.name for others in packaged.other_record_files.values() for file in others}
    if case["other_records"] == "left_out":
        packaged = replace(packaged, other_record_files={})
        files = {path: data for path, data in files.items() if path not in held_others}
    elif case["other_records"] != "held":
        raise RuntimeError('a case holds its package\'s other records ("held") or leaves them out ("left_out")')
    (record_file,) = packaged.record_files.values()
    car = CAR.model_validate(json.loads(files[record_file.name]))
    paths = list(dict.fromkeys(ref.path for ref in car.evidence_refs))
    named = paths if case["given"] == "all" else list(case["given"])
    changed = set(case["given_changed"])
    given = {}
    for path in named:
        data = source[f"{packaged.folder}/{path}"]
        given[cited_file_store_key(RUN_ID, digest(data), path)] = changed_byte(data) if path in changed else data
    statement_bytes = files[packaged.statement_path] if packaged.statement_path is not None else None
    if statement_bytes is None:
        raise RuntimeError("the package holds no run statement")
    statement = verify_run_statement(statement_bytes, run_statement_vector_keys(), signature_check)
    earlier_stage = statement.statement.predicate.units[0].stages[0]
    (earlier,) = earlier_stage.accepted_records
    if earlier.digest == record_file.prefixed_digest:
        raise RuntimeError("the earlier stage's record is the packaged record")
    if other_record_path(RUN_ID, car.unit, earlier.digest) not in held_others:
        raise RuntimeError("the package does not hold the earlier stage's record")
    forged = json.loads(files[record_file.name])
    forged["change"]["digest"] = "sha256:" + "e" * 64
    earlier_stage_files = {
        "not_a_record": b"these bytes are no record",
        "too_large": b" " * (MAX_OTHER_RECORD_BYTES + 1),
        "fails_integrity": canonical_bytes(forged),
        "another_record": files[record_file.name],
    }
    mode = case["earlier_stage_record"]
    if mode not in EARLIER_STAGE_RECORDS:
        raise RuntimeError("a case gives the earlier stage's record in one of the ways of EARLIER_STAGE_RECORDS")
    if mode != "not_given":
        given[record_store_key(RUN_ID, earlier.digest)] = earlier_stage_files[mode]
    reading = run_reading(packaged, package, RunFiles(files, given), False, signature_check)
    others = unit_records_given(car, packaged, statement, files=files, given=given)
    (record,) = reading.records
    found = cited_files(car, packaged, package, given)
    result: dict[str, Any] = {
        "problems": [{"reason": p.reason, "problem": p.problem, "path": p.path} for p in found.problems],
        "not_held": [{"path": f.path, "digest": f.digest, "size": f.size} for f in found.not_held],
        "sources": dict(found.sources),
        "complete": found.complete,
        "given_not_cited": list(given_files_not_cited({RUN_ID: run_store_files([car], statement)}, list(given))),
        "run_problems": sorted({problem.reason for problem in reading.problems}),
        "unit_record_problems": [
            {"reason": p.reason, "problem": p.problem, "digest": p.digest} for p in others.problems
        ],
    }
    # A cited file that is neither in the package nor given, or a problem of the run, leaves the record unchecked: no
    # report, no trust level.
    if record.report is None:
        return result | {"trust_level": None}
    level = record.report.trust_level
    return result | {"trust_level": {"level": level.level, "reason": level.reason}}
