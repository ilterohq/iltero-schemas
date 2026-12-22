"""The cases of ``vectors/audit_packages_with_given_files/cases.json``: the sample package, whose archive holds the run
statement and the record but none of the files the record cites, read with the cited files given beside it.

A case names the archive of the package, the archive the cited files are taken from (the package that holds every file
its record cites), which of them are given (``"all"`` or record paths), which of those are given with their first
byte changed, and whether the record itself is also given, as a store export holds it. ``case_result`` reads the
package as a reader does (``audit_package_population_inputs.run_reading``), checks the cited files, and writes the
problems of the run and the verification report of the record with the run statement. A reader
supplies the signature check.

Like ``audit_package_run_inputs``, this module is for reproducing the vectors, not for verifying a package.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from iltero_schemas.audit_package import (
    cited_file_store_key,
    cited_files,
    given_files_not_cited,
    packaged_runs,
    run_store_digests,
)
from iltero_schemas.canonical import digest
from iltero_schemas.models.common.car import CAR
from iltero_schemas.trust.signature_check import SignatureCheck
from iltero_schemas.vectors.audit_package_population_inputs import RunFiles, archive_files, run_reading
from iltero_schemas.vectors.audit_package_run_inputs import RUN_ID, changed_byte
from iltero_schemas.vectors.paths import VECTORS

__all__ = ["GIVEN_FILES_VECTORS", "PACKAGE_ARCHIVE", "SOURCE_ARCHIVE", "case_result"]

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
    (record_file,) = packaged.record_files.values()
    car = CAR.model_validate(json.loads(files[record_file.name]))
    paths = list(dict.fromkeys(ref.path for ref in car.evidence_refs))
    named = paths if case["given"] == "all" else list(case["given"])
    changed = set(case["given_changed"])
    given = {}
    for path in named:
        data = source[f"{packaged.folder}/{path}"]
        given[cited_file_store_key(RUN_ID, digest(data))] = changed_byte(data) if path in changed else data
    reading = run_reading(packaged, package, RunFiles(files, given), False, signature_check)
    statement = reading.statement
    if statement is None:
        raise RuntimeError("the package's run statement is not verified")
    if case["given_earlier_stage_record"]:
        (earlier,) = statement.statement.predicate.units[0].stages[0].accepted_records
        if earlier.digest == record_file.prefixed_digest:
            raise RuntimeError("the earlier stage's record is the packaged record")
        given[cited_file_store_key(RUN_ID, earlier.digest)] = b"the record an earlier stage accepted"
    (record,) = reading.records
    found = cited_files(car, packaged, package, given)
    result: dict[str, Any] = {
        "problems": [{"reason": p.reason, "problem": p.problem, "path": p.path} for p in found.problems],
        "not_held": [{"path": f.path, "digest": f.digest, "size": f.size} for f in found.not_held],
        "sources": dict(found.sources),
        "complete": found.complete,
        "given_not_cited": list(given_files_not_cited({RUN_ID: run_store_digests([car], statement)}, list(given))),
        "run_problems": sorted({problem.reason for problem in reading.problems}),
    }
    # A cited file that is neither in the package nor given, or a problem of the run, leaves the record unchecked: no
    # report, no trust level.
    if record.report is None:
        return result | {"trust_level": None}
    level = record.report.trust_level
    return result | {"trust_level": {"level": level.level, "reason": level.reason}}
