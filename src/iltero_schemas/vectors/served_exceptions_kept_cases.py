"""The cases of ``served_exceptions_kept/``: the failed results a record names as excepted, against the copy of the
served exceptions its stage kept.

An image deploy's case (``image_case_problems``) names a record (``vector``, a path under ``records/``) and the values
of it to set (``set_record``). The copy its pre-deploy stage kept is the record's own, changed as ``kept.set`` says and
written in the form ``kept.form`` names (see ``KEPT_FORMS``); a ``kept`` of null leaves the copy out of the files the
record kept. The record's other kept files (the scans its accepted image cites) are given as they are.

A change made with an IaC tool's case (``iac_case_problems``) names a ``records_valid`` case (``record``) and the values
to set in it; the copy its plan stage kept is built from a ``served_exceptions`` vector (``kept.vector``), changed and
written the same way.

``problems`` is what ``served_exception_problems`` lists. No case holds a failed result with two findings of which the
kept exception covers only one: no record of the vectors has a failed result with more than one finding, and a case
edits a record's values without adding findings to the scans it cites.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Callable, Mapping
from typing import Any

from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.kept_files import NO_EVALUATION_FILES, NO_RESOLUTION_FILES, KeptFiles
from iltero_schemas.models.common.served_exception_problems import served_exception_problems
from iltero_schemas.vectors.kept_files import kept_files_of
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.plans import set_pointer
from iltero_schemas.vectors.reader_files import reader_kept_files
from iltero_schemas.vectors.record_cases import case_document, valid_case

__all__ = ["KEPT_FORMS", "iac_case_problems", "image_case_problems"]


def _indented(document: Any) -> bytes:
    return json.dumps(document, indent=2).encode()


def _compact(document: Any) -> bytes:
    return json.dumps(document, separators=(",", ":")).encode()


# The forms a case keeps its copy of the served exceptions in: canonical JSON, as a stage keeps it, or another form.
KEPT_FORMS: dict[str, Callable[[Any], bytes]] = {
    "canonical": canonical_bytes,
    "indented": _indented,
    "compact": _compact,
}


def iac_case_problems(case: Mapping[str, Any]) -> list[list[str]]:
    """What ``served_exception_problems`` lists, as lists, for the ``records_valid`` case ``case["record"]`` of a change
    made with an IaC tool, set as the case says, with its plan stage keeping the copy of the served exceptions the case
    says (none when ``case["kept"]`` is null)."""
    record = case_document(valid_case("iac", case["record"]))
    for pointer, value in case["set_record"].items():
        set_pointer(record, pointer, copy.deepcopy(value))
    kept: dict[str, bytes] = {}
    if case["kept"] is not None:
        served = json.loads((VECTORS / "served_exceptions" / case["kept"]["vector"]).read_text(encoding="utf-8"))
        for pointer, value in case["kept"]["set"].items():
            set_pointer(served, pointer, copy.deepcopy(value))
        data = KEPT_FORMS[case["kept"]["form"]](served)
        used = record["stages"]["plan"]["served_exceptions"]
        entry = next(ref for ref in record["evidence_refs"] if ref["path"] == used["copy_path"])
        used["digest"] = entry["digest"] = digest(data)
        entry["size_bytes"] = len(data)
        kept = {digest(data): data}
    car = CAR.model_validate(record, context={SKIP_INTEGRITY_CHECKS: True})
    files = KeptFiles(
        scanner_check_mappings={},
        observations={},
        reports={},
        plans={},
        assertions={},
        local_exceptions={},
        served_exceptions=kept,
        inputs={},
        identities={},
        build_metadata={},
        attestations={},
        served_bundles={},
        platform_manifests={},
        package_counts={},
        vulnerability_database_metadata={},
        plan_readings={},
        image_indexes={},
        evaluation_files=NO_EVALUATION_FILES,
        resolution_files=NO_RESOLUTION_FILES,
    )
    return [list(problem) for problem in served_exception_problems(car, files)]


def image_case_problems(case: Mapping[str, Any]) -> list[list[str]]:
    """What ``served_exception_problems`` lists, as lists, for the record ``case["vector"]`` of an image deploy, set as
    the case says, keeping the copy of the served exceptions the case says. An image deploy keeps the copy at its
    pre-deploy stage."""
    document: dict[str, Any] = json.loads((VECTORS / "records" / case["vector"]).read_text(encoding="utf-8"))
    for pointer, value in case["set_record"].items():
        set_pointer(document, pointer, copy.deepcopy(value))
    files = dict(kept_files_of(case["vector"]))
    used = document["stages"]["pre_deploy"]["served_exceptions"]
    kept = case["kept"]
    if kept is None:
        del files[used["copy_path"]]
    else:
        served = json.loads(files[used["copy_path"]])
        for pointer, value in kept["set"].items():
            set_pointer(served, pointer, copy.deepcopy(value))
        data = KEPT_FORMS[kept["form"]](served)
        entry = next(ref for ref in document["evidence_refs"] if ref["path"] == used["copy_path"])
        used["digest"] = entry["digest"] = digest(data)
        entry["size_bytes"] = len(data)
        files[used["copy_path"]] = data
    car = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    return [list(problem) for problem in served_exception_problems(car, reader_kept_files(document, files))]
