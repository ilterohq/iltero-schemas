"""The Prowler report vectors: the captured report, each case's edit of it, and what reading each gives.

``scanner_reports/iac/prowler/report.json`` is a report Prowler wrote, sanitized. A case of ``cases.json`` edits it:
it sets values and removes them by JSON Pointer (``set``, then ``remove``, as ``vectors.plans`` do; an empty pointer
is the whole report, and a ``-`` ends a list by adding to it), then adds a copy of the findings it lists (``copies``).
It names the checks the scanner checks mapping names (``mapped_checks``). The folder's generated files are the report
as a stage keeps it (``kept.json``), its observations (``observations.json``) and its reading (``reading.json``).
"""

from __future__ import annotations

import copy
import json
from collections.abc import Mapping
from typing import Any

from iltero_schemas.canonical.common.encoding import canonical_bytes, digest_of
from iltero_schemas.models.iac.scanner_reports.common import ReportError, Source
from iltero_schemas.models.iac.scanner_reports.prowler import kept_prowler, read_prowler
from iltero_schemas.models.iac.scanner_reports.prowler_reading import prowler_reading
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.plans import remove_pointer, set_pointer

__all__ = ["FOLDER", "MAPPED_CHECKS", "captured_report", "case_report", "outcome", "prowler_vectors", "source_of"]

FOLDER = VECTORS.joinpath("scanner_reports", "iac", "prowler")
# The checks the scanner checks mapping names, for the vectors: the one check the captured report holds.
MAPPED_CHECKS = ["rds_instance_storage_encrypted"]


def captured_report() -> Any:
    """The report Prowler wrote, sanitized, as the folder holds it."""
    return json.loads(FOLDER.joinpath("report.json").read_bytes())


def case_report(case: Mapping[str, Any]) -> Any:
    """The captured report with ``case``'s edits made."""
    report = captured_report()
    for pointer, value in case["set"].items():
        if pointer == "":
            report = copy.deepcopy(value)
        else:
            set_pointer(report, pointer, copy.deepcopy(value))
    for pointer in case["remove"]:
        remove_pointer(report, pointer)
    for number in case["copies"]:
        report.append(copy.deepcopy(report[number]))
    return report


def source_of(report: object, mapped_checks: list[str]) -> Source:
    """What the observations of ``report`` name: the digest of the report as a stage keeps it, read by the pipeline."""
    return Source(
        report_digest=digest_of(kept_prowler(report, mapped_checks)),
        kept_plan_digest=None,
        rules_digest=None,
        configuration_digest=None,
        ran_by="pipeline",
        input_kind=None,
    )


def outcome(report: object, mapped_checks: list[str]) -> dict[str, Any]:
    """What reading ``report`` gives: its observations and its reading, or the refusal of each."""
    result: dict[str, Any] = {}
    try:
        result["observations"] = read_prowler(report, mapped_checks, source_of(report, mapped_checks)).model_dump(
            mode="json", by_alias=True
        )
        result["observations_refused"] = None
    except ReportError as refused:
        result["observations"], result["observations_refused"] = None, str(refused)
    try:
        result["reading"] = prowler_reading(report, mapped_checks).model_dump(mode="json")
        result["reading_refused"] = None
    except ReportError as refused:
        result["reading"], result["reading_refused"] = None, str(refused)
    return result


def prowler_vectors(cases: list[dict[str, Any]]) -> dict[str, bytes]:
    """The folder's generated files, by their path from the folder: the kept report, and the observations and reading
    of the captured report, as canonical JSON, and the cases with what reading each gives."""
    report = captured_report()
    done = outcome(report, MAPPED_CHECKS)
    written = [{**case, **outcome(case_report(case), case["mapped_checks"])} for case in cases]
    return {
        "kept.json": canonical_bytes(kept_prowler(report, MAPPED_CHECKS)),
        "observations.json": canonical_bytes(done["observations"]),
        "reading.json": canonical_bytes(done["reading"]),
        "cases.json": json.dumps(written, indent=2, ensure_ascii=False).encode("utf-8") + b"\n",
    }
