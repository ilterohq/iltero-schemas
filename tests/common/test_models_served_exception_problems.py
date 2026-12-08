"""Every failed result a record names as covered by an exception the server served is one the copy its stage kept
gives, worked out as its activity covers failed results."""

from __future__ import annotations

import copy
import json
from collections.abc import Callable
from typing import Any

import pytest

from iltero_schemas.canonical.common.encoding import canonical_bytes, digest
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.models.common.sent_documents import MAX_JSON_DEPTH
from iltero_schemas.models.common.served_exception_problems import (
    SERVED_LEFT_OUT,
    SERVED_NOT_READABLE,
    served_exception_problems,
)
from iltero_schemas.models.common.served_exceptions import MAX_SERVED_EXCEPTIONS_BYTES
from iltero_schemas.vectors.plans import set_pointer
from tests.conftest import VECTORS, documents
from tests.records import every_kept_copy, ran_by_the_cli, valid_case_record
from tests.server_runs import served

SERVED = "stages.plan.served_exceptions"
SERVED_CASE = "iac_record_of_a_run_the_server_opened_whose_plan_stage_names_a_failed_result_a_served_exception_covers"
SERVED_DOCUMENT: dict[str, Any] = json.loads((VECTORS / "served_exceptions" / "plan.json").read_text(encoding="utf-8"))


def _kept_by_digest() -> dict[str, bytes]:
    """Every served exceptions vector as a stage keeps it, by its digest: its canonical bytes; and every copy a record
    of the vectors kept, as it kept it."""
    kept = [canonical_bytes(json.loads(path.read_text(encoding="utf-8"))) for path in documents("served_exceptions")]
    kept += every_kept_copy("served-exceptions.json")
    return {digest(data): data for data in kept}


def _served_problems(record: dict[str, Any], kept: dict[str, bytes]) -> list[tuple[str, str]]:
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
        served_bundles={},
        platform_manifests={},
        package_counts={},
        vulnerability_database_metadata={},
        image_indexes={},
    )
    return served_exception_problems(car, files)


def _keeping(record: dict[str, Any], data: bytes) -> dict[str, Any]:
    """``record`` with its plan stage keeping ``data`` as its copy of the served exceptions, by its digest and size."""
    used = record["stages"]["plan"]["served_exceptions"]
    entry = next(ref for ref in record["evidence_refs"] if ref["path"] == used["copy_path"])
    used["digest"] = entry["digest"] = digest(data)
    entry["size_bytes"] = len(data)
    return record


def test_every_failed_result_a_record_names_as_excepted_is_one_its_kept_served_exceptions_cover() -> None:
    cases = json.loads((VECTORS / "records_valid" / "iac" / "cases.json").read_text(encoding="utf-8"))
    served = [
        case["name"]
        for case in cases
        if valid_case_record("iac", case["name"])["stages"].get("plan", {}).get("served_exceptions") is not None
    ]
    assert SERVED_CASE in served
    for name in served:
        assert _served_problems(valid_case_record("iac", name), _kept_by_digest()) == [], name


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
SERVED_CASES: list[dict[str, Any]] = json.loads(
    (VECTORS / "served_exceptions_kept" / "cases.json").read_text(encoding="utf-8")
)


@pytest.mark.parametrize("case", SERVED_CASES, ids=[case["name"] for case in SERVED_CASES])
def test_a_failed_result_named_or_left_out_against_the_kept_served_exceptions_is_listed(case: dict[str, Any]) -> None:
    """The record of a ``records_valid`` case, with the copy its plan stage keeps built from a ``served_exceptions``
    vector, changed and written in the form the case names, and the record naming that copy's digest."""
    record = valid_case_record("iac", case["record"])
    for pointer, value in case["set_record"].items():
        set_pointer(record, pointer, copy.deepcopy(value))
    kept: dict[str, bytes] = {}
    if case["kept"] is not None:
        served = json.loads((VECTORS / "served_exceptions" / case["kept"]["vector"]).read_text(encoding="utf-8"))
        for pointer, value in case["kept"]["set"].items():
            set_pointer(served, pointer, copy.deepcopy(value))
        data = KEPT_FORMS[case["kept"]["form"]](served)
        record = _keeping(record, data)
        kept = {digest(data): data}
    assert [list(problem) for problem in _served_problems(record, kept)] == case["problems"]


def test_a_copy_larger_than_a_document_may_be_is_listed_unread() -> None:
    data = canonical_bytes({**SERVED_DOCUMENT, "padding": "x" * MAX_SERVED_EXCEPTIONS_BYTES})
    record = _keeping(valid_case_record("iac", SERVED_CASE), data)
    assert _served_problems(record, {digest(data): data}) == [(SERVED, SERVED_NOT_READABLE)]


def test_a_check_two_evaluators_failed_with_one_named_as_excepted_is_listed_as_left_out() -> None:
    record = served(json.loads((VECTORS / "records" / "iac" / "local_run_scanned.json").read_text(encoding="utf-8")))
    ran_by_the_cli(record)
    opa = next(
        event
        for event in record["events"]
        if event["assertion"]["id"].endswith("S3.PUBLIC_ACCESS_BLOCKED")
        and event["provenance"]["evaluator"]["engine"] == "opa"
    )
    failure = {
        "kind": "resources",
        "assertion": opa["assertion"],
        "resource": opa["subject"]["identities"][0],
        "engine": "opa",
        "exception_id": "exc_0002",
    }
    data = canonical_bytes(SERVED_DOCUMENT)
    record["stages"]["plan"]["served_exceptions"]["excepted_failures"] = [failure]
    record = _keeping(record, data)
    assert _served_problems(record, {digest(data): data}) == [(f"{SERVED}.excepted_failures", SERVED_LEFT_OUT)]


def test_a_copy_nested_deeper_than_a_document_may_be_is_listed_unread() -> None:
    data = b'{"apiVersion":' + b"[" * (MAX_JSON_DEPTH + 1) + b"]" * (MAX_JSON_DEPTH + 1) + b"}"
    record = _keeping(valid_case_record("iac", SERVED_CASE), data)
    assert _served_problems(record, {digest(data): data}) == [(SERVED, SERVED_NOT_READABLE)]
