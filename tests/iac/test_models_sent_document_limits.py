"""The limits of the documents a stage sends, chosen by the activity and the stage."""

from __future__ import annotations

import json

import pytest

from iltero_schemas.canonical import digest
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.sent_documents import SentDocumentError, read_sent_document
from iltero_schemas.models.iac.sent_document_limits import sent_document_limits
from iltero_schemas.models.iac.stage_files import check_stage_files, sent_documents, sent_documents_within_limits
from iltero_schemas.redaction.iac.sent_documents import sent_document_problems
from tests.conftest import VECTORS

MIB = 1024 * 1024


def _car(name: str) -> CAR:
    return CAR.model_validate(json.loads((VECTORS / "records" / "iac" / f"{name}.json").read_text(encoding="utf-8")))


def _with_size(car: CAR, ref_id: str, size: int) -> CAR:
    refs = [r.model_copy(update={"size_bytes": size}) if r.ref_id == ref_id else r for r in car.evidence_refs]
    return car.model_copy(update={"evidence_refs": refs})


def test_the_limits_are_chosen_by_activity_and_stage() -> None:
    plan = sent_document_limits("iac_change", Stage.PLAN)
    runtime = sent_document_limits("iac_runtime_check", Stage.RUNTIME)
    assert set(plan.documents) == {"redacted_plan", "scanner_report", "scanner_observations"}
    assert set(runtime.documents) == {"scanner_report", "scanner_observations"}
    with pytest.raises(ValueError, match="sends no scanner document"):
        sent_document_limits("iac_change", Stage.RUNTIME)


def test_a_plan_report_over_two_mebibytes_is_still_refused() -> None:
    car = _car("local_run_scanned")
    report = next(ref for name, ref in sent_documents(car, Stage.PLAN) if name == "scanner_report")
    assert sent_documents_within_limits(_with_size(car, report.ref_id, 2 * MIB), Stage.PLAN)[1] == ()
    over = sent_documents_within_limits(_with_size(car, report.ref_id, 2 * MIB + 1), Stage.PLAN)[1]
    assert over == (report.ref_id,)


def test_a_runtime_report_over_the_runtime_limit_is_refused() -> None:
    car = _car("tracked_run_runtime_check")
    report = next(ref for name, ref in sent_documents(car, Stage.RUNTIME) if name == "scanner_report")
    limit = sent_document_limits("iac_runtime_check", Stage.RUNTIME).documents["scanner_report"].max_bytes
    assert sent_documents_within_limits(_with_size(car, report.ref_id, limit), Stage.RUNTIME)[1] == ()
    assert sent_documents_within_limits(_with_size(car, report.ref_id, limit + 1), Stage.RUNTIME)[1] == (report.ref_id,)


def test_a_runtime_stage_holds_its_two_documents_each_at_its_largest() -> None:
    car = _car("tracked_run_runtime_check")
    limits = sent_document_limits("iac_runtime_check", Stage.RUNTIME)
    # The total repeats the two limits, so it never refuses a document the limit of its own kind allows.
    assert limits.max_stage_bytes == sum(each.max_bytes for each in limits.documents.values())
    entries = sent_documents(car, Stage.RUNTIME)
    sizes = {ref.ref_id: limits.documents[name].max_bytes for name, ref in entries}
    sized = [
        r.model_copy(update={"size_bytes": sizes[r.ref_id]}) if r.ref_id in sizes else r for r in car.evidence_refs
    ]
    sent, refused = sent_documents_within_limits(car.model_copy(update={"evidence_refs": sized}), Stage.RUNTIME)
    assert len(sent) == 2 and refused == ()


def test_a_stage_that_sends_no_scanner_document_has_none_over_a_limit() -> None:
    assert sent_documents_within_limits(_car("local_run_deployed"), Stage.POST_DEPLOY) == ((), ())


def test_stage_files_hold_for_a_runtime_stage_with_no_redacted_plan() -> None:
    check_stage_files(_car("tracked_run_runtime_check"), None)


def test_a_runtime_document_over_its_value_limit_is_refused_before_it_is_parsed() -> None:
    limit = sent_document_limits("iac_runtime_check", Stage.RUNTIME).documents["scanner_report"]
    data = b"[" + b",".join([b"0"] * limit.max_values) + b"]"
    assert len(data) < limit.max_bytes
    with pytest.raises(SentDocumentError, match="nests deeper or holds more values than documents of its kind may"):
        read_sent_document(data, size_bytes=len(data), named_digest=digest(data), limits=limit)


def test_a_plan_report_over_its_value_limit_is_refused_though_a_runtime_report_of_that_size_is_not() -> None:
    plan = sent_document_limits("iac_change", Stage.PLAN).documents["scanner_report"]
    runtime = sent_document_limits("iac_runtime_check", Stage.RUNTIME).documents["scanner_report"]
    data = b"[" + b",".join([b"0"] * plan.max_values) + b"]"
    with pytest.raises(SentDocumentError, match="holds more values"):
        read_sent_document(data, size_bytes=len(data), named_digest=digest(data), limits=plan)
    assert read_sent_document(data, size_bytes=len(data), named_digest=digest(data), limits=runtime)


def test_a_local_verifier_reads_a_kept_runtime_report_within_the_runtime_limits() -> None:
    car = _car("local_run_runtime_check")
    limit = sent_document_limits("iac_runtime_check", Stage.RUNTIME).documents["scanner_report"]
    data = b"[" + b",".join([b"0"] * limit.max_values) + b"]"
    report = next(ref for name, ref in sent_documents(car, Stage.RUNTIME) if name == "scanner_report")
    swapped = report.model_copy(update={"digest": digest(data), "size_bytes": len(data)})
    stage = car.stages[Stage.RUNTIME]
    assert stage.scanners is not None
    kept_report = stage.scanners.reports[0].model_copy(update={"report_digest": digest(data)})
    scanners = stage.scanners.model_copy(update={"reports": [kept_report]})
    stages = {**car.stages, Stage.RUNTIME: stage.model_copy(update={"scanners": scanners})}
    refs = [swapped if r is report else r for r in car.evidence_refs]
    changed = car.model_copy(update={"evidence_refs": refs, "stages": stages})
    with pytest.raises(SentDocumentError, match="holds more values"):
        sent_document_problems(changed, Stage.RUNTIME, swapped, data)
