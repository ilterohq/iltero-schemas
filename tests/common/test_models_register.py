"""The evidence register lists the files a record's stages and events name."""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest
from pydantic import ValidationError

from iltero_schemas.models.common.car import CAR, MAX_EVIDENCE_REFS, SKIP_INTEGRITY_CHECKS
from iltero_schemas.vectors.paths import VECTORS
from tests.records import RECORD, SCANNERS, keep_the_scanner_files, valid_case_record
from tests.register_order import list_register_in_order


def _without_ref(digest: str) -> dict[str, Any]:
    """The captured record with the register entry of ``digest`` removed."""
    document = copy.deepcopy(RECORD)
    document["evidence_refs"] = [ref for ref in document["evidence_refs"] if ref["digest"] != digest]
    return document


def test_the_captured_record_registers_every_file_its_stages_and_events_name() -> None:
    CAR.model_validate(RECORD)


@pytest.mark.parametrize(
    ("digest", "message"),
    [
        (RECORD["stages"]["plan"]["events"]["digest"], "the plan stage's events file is an entry"),
        (RECORD["stages"]["plan"]["assertions"]["digest"], "the plan stage's assertion index is an entry"),
        (RECORD["events"][0]["provenance"]["input_digest"], "the input every event was evaluated over is an entry"),
        (
            RECORD["stages"]["plan"]["redaction"]["input"]["digest"],
            "what the plan stage redacted is an entry of the evidence register that names the redaction policy",
        ),
    ],
    ids=["events file", "assertion index", "input", "plan observation"],
)
def test_a_file_a_record_names_but_does_not_register_is_refused(digest: str, message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        CAR.model_validate(_without_ref(digest))


def test_a_stage_names_its_events_file_by_the_path_and_digest_the_register_gives() -> None:
    document = copy.deepcopy(RECORD)
    document["stages"]["plan"]["events"]["path"] = "units/root/plan/other-events.json"
    with pytest.raises(ValidationError, match="the plan stage's events file is an entry"):
        CAR.model_validate(document)


def test_a_register_holds_at_most_five_files_per_event_and_256_per_stage() -> None:
    # Validating a register one entry over the bound takes seconds, so the test reads the bound the field enforces.
    assert MAX_EVIDENCE_REFS == 501_024
    assert [getattr(rule, "max_length", None) for rule in CAR.model_fields["evidence_refs"].metadata] == [
        MAX_EVIDENCE_REFS
    ]


def test_what_the_plan_stage_redacted_is_kept_as_an_entry_the_redaction_policy_ran_over() -> None:
    document = copy.deepcopy(RECORD)
    redacted = document["stages"]["plan"]["redaction"]["input"]["digest"]
    for ref in document["evidence_refs"]:
        if ref["digest"] == redacted:
            ref["redaction_policy"] = None
    with pytest.raises(ValidationError, match="what the plan stage redacted is an entry of the evidence register that"):
        CAR.model_validate(document)


def _with_scanners() -> dict[str, Any]:
    """The captured record whose plan stage read a scanner report, its scanner files kept in the register."""
    document = copy.deepcopy(RECORD)
    document["stages"]["plan"]["scanners"] = copy.deepcopy(SCANNERS)
    keep_the_scanner_files(document)
    return document


def test_a_stage_keeps_its_scanner_files_in_the_evidence_register() -> None:
    CAR.model_validate(_with_scanners())


@pytest.mark.parametrize(
    ("named", "message"),
    [
        (
            "scanner_check_mapping",
            "the evidence register lists the copy of each scanner check mapping the plan stage applied",
        ),
        ("report", "the checkov report the plan stage kept is an entry of the evidence register"),
        ("observations", "the observations the plan stage read from its checkov report are an entry of the evidence"),
    ],
)
def test_a_scanner_file_a_stage_names_but_does_not_register_is_refused(named: str, message: str) -> None:
    document = _with_scanners()
    scanners = document["stages"]["plan"]["scanners"]
    report = scanners["reports"][0]
    path, digest = {
        "scanner_check_mapping": (
            scanners["scanner_check_mappings"][0]["copy_path"],
            scanners["scanner_check_mappings"][0]["digest"],
        ),
        "report": (None, report["report_digest"]),
        "observations": (report["observations"], None),
    }[named]
    document["evidence_refs"] = [r for r in document["evidence_refs"] if r["path"] != path and r["digest"] != digest]
    with pytest.raises(ValidationError, match=message):
        CAR.model_validate(document)


def test_a_stage_names_its_scanner_check_mapping_copy_by_the_digest_the_register_gives() -> None:
    document = _with_scanners()
    document["stages"]["plan"]["scanners"]["scanner_check_mappings"][0]["digest"] = "sha256:" + "e" * 64
    with pytest.raises(
        ValidationError,
        match="the evidence register lists the copy of each scanner check mapping the plan stage applied",
    ):
        CAR.model_validate(document)


@pytest.mark.parametrize("field", ["source", "redaction_policy"])
def test_a_stage_keeps_its_scanner_report_redacted_from_the_file_the_pipeline_gave(field: str) -> None:
    document = _with_scanners()
    kept = document["stages"]["plan"]["scanners"]["reports"][0]["report_digest"]
    for ref in document["evidence_refs"]:
        if ref["digest"] == kept:
            ref[field] = None
    with pytest.raises(ValidationError, match="kept is an entry of the evidence register, redacted from the file"):
        CAR.model_validate(document)


@pytest.mark.parametrize("named", ["events", "assertions", "scanner_check_mapping"])
def test_each_scanner_file_a_stage_keeps_is_an_entry_of_its_own(named: str) -> None:
    document = _with_scanners()
    plan = document["stages"]["plan"]
    plan["scanners"]["reports"][0]["observations"] = {
        "events": plan["events"]["path"],
        "assertions": plan["assertions"]["index"],
        "scanner_check_mapping": plan["scanners"]["scanner_check_mappings"][0]["copy_path"],
    }[named]
    with pytest.raises(ValidationError, match="each scanner file a stage keeps is an entry of its own"):
        CAR.model_validate(document)


def test_a_stage_that_reads_no_scanner_report_keeps_none() -> None:
    document = json.loads((VECTORS / "records" / "iac" / "tracked_run_deployed.json").read_text(encoding="utf-8"))
    scanners = copy.deepcopy(SCANNERS)
    scanners["scanner_check_mappings"][0]["copy_path"] = "units/root/pre_deploy/pre-deploy-scanner-check-mapping.json"
    document["stages"]["pre_deploy"]["scanners"] = scanners
    keep_the_scanner_files(document, "pre_deploy")
    with pytest.raises(ValidationError, match="the pre_deploy stage of an iac_change record keeps no scanner report"):
        CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})


def test_two_scanners_reports_with_the_same_bytes_are_never_kept_as_the_same_entry() -> None:
    """Each kept report is collected by its own scanner, so a second scanner finds no entry of its report."""
    document = _with_scanners()
    scanners = document["stages"]["plan"]["scanners"]
    first = scanners["reports"][0]
    second = {**copy.deepcopy(first), "tool": "trivy", "observations": first["observations"][:-1] + "9"}
    scanners["reports"].append(second)
    observations = next(ref for ref in document["evidence_refs"] if ref["path"] == first["observations"])
    document["evidence_refs"].append({**copy.deepcopy(observations), "ref_id": "trivy", "path": second["observations"]})
    list_register_in_order(document)
    with pytest.raises(
        ValidationError, match="the trivy report the plan stage kept is an entry of the evidence register"
    ):
        CAR.model_validate(document)


def test_a_scanner_report_is_kept_from_one_file_the_pipeline_gave() -> None:
    document = _with_scanners()
    kept = document["stages"]["plan"]["scanners"]["reports"][0]["report_digest"]
    entry = next(ref for ref in document["evidence_refs"] if ref["digest"] == kept)
    other = {**copy.deepcopy(entry), "ref_id": "other", "path": "units/root/artifacts/other"}
    document["evidence_refs"].append({**other, "source": {"name": "other.json", "digest": "sha256:" + "1" * 64}})
    list_register_in_order(document)
    with pytest.raises(ValidationError, match="kept is an entry of the evidence register, redacted from the file"):
        CAR.model_validate(document)


def test_a_scanner_report_is_collected_by_its_scanner() -> None:
    document = _with_scanners()
    kept = document["stages"]["plan"]["scanners"]["reports"][0]["report_digest"]
    for ref in document["evidence_refs"]:
        if ref["digest"] == kept:
            ref["collector"]["tool"] = "terraform_plan"
    with pytest.raises(ValidationError, match="the checkov report the plan stage kept is an entry of the evidence"):
        CAR.model_validate(document)


def test_the_input_of_an_evaluator_is_no_scanner_file() -> None:
    document = _with_scanners()
    document["events"][0]["provenance"]["input_digest"] = document["stages"]["plan"]["scanners"]["reports"][0][
        "report_digest"
    ]
    with pytest.raises(ValidationError, match="each scanner file a stage keeps is an entry of its own"):
        CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})


def test_only_the_shipped_scanner_check_mapping_takes_the_starter_mappings_id() -> None:
    document = _with_scanners()
    document["stages"]["plan"]["scanners"]["scanner_check_mappings"][0]["id"] = "ILT.SCANNER_CHECKS.STARTER"
    with pytest.raises(ValidationError, match="only the shipped scanner check mapping is ILT.SCANNER_CHECKS.STARTER"):
        CAR.model_validate(document)


SERVED_CASE = "iac_record_of_a_run_the_server_opened_whose_plan_stage_names_a_failed_result_a_served_exception_covers"
SERVED_COPY_REFUSED = "copy of the exceptions the server served it is an entry of the evidence register of its own"


def _served_copy(record: dict[str, Any]) -> dict[str, Any]:
    path = record["stages"]["plan"]["served_exceptions"]["copy_path"]
    return next(ref for ref in record["evidence_refs"] if ref["path"] == path)


@pytest.mark.parametrize(
    "change",
    ["no entry", "another digest", "a redaction policy", "not canonical JSON", "the events file's path"],
)
def test_a_stages_copy_of_the_served_exceptions_is_a_canonical_entry_of_its_own(change: str) -> None:
    record = valid_case_record("iac", SERVED_CASE)
    entry = _served_copy(record)
    if change == "no entry":
        record["evidence_refs"].remove(entry)
    elif change == "another digest":
        entry["digest"] = "sha256:" + "c" * 64
    elif change == "a redaction policy":
        entry["redaction_policy"] = copy.deepcopy(record["evidence_refs"][0]["redaction_policy"])
    elif change == "not canonical JSON":
        entry["canonicalization"] = None
    else:
        events = record["stages"]["plan"]["events"]
        record["stages"]["plan"]["served_exceptions"].update(copy_path=events["path"], digest=events["digest"])
    with pytest.raises(ValidationError, match=SERVED_COPY_REFUSED):
        CAR.model_validate(record, context={SKIP_INTEGRITY_CHECKS: True})


# A record of a run the server opened whose plan stage read a Checkov report: its register names the file the pipeline
# gave by its keyed digest, on the report as the stage kept it and on the observations read from it.
SCANNED_SERVED: dict[str, Any] = json.loads(
    (VECTORS / "records" / "iac" / "tracked_run_scanned_with_the_served_mapping.json").read_text(encoding="utf-8")
)
OTHER_KEYED = "hmac-sha256:" + "0" * 64


@pytest.mark.parametrize("value", [None, OTHER_KEYED], ids=["no digest", "another file's digest"])
def test_in_a_run_the_server_opened_the_observations_name_the_file_their_report_was_kept_from(
    value: str | None,
) -> None:
    CAR.model_validate(SCANNED_SERVED)
    document = copy.deepcopy(SCANNED_SERVED)
    observations = next(ref for ref in document["evidence_refs"] if ref["ref_id"] == "checkov-observations.json")
    observations["source"]["digest"] = value
    with pytest.raises(ValidationError, match="were read from the file that report was kept from"):
        CAR.model_validate(document)


def test_in_a_run_the_server_opened_a_report_named_by_no_digest_binds_no_observations() -> None:
    document = copy.deepcopy(SCANNED_SERVED)
    for ref in document["evidence_refs"]:
        if ref["source"] is not None and ref["source"]["name"] == "checkov-report.json":
            ref["source"]["digest"] = None
    with pytest.raises(ValidationError, match="kept is an entry of the evidence register, redacted from the file"):
        CAR.model_validate(document)


# A record of a run the tool opened whose plan stage read a Checkov and a Trivy report, each kept redacted.
SCANNED_LOCAL: dict[str, Any] = json.loads(
    (VECTORS / "records" / "iac" / "local_run_scanned.json").read_text(encoding="utf-8")
)


def test_in_a_run_the_tool_opened_the_observations_still_name_the_file_the_pipeline_gave() -> None:
    document = copy.deepcopy(SCANNED_LOCAL)
    report = document["stages"]["plan"]["scanners"]["reports"][0]
    observations = next(ref for ref in document["evidence_refs"] if ref["path"] == report["observations"])
    assert observations["source"]["digest"] is None
    observations["source"] = None
    with pytest.raises(ValidationError, match="were read from the file that report was kept from"):
        CAR.model_validate(document)


@pytest.mark.parametrize("document", [SCANNED_LOCAL, SCANNED_SERVED], ids=["tool", "server"])
def test_a_report_kept_twice_is_kept_from_one_file_by_its_name(document: dict[str, Any]) -> None:
    document = copy.deepcopy(document)
    report = document["stages"]["plan"]["scanners"]["reports"][0]
    kept = next(ref for ref in document["evidence_refs"] if ref["digest"] == report["report_digest"])
    again = copy.deepcopy(kept)
    again.update(ref_id="report-kept-again", path="units/root/plan/report-kept-again.json")
    again["source"]["name"] = "another-report.json"
    document["evidence_refs"].append(again)
    list_register_in_order(document)
    with pytest.raises(ValidationError, match="kept is an entry of the evidence register, redacted from the file"):
        CAR.model_validate(document)


@pytest.mark.parametrize("document", [SCANNED_LOCAL, SCANNED_SERVED], ids=["tool", "server"])
def test_the_observations_name_the_file_their_report_was_kept_from_by_its_name(document: dict[str, Any]) -> None:
    document = copy.deepcopy(document)
    report = document["stages"]["plan"]["scanners"]["reports"][0]
    observations = next(ref for ref in document["evidence_refs"] if ref["path"] == report["observations"])
    observations["source"]["name"] = "another-report.json"
    with pytest.raises(ValidationError, match="were read from the file that report was kept from"):
        CAR.model_validate(document)
