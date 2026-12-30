"""The results a verifier gives a record's exceptions and its ``scanner_reports`` property, worked out from the kept
files."""

from __future__ import annotations

import dataclasses
import json
from typing import Any, cast

import pytest

from iltero_schemas.assertions import APPLIED_PLAN_MATCHES_ID
from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.models.common import pinned_scanner
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.models.common.pinned_scanner import (
    stages_under_another_scanner_pin,
    stages_under_unknown_scanner_pin,
    unknown_scanner_pins,
)
from iltero_schemas.models.common.pre_deploy_results import pre_deploy_holding
from iltero_schemas.models.common.report_results import (
    APPROVED_BY_RUN_STARTER,
    APPROVER_NOT_LINKED_TO_RUN_STARTER,
    NO_PINS_HELD,
    SERVED_EXCEPTION_RELIED_ON,
    exception_results,
    scanner_reports_result,
)
from iltero_schemas.models.common.run_settings_values import ExceptionsApprovedByTheRunStarter
from iltero_schemas.models.common.run_statement import RunStatement
from iltero_schemas.models.common.verification import PropertyResult
from iltero_schemas.models.common.verification_results import PRE_DEPLOY_RESULT_ORDER
from iltero_schemas.models.iac.report_results import plan_apply_match_result
from iltero_schemas.scanners.common.pin import SCANNER_PIN
from iltero_schemas.scanners.common.pin_digest import SCANNER_PIN_DIGEST
from iltero_schemas.statement.differences import RecordComparison
from iltero_schemas.vectors.kept_files import kept_files_by_digest, kept_files_of
from iltero_schemas.vectors.reader_files import reader_kept_files
from iltero_schemas.vectors.vector_run_statement_cases import case_kept_files, case_record
from iltero_schemas.verifier.statement_results import (
    held_by_run_statement,
    pins_held_by_statement,
    scanner_pin_held,
    scanner_results_entry_held,
)
from tests.common.scanner_reports import record_results_of, scanner_report_problems_of, scanner_reports_result_of
from tests.conftest import VECTORS, documents
from tests.iac.test_models_scanner_results import EVIDENCE, KEPT, SCANNED, _record, _tracked_scanned, kept_files
from tests.records import every_kept_copy, valid_case_record
from tests.statements import record_of, statement_of

# A run the server opened whose plan stage relies on the exceptions the server served, and one that applies them and
# relies on none.
RELIED_ON = "iac_record_of_a_run_the_server_opened_whose_every_plan_failure_a_served_exception_covers"
NOT_RELIED_ON = "iac_record_of_a_run_the_server_opened_keeping_its_commit_review_without_a_commit_review_check"


def _served_files() -> KeptFiles:
    """Every served exceptions document of the vectors, by the digest of its canonical JSON, and every copy a record of
    the vectors kept, as it kept it, and no other file."""
    kept = [canonical_bytes(json.loads(path.read_text(encoding="utf-8"))) for path in documents("served_exceptions")]
    kept += every_kept_copy("served-exceptions.json")
    return KeptFiles(
        scanner_check_mappings={},
        observations={},
        reports={},
        plans={},
        assertions={},
        local_exceptions={},
        served_exceptions={digest(data): data for data in kept},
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
        evaluation_files={},
        resolution_files={},
    )


def _car(record: dict[str, Any]) -> CAR:
    return CAR.model_validate(record, context={SKIP_INTEGRITY_CHECKS: True})


def _result(state: str, reason: str) -> PropertyResult:
    return PropertyResult.model_validate({"state": state, "reason": reason, "detail": None})


def test_a_record_whose_stages_read_no_scanner_report_has_none() -> None:
    record = json.loads((VECTORS / "records" / "iac" / "local_run.json").read_text(encoding="utf-8"))
    assert scanner_reports_result_of(_car(record), _served_files()) == _result("not_assessed", "no_scanner_report")


def test_a_build_that_names_no_scan_has_no_scanner_report() -> None:
    record = json.loads(
        (VECTORS / "records" / "image" / "local_run_build_with_a_build_commit.json").read_text(encoding="utf-8")
    )
    files = reader_kept_files(record, kept_files_of("image/local_run_build_with_a_build_commit"))
    assert scanner_reports_result_of(_car(record), files) == _result("not_assessed", "no_scanner_report")


def test_reports_the_pipeline_ran_are_the_pipelines_word() -> None:
    files = KeptFiles(**kept_files(SCANNED, KEPT))
    assert scanner_reports_result_of(_car(SCANNED), files) == _result("claimed_by_record", "ran_by_pipeline")


def test_reports_the_iltero_cli_ran_of_a_scanner_the_pin_does_not_give_fail() -> None:
    record, files = _tracked_scanned()
    result = scanner_reports_result_of(_car(record), KeptFiles(**files))
    assert (result.state, result.reason) == ("failed", "other_scanner_named")
    assert result.detail is not None and "is not the pinned" in result.detail


def test_reports_the_iltero_cli_ran_of_the_pinned_scanners_are_its_word(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """With a pin that gives what the sample record names, the record's reports are its own claim."""
    record, files = _tracked_scanned()
    named = {
        report["tool"]: report
        for stage in record["stages"].values()
        for report in (stage.get("scanners") or {}).get("reports", [])
        if report["scanner_digest"] is not None
    }
    trivy, checkov = SCANNER_PIN.programs["trivy"], SCANNER_PIN.python_packages["checkov"]
    program = dataclasses.replace(
        trivy.platforms["linux-x86_64"], program_sha256=named["trivy"]["scanner_digest"].removeprefix("sha256:")
    )
    lock = dataclasses.replace(
        checkov.locks[0],
        platform="linux-x86_64",
        python_version=named["checkov"]["python_version"],
        sha256=named["checkov"]["scanner_digest"].removeprefix("sha256:"),
    )
    matching = dataclasses.replace(
        SCANNER_PIN,
        programs={
            "trivy": dataclasses.replace(
                trivy, version=named["trivy"]["tool_version"], platforms={"linux-x86_64": program}
            )
        },
        python_packages={
            "checkov": dataclasses.replace(checkov, version=named["checkov"]["tool_version"], locks=(lock,))
        },
    )
    monkeypatch.setattr(pinned_scanner, "SCANNER_PIN", matching)
    assert scanner_reports_result_of(_car(record), KeptFiles(**files)) == _result(
        "claimed_by_record", "ran_by_iltero_cli"
    )


OTHER_PIN = "sha256:" + "d" * 64


def _under_another_scanner_pin() -> tuple[dict[str, Any], dict[str, Any]]:
    """The tracked record whose reports the Iltero CLI ran, with every stage that names a scanner pin naming another."""
    record, files = _tracked_scanned()
    for stage in record["stages"].values():
        if (stage.get("scanners") or {}).get("scanner_pin_digest") is not None:
            stage["scanners"]["scanner_pin_digest"] = OTHER_PIN
    return record, files


def test_a_record_naming_an_unknown_scanner_pin_fails_with_unknown_scanner_pin() -> None:
    record, files = _under_another_scanner_pin()
    result = scanner_reports_result_of(_car(record), KeptFiles(**files))
    assert (result.state, result.reason) == ("failed", "unknown_scanner_pin")
    assert result.detail is not None and OTHER_PIN in result.detail and "plan stage" in result.detail


def test_a_scanner_pin_a_run_statement_holds_is_not_unknown_and_the_stage_is_said_to_name_another_pin() -> None:
    record, files = _under_another_scanner_pin()
    car = _car(record)
    result = scanner_reports_result(
        car, scanner_report_problems_of(car, KeptFiles(**files)), held_pins=frozenset({OTHER_PIN})
    )
    assert (result.state, result.reason) == ("claimed_by_record", "ran_under_another_scanner_pin")
    assert result.detail is not None and OTHER_PIN in result.detail and "plan stage" in result.detail


def test_a_scanner_pin_an_earlier_release_shipped_gives_ran_under_another_scanner_pin(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    record, files = _under_another_scanner_pin()
    car = _car(record)
    problems = scanner_report_problems_of(car, KeptFiles(**files))
    monkeypatch.setattr(pinned_scanner, "EARLIER_SCANNER_PIN_DIGESTS", frozenset({OTHER_PIN}))
    assert stages_under_unknown_scanner_pin(car, frozenset()) == []
    result = scanner_reports_result(car, problems, held_pins=NO_PINS_HELD)
    assert (result.state, result.reason) == ("claimed_by_record", "ran_under_another_scanner_pin")


def test_a_scanner_pin_an_earlier_release_shipped_is_not_unknown() -> None:
    under = [("plan", OTHER_PIN), ("pre_deploy", "sha256:" + "e" * 64)]
    assert unknown_scanner_pins(under, frozenset({OTHER_PIN}), frozenset()) == [("pre_deploy", "sha256:" + "e" * 64)]
    assert unknown_scanner_pins(under, frozenset(), frozenset({OTHER_PIN})) == [("pre_deploy", "sha256:" + "e" * 64)]
    assert unknown_scanner_pins(under, frozenset(), frozenset()) == under


def test_the_detail_of_an_unknown_scanner_pin_names_the_first_stage_and_how_many_more() -> None:
    record, files = _under_another_scanner_pin()
    car = _car(record)
    plan = car.stages[Stage.PLAN]
    other = plan.model_copy(update={"stage": Stage.PRE_DEPLOY, "scanners": plan.scanners})
    car = car.model_copy(update={"stages": {**car.stages, Stage.PRE_DEPLOY: other}})
    result = scanner_reports_result(car, [], held_pins=NO_PINS_HELD)
    assert (result.state, result.reason) == ("failed", "unknown_scanner_pin")
    assert (
        result.detail is not None and "plan stage" in result.detail and "(and 1 more stages name one)" in result.detail
    )


TRACKED_SCANNED = "iac/tracked_run_scanned_with_the_served_mapping.json"


def _naming(signed: str | None, named: str | None = OTHER_PIN) -> tuple[CAR, RunStatement]:
    """The tracked scanned record whose plan stage names ``named``, and its statement signing ``signed``."""
    car, _ = record_of(TRACKED_SCANNED)
    plan = car.stages[Stage.PLAN]
    assert plan.scanners is not None
    stage = plan.model_copy(update={"scanners": plan.scanners.model_copy(update={"scanner_pin_digest": named})})
    car = car.model_copy(update={"stages": {**car.stages, Stage.PLAN: stage}})
    statement = statement_of(TRACKED_SCANNED)
    settings = statement.predicate.settings.model_copy(update={"scanner_pin_digest": signed})
    predicate = statement.predicate.model_copy(update={"settings": settings})
    return car, statement.model_copy(update={"predicate": predicate})


def _held_by(signed: str | None, named: str | None = OTHER_PIN) -> frozenset[str]:
    """The pins a statement signing ``signed`` holds for the tracked scanned record whose plan stage names ``named``."""
    return pins_held_by_statement(*_naming(signed, named))


def _scanner_reports_held_by(signed: str | None) -> PropertyResult:
    """The ``scanner_reports`` result ``held_by_run_statement`` gives the record whose plan stage names ``OTHER_PIN``,
    read with a statement signing ``signed``, from the result a reader gives it with no statement."""
    car, statement = _naming(signed)
    document = json.loads((VECTORS / "records" / TRACKED_SCANNED).read_text(encoding="utf-8"))
    files = reader_kept_files(document, kept_files_of(TRACKED_SCANNED.removesuffix(".json")))
    found = record_results_of(car, files, finished=False)
    assert (found["scanner_reports"].state, found["scanner_reports"].reason) == ("failed", "unknown_scanner_pin")
    comparison = RecordComparison(
        record_digest=record_of(TRACKED_SCANNED)[1],
        listed_as="subject",
        replaced_by=None,
        differences=[],
        notes=[],
        not_compared=[],
    )
    problems = scanner_report_problems_of(car, files)
    return held_by_run_statement(car, files, found, statement, comparison, problems)["scanner_reports"]


def test_a_statement_holding_the_pin_a_stage_names_reads_the_scanner_reports_again_as_a_run_under_that_pin() -> None:
    held = _scanner_reports_held_by(OTHER_PIN)
    assert (held.state, held.reason) == ("claimed_by_record", "ran_by_iltero_cli")
    assert held.detail is not None and OTHER_PIN in held.detail


def test_a_statement_signing_another_pin_leaves_the_scanner_reports_result_unknown_scanner_pin() -> None:
    held = _scanner_reports_held_by("sha256:" + "e" * 64)
    assert (held.state, held.reason) == ("failed", "unknown_scanner_pin")


def test_a_statement_signing_the_pin_a_stage_names_and_states_holds_that_pin() -> None:
    assert _held_by(OTHER_PIN) == frozenset({OTHER_PIN})


def test_a_statement_signing_another_pin_than_the_stage_names_holds_none() -> None:
    assert _held_by("sha256:" + "e" * 64) == frozenset()


def test_a_statement_signing_no_pin_holds_none() -> None:
    assert _held_by(None) == frozenset()


def test_a_stage_naming_the_shipped_pin_leaves_a_statement_holding_none() -> None:
    assert _held_by(OTHER_PIN, SCANNER_PIN_DIGEST) == frozenset()


def test_a_run_statement_holding_the_pin_a_stage_names_gives_the_result_of_a_run_under_the_shipped_pin() -> None:
    record, files = _under_another_scanner_pin()
    car = _car(record)
    found = _result("claimed_by_record", "ran_under_another_scanner_pin")
    held = scanner_pin_held(found, car)
    assert (held.state, held.reason) == ("claimed_by_record", "ran_by_iltero_cli")
    assert held.detail is not None and OTHER_PIN in held.detail
    other = _result("claimed_by_record", "ran_by_pipeline")
    assert scanner_pin_held(other, car) == other


def test_a_stage_that_states_no_scan_settings_under_another_pin_keeps_the_result_under_a_holding_statement() -> None:
    record, _ = _under_another_scanner_pin()
    car = _car(record)
    plan = car.stages[Stage.PLAN]
    other = plan.model_copy(update={"stage": Stage.PRE_DEPLOY, "scanners": plan.scanners})
    car = car.model_copy(update={"stages": {**car.stages, Stage.PRE_DEPLOY: other}})
    found = _result("claimed_by_record", "ran_under_another_scanner_pin")
    assert [stage for stage, _ in stages_under_another_scanner_pin(car)] == ["plan", "pre_deploy"]
    assert scanner_pin_held(found, car) == found


def test_a_required_group_of_scanners_that_gave_only_gaps_is_not_performed() -> None:
    name = "local_run_scanned_project_required"
    record = _record(name)
    result = scanner_reports_result_of(_car(record), KeptFiles(**kept_files(record, EVIDENCE / name)))
    assert (result.state, result.reason) == ("not_performed", "scanner_requirement_not_met")
    groups = record["stages"]["plan"]["scanners"]["scanner_requirements"]
    named = next(", ".join(sorted(group["any_of"])) for group in groups)
    assert result.detail == f"in the plan stage, the required group of {named} gave only gaps for a check"


def test_a_scanner_verdict_its_kept_files_do_not_give_fails_and_names_the_first_problem() -> None:
    files = kept_files(SCANNED, KEPT)
    files["scanner_check_mappings"] = {}
    result = scanner_reports_result_of(_car(SCANNED), KeptFiles(**files))
    assert (result.state, result.reason) == ("failed", "kept_files_do_not_give_the_verdicts")
    assert result.detail is not None and "more problem" in result.detail


def test_a_plan_stage_that_relies_on_no_served_exception_says_so() -> None:
    car = _car(valid_case_record("iac", NOT_RELIED_ON))
    assert exception_results(car, _served_files(), approved_by_the_run_starter=None) == {
        ("claimed_by_record", "served_exceptions_not_relied_on"): None
    }


def test_a_served_exception_approved_by_the_person_who_started_the_run_is_named() -> None:
    # The case's copy says the person who approved one of the exceptions it relies on started the run.
    car = _car(valid_case_record("iac", RELIED_ON))
    assert exception_results(car, _served_files(), approved_by_the_run_starter=None) == {
        ("claimed_by_record", "served_exception_relied_on"): SERVED_EXCEPTION_RELIED_ON,
        ("claimed_by_record", "served_exception_approved_by_run_starter"): APPROVED_BY_RUN_STARTER,
    }


def test_a_plan_stage_that_relies_on_a_served_exception_its_copy_gives_is_the_records_claim() -> None:
    record = valid_case_record("iac", RELIED_ON)
    used = record["stages"]["plan"]["served_exceptions"]
    files = _served_files()
    document = json.loads(files.served_exceptions[used["digest"]])
    # No one the copy names started the run: one finding per Iltero user, so every same_user finding changes together.
    for exception in document["spec"]["exceptions"]:
        for finding in ("approver_and_run_starter", "requester_and_run_starter"):
            if exception[finding] == "same_user":
                exception[finding] = "different_users"
    data = canonical_bytes(document)
    for ref in record["evidence_refs"]:
        if ref["digest"] == used["digest"]:
            ref.update(digest=digest(data), size_bytes=len(data))
    used["digest"] = digest(data)
    changed = {**files.served_exceptions, digest(data): data}
    results = exception_results(
        _car(record), dataclasses.replace(files, served_exceptions=changed), approved_by_the_run_starter=None
    )
    assert results == {("claimed_by_record", "served_exception_relied_on"): SERVED_EXCEPTION_RELIED_ON}


def test_an_excepted_failure_its_kept_copy_does_not_cover_fails() -> None:
    record = valid_case_record("iac", RELIED_ON)
    record["stages"]["plan"]["served_exceptions"]["excepted_failures"][0]["exception_id"] = "exc_9999"
    results = exception_results(_car(record), _served_files(), approved_by_the_run_starter=None)
    assert ("failed", "kept_exceptions_do_not_hold") in results
    # A copy that does not hold is never described as giving the failures the record names.
    assert results[("claimed_by_record", "served_exception_relied_on")] is None


def test_a_record_that_relied_on_a_project_exception_says_so() -> None:
    record = _record("local_run_suppressed_with_exception")
    files = KeptFiles(**kept_files(record, EVIDENCE / "local_run_suppressed_with_exception"))
    assert exception_results(_car(record), files, approved_by_the_run_starter=None) == {
        ("claimed_by_record", "project_exception_relied_on"): None
    }


# The expected results of the ``exceptions`` and ``scanner_reports`` properties of a record read with no run
# statement, each worked out from its record and kept files.
EXPECTED = [
    {**case, "change_type": change_type}
    for change_type in ("iac", "image")
    for case in json.loads((VECTORS / "reports_expected" / change_type / "cases.json").read_text(encoding="utf-8"))
    if case["property"] in ("exceptions", "scanner_reports")
    and "run_statement" not in case
    and "run_statement_case" not in case["record"]
]


def _expected_record(case: dict[str, Any]) -> tuple[dict[str, Any], KeptFiles]:
    """The record a case names, with the files it kept: the scanner_evidence vector folder of the record it is built on
    when that record read scanner reports, and the served exceptions documents otherwise."""
    change_type = case["change_type"]
    if "case" in case["record"]:
        cases = json.loads((VECTORS / "records_valid" / change_type / "cases.json").read_text(encoding="utf-8"))
        vector = next(c["vector"] for c in cases if c["name"] == case["record"]["case"])
        record = valid_case_record(change_type, case["record"]["case"])
    else:
        vector = case["record"]["vector"]
        record = json.loads((VECTORS / "records" / vector).read_text(encoding="utf-8"))
    name = vector.removeprefix(f"{change_type}/").removesuffix(".json")
    if change_type == "image":
        return record, reader_kept_files(record, kept_files_of(vector))
    scanners = record["stages"].get("plan", {}).get("scanners")
    if "runtime" in record["stages"] or (scanners is not None and record["run"]["opened_by"] == "server"):
        return record, reader_kept_files(record, kept_files_of(vector.removesuffix(".json")))
    scanners = record["stages"].get("plan", {}).get("scanners")
    if scanners is None:
        # The files the record kept that the vectors hold, by its register, beside the served exceptions documents the
        # cases built on it keep.
        files = _served_files()
        kept = kept_files_by_digest(vector.removesuffix(".json"))
        named = {
            stage["served_exceptions"]["digest"] for stage in record["stages"].values() if stage["served_exceptions"]
        }
        served = {copy: data for copy, data in kept.items() if copy in named}
        return record, dataclasses.replace(files, served_exceptions={**files.served_exceptions, **served})
    return record, KeptFiles(**kept_files(record, KEPT if name == "local_run_scanned" else EVIDENCE / name))


@pytest.mark.parametrize("case", EXPECTED, ids=[case["name"] for case in EXPECTED])
def test_each_expected_exception_and_scanner_reports_result_is_the_one_its_record_gives(case: dict[str, Any]) -> None:
    record, files = _expected_record(case)
    car = _car(record)
    if case["property"] == "scanner_reports":
        result = scanner_reports_result_of(car, files)
        assert (result.state, result.reason) == (case["state"], case["reason"])
        return
    # The verifier reads the exception results in order with the pre-deploy results, which say a run the tool opened.
    holding = set(exception_results(car, files, approved_by_the_run_starter=None)) | pre_deploy_holding(car)
    assert (case["state"], case["reason"]) == next(r for r in PRE_DEPLOY_RESULT_ORDER if r in holding)


def _deployed(status: str) -> CAR:
    """The deployed record vector with its binding check's answer read as ``status``, unvalidated, as no record of a
    deployment ends its binding check otherwise than in pass or fail when its plans' digests are compared."""
    car = CAR.model_validate(json.loads((VECTORS / "records" / "iac" / "tracked_run_deployed.json").read_bytes()))
    events = [
        event.model_copy(update={"evaluation": event.evaluation.model_copy(update={"status": status})})
        if event.assertion.id == APPLIED_PLAN_MATCHES_ID
        else event
        for event in car.events_if_listed
    ]
    return car.model_copy(update={"events": events})


@pytest.mark.parametrize(
    ("status", "result"),
    [
        ("pass", ("claimed_by_record", "plan_digests_compared")),
        ("fail", ("failed", "plan_digests_compared")),
        ("unknown", ("could_not_decide", "binding_undecided")),
    ],
)
def test_the_plan_apply_match_is_the_binding_checks_answer(status: str, result: tuple[str, str]) -> None:
    found = plan_apply_match_result(_deployed(status))
    assert (found.state, found.reason) == result


def test_a_record_of_another_activity_has_no_plan_apply_match() -> None:
    document = json.loads((VECTORS / "records" / "image" / "local_run_build.json").read_text(encoding="utf-8"))
    found = plan_apply_match_result(CAR.model_validate(document))
    assert (found.state, found.reason) == ("not_assessed", "not_in_activity")


NOT_LINKED: tuple[str, str] = ("claimed_by_record", "served_exception_approver_not_linked_to_run_starter")


def _excepted_by(approver: str) -> tuple[CAR, KeptFiles]:
    """The record of a run whose plan stage relies on served exceptions, read with a copy whose exceptions are all
    approved by one user the server found to be ``approver`` (``same_user``, ``could_not_tell`` or
    ``different_users``)."""
    case = {
        "record": "iac/tracked_run_every_failure_excepted.json",
        "served_exceptions_set": {f"/spec/exceptions/{each}/approver_and_run_starter": approver for each in range(5)},
    }
    return case_record(case), case_kept_files(case)


@pytest.mark.parametrize("setting", ["recorded", "refused", None])
@pytest.mark.parametrize("approver", ["same_user", "could_not_tell", "different_users"])
def test_a_relied_on_exception_whose_approver_the_server_could_not_link_is_named_only_when_the_settings_record_it(
    setting: ExceptionsApprovedByTheRunStarter | None, approver: str
) -> None:
    car, files = _excepted_by(approver)
    holding = exception_results(car, files, approved_by_the_run_starter=setting)
    assert (NOT_LINKED in holding) == (setting == "recorded" and approver == "could_not_tell")
    if NOT_LINKED in holding:
        assert holding[NOT_LINKED] == APPROVER_NOT_LINKED_TO_RUN_STARTER


def test_the_result_for_an_approver_the_server_could_not_link_comes_before_the_exception_relied_on() -> None:
    assert PRE_DEPLOY_RESULT_ORDER.index(NOT_LINKED) < PRE_DEPLOY_RESULT_ORDER.index(
        ("claimed_by_record", "served_exception_relied_on")
    )


def test_a_difference_in_the_counting_does_not_hide_a_scanner_pin_the_statement_holds(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    record, _ = _under_another_scanner_pin()
    car = _car(record)
    found = scanner_pin_held(_result("claimed_by_record", "ran_under_another_scanner_pin"), car)
    monkeypatch.setattr(
        "iltero_schemas.verifier.statement_results.scanner_results_stated", lambda *_: "no_scanner_results"
    )
    held = scanner_results_entry_held(found, car, cast(Any, None), "digest", pin_held=True)
    assert (held.state, held.reason) == ("claimed_by_record", "ran_by_iltero_cli")
    assert held.detail is not None and "the run statement says no_scanner_results" in held.detail
