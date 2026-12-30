"""A check no scanner decided does not make its plan stage incomplete when the run required no scanner sure to."""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any

import pytest

from iltero_schemas.assertions.paths import SHIPPED_DOCUMENTS
from iltero_schemas.ast.document import load_document
from iltero_schemas.change_types.common.kept_assertion_applicability import (
    OWN_CONDITION_EVALUATION_MISSING,
    kept_assertion_applicability_problems,
)
from iltero_schemas.models.common.assertion import Stage, TechnicalAssertion
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.coverage import stage_outcome
from iltero_schemas.models.common.coverage_gaps import SCANNER_RESULT_NOT_REQUIRED, count_of
from iltero_schemas.models.common.evidence_status import SCANNER_RESULTS_REASON
from iltero_schemas.models.common.fields import AssertionRef
from iltero_schemas.models.common.scanners import RecordedScannerRequirement
from iltero_schemas.models.common.verdicts import Evaluated
from iltero_schemas.models.iac.scanner_check_mapping import ScannerCheckMapping
from iltero_schemas.models.iac.scanner_results_not_required import (
    NO_SCANNER_DECIDED_REASONS,
    checks_with_no_scanner_result_required,
    events_of_checks_without_their_own_result,
    miscounted_from_the_kept_mappings,
    miscounted_from_the_record,
    scanner_result_not_required,
    usable_reports,
)
from iltero_schemas.scanner_check_mappings.iac.shipped import SHIPPED_MAPPING
from iltero_schemas.vectors import VECTORS
from iltero_schemas.vectors.kept_assertion_applicability_cases import edited_assertion_case
from tests.records import valid_case_record

CASES = json.loads((VECTORS / "scanner_results_not_required" / "cases.json").read_text(encoding="utf-8"))["cases"]
UNDECIDED = "iac_record_whose_check_no_scanner_decided_does_not_make_its_plan_stage_incomplete"
CHECKOV_NOT_RUN = Evaluated("checkov", "not_evaluated", "scanner_not_run")


@pytest.mark.parametrize("case", CASES, ids=lambda case: case["name"])
def test_each_conformance_case_gives_its_answer(case: dict[str, Any]) -> None:
    found = scanner_result_not_required(
        [Evaluated(**each) for each in case["evaluations"]],
        only_scanners_decide=case["only_scanners_decide"],
        scanner_requirements=tuple(frozenset(group["any_of"]) for group in case["scanner_requirements"]),
        mapped_scanners=case["mapped_scanners"],
        scanners_that_reported=case["scanners_that_reported"],
        scanners_with_a_usable_report=case["scanners_with_a_usable_report"],
    )
    assert found is case["scanner_result_not_required"]


def _not_required(
    *evaluations: Evaluated, groups: Sequence[str] = (), mapped: Sequence[str] = ("checkov",), reported: str = ""
) -> bool:
    return scanner_result_not_required(
        evaluations,
        only_scanners_decide=True,
        scanner_requirements=tuple(frozenset(group.split()) for group in groups),
        mapped_scanners=mapped,
        scanners_that_reported=reported.split(),
        scanners_with_a_usable_report=reported.split(),
    )


def test_a_report_that_was_silenced_or_could_not_be_used_still_makes_the_stage_incomplete() -> None:
    for reason in ("suppressed_in_source", "scanner_version_not_allowed", "no_result_in_the_report"):
        assert reason not in NO_SCANNER_DECIDED_REASONS
        assert not _not_required(Evaluated("checkov", "not_evaluated", reason), reported="checkov")


def test_a_run_that_requires_one_of_two_scanners_and_was_given_neither_stays_incomplete() -> None:
    assert not _not_required(CHECKOV_NOT_RUN, groups=["checkov trivy"])
    assert _not_required(CHECKOV_NOT_RUN, groups=["checkov trivy"], reported="trivy")


def test_a_required_scanner_that_can_pass_the_check_is_needed_whatever_else_reported() -> None:
    assert not _not_required(CHECKOV_NOT_RUN, groups=["checkov"], reported="trivy")


def test_a_check_with_no_evaluation_is_never_one_the_run_did_not_need() -> None:
    assert not _not_required()


def _record() -> CAR:
    return CAR.model_validate(valid_case_record("iac", UNDECIDED))


def test_the_stage_is_met_and_its_evidence_has_gaps_for_the_check() -> None:
    plan = _record().stages[Stage.PLAN]
    assert plan.coverage.status_counts["not_evaluated"] == 1
    assert count_of(plan.coverage.gaps, SCANNER_RESULT_NOT_REQUIRED) == 1
    assert (plan.verdict.value, plan.evidence_status.value) == ("met", "has_gaps")
    assert [(gap.reason, gap.detail) for gap in plan.evidence_status.reasons] == [
        (
            SCANNER_RESULTS_REASON,
            "no scanner decided 1 check that only a scanner can decide, and the run did not require a scanner result "
            "for it",
        )
    ]


def test_several_such_checks_are_named_in_the_plural() -> None:
    coverage = _record().stages[Stage.PLAN].coverage
    gaps = [
        gap.model_copy(update={"count": 2}) if gap.kind == SCANNER_RESULT_NOT_REQUIRED else gap for gap in coverage.gaps
    ]
    counts = {**coverage.status_counts, "not_evaluated": 2, "pass": 0}
    outcome = stage_outcome(coverage.model_copy(update={"status_counts": counts, "gaps": gaps}))
    assert outcome.evidence_status.reasons[0].detail == (
        "no scanner decided 2 checks that only a scanner can decide, and the run did not require a scanner result for "
        "them"
    )


def test_another_check_that_was_not_evaluated_still_makes_the_stage_incomplete() -> None:
    coverage = _record().stages[Stage.PLAN].coverage
    counts = {**coverage.status_counts, "not_evaluated": 2, "pass": 0}
    outcome = stage_outcome(coverage.model_copy(update={"status_counts": counts}))
    assert (outcome.verdict.value, outcome.verdict.reason) == ("incomplete", "not_evaluated")
    assert outcome.evidence_status.reasons[0].detail == (
        "1 of 2 required checks were not evaluated, besides 1 that the run did not require a scanner result for"
    )


def _requiring(car: CAR, group: list[str], *, counted: bool) -> CAR:
    """``car`` with a plan stage that requires one scanner of ``group`` and was given no report."""
    with_scanners = CAR.model_validate(
        json.loads((VECTORS / "records" / "iac" / "local_run_scanner_required.json").read_text(encoding="utf-8"))
    ).stages[Stage.PLAN]
    assert with_scanners.scanners is not None
    requirement = RecordedScannerRequirement.model_validate({"any_of": group, "source": "project_file"})
    scanners = with_scanners.scanners.model_copy(update={"scanner_requirements": [requirement], "reports": []})
    plan = car.stages[Stage.PLAN]
    gaps = [gap for gap in plan.coverage.gaps if counted or gap.kind != SCANNER_RESULT_NOT_REQUIRED]
    coverage = plan.coverage.model_copy(update={"gaps": gaps})
    return car.model_copy(
        update={"stages": {Stage.PLAN: plan.model_copy(update={"scanners": scanners, "coverage": coverage})}}
    )


def _project_mapping(car: CAR, *, version: str) -> ScannerCheckMapping:
    """A project's mapping of a Checkov check to the assertion no scanner decided, in ``version``."""
    cited = next(event.assertion for event in car.listed_events if event.evaluation.status == "not_evaluated")
    entry = next(
        entry
        for entry in SHIPPED_MAPPING.spec.assertion_mappings
        if any(checks.tool == "checkov" and checks.stage is Stage.PLAN for checks in entry.scanner_checks)
    )
    assertion = entry.assertion.model_copy(update={"id": cited.id, "version": version, "digest": cited.digest})
    spec = SHIPPED_MAPPING.spec.model_copy(
        update={"assertion_mappings": [entry.model_copy(update={"assertion": assertion})]}
    )
    return SHIPPED_MAPPING.model_copy(update={"spec": spec})


@pytest.mark.parametrize("version", ["1.0.0", "0.9.0"], ids=["the version checked", "an earlier version"])
def test_a_mapping_that_names_the_assertion_shows_its_required_scanner_was_needed(version: str) -> None:
    """The record holds no evaluation by Checkov, so only the kept mapping shows it is mapped to the assertion."""
    car = _record()
    mappings = [_project_mapping(car, version=version)]
    counted, left_out = (_requiring(car, ["checkov"], counted=each) for each in (True, False))
    assert miscounted_from_the_record(counted) == miscounted_from_the_record(left_out) == []
    assert [where for where, _what in miscounted_from_the_kept_mappings(counted, mappings)] == ["stages.plan.coverage"]
    assert miscounted_from_the_kept_mappings(left_out, mappings) == []


def test_a_required_scanner_no_mapping_names_for_the_assertion_leaves_the_check_counted() -> None:
    car = _record()
    assert miscounted_from_the_kept_mappings(_requiring(car, ["checkov"], counted=True), [SHIPPED_MAPPING]) == []
    wrong = miscounted_from_the_kept_mappings(_requiring(car, ["checkov"], counted=False), [SHIPPED_MAPPING])
    assert [where for where, _what in wrong] == ["stages.plan.coverage"]


def test_a_stage_that_requires_no_scanner_shows_its_count_without_its_mappings() -> None:
    car = _record()
    assert miscounted_from_the_record(car) == []
    assert miscounted_from_the_kept_mappings(car, [_project_mapping(car, version="1.0.0")]) == []


def test_a_mapping_of_an_earlier_version_never_excuses_a_check_its_scanners_report_may_fail() -> None:
    """No scanner is required, and Checkov gave a report, but it has no evaluation of the assertion's check."""
    car = _requiring(_record(), ["checkov"], counted=True)
    plan = car.stages[Stage.PLAN]
    assert plan.scanners is not None
    scanned = CAR.model_validate(
        json.loads((VECTORS / "records" / "iac" / "local_run_scanned.json").read_text(encoding="utf-8"))
    )
    given = scanned.stages[Stage.PLAN].scanners
    assert given is not None
    scanners = plan.scanners.model_copy(update={"scanner_requirements": [], "reports": given.reports})
    car = car.model_copy(update={"stages": {Stage.PLAN: plan.model_copy(update={"scanners": scanners})}})
    assert miscounted_from_the_record(car) == []
    wrong = miscounted_from_the_kept_mappings(car, [_project_mapping(car, version="0.9.0")])
    assert [where for where, _what in wrong] == ["stages.plan.coverage"]


@pytest.mark.parametrize("reason", sorted(NO_SCANNER_DECIDED_REASONS))
def test_a_check_whose_own_condition_was_left_out_is_listed_whatever_a_scanner_said(reason: str) -> None:
    """A record that keeps only a silent scanner's evaluation of a check its assertion's own condition decides."""
    cases = json.loads((VECTORS / "kept_assertion_applicability" / "iac" / "cases.json").read_text(encoding="utf-8"))
    name = "iac_record_that_says_no_scanner_decided_a_check_its_assertions_own_condition_decides"
    car, files = edited_assertion_case(next(case for case in cases if case["name"] == name))
    first, *others = car.listed_events
    silent = first.model_copy(update={"evaluation": first.evaluation.model_copy(update={"status_reason": reason})})
    car = car.model_copy(update={"events": [silent, *others]})
    assert kept_assertion_applicability_problems(car, files) == [
        ("events.0.evaluation", OWN_CONDITION_EVALUATION_MISSING)
    ]


def test_a_scanners_pass_beside_no_result_of_the_assertions_own_condition_is_listed() -> None:
    cases = json.loads((VECTORS / "kept_assertion_applicability" / "iac" / "cases.json").read_text(encoding="utf-8"))
    name = "iac_record_that_keeps_a_scanners_pass_and_leaves_out_the_result_of_the_assertions_own_condition"
    case = next(case for case in cases if case["name"] == name)
    car, files = edited_assertion_case(case)
    (listed,) = kept_assertion_applicability_problems(car, files)
    event = car.listed_events[int(listed[0].split(".")[1])]
    assert (event.engine, event.evaluation.status, listed[1]) == ("checkov", "pass", OWN_CONDITION_EVALUATION_MISSING)
    assert kept_assertion_applicability_problems(*edited_assertion_case({**case, "events_left_out": []})) == []


def test_a_condition_that_could_not_be_evaluated_beside_a_scanners_pass_is_not_listed() -> None:
    """The record says so itself, and its stage counts a gap for it."""
    cases = json.loads((VECTORS / "kept_assertion_applicability" / "iac" / "cases.json").read_text(encoding="utf-8"))
    name = "iac_record_that_keeps_a_scanners_pass_and_leaves_out_the_result_of_the_assertions_own_condition"
    case = next(case for case in cases if case["name"] == name)
    car, files = edited_assertion_case({**case, "events_left_out": []})
    (left_out,) = case["events_left_out"]
    event = car.listed_events[left_out]
    evaluation = event.evaluation.model_copy(
        update={"status": "not_evaluated", "status_reason": "evaluator_unavailable", "observations": None}
    )
    provenance = event.provenance.model_copy(update={"evaluator": None, "bundle": None})
    unavailable = event.model_copy(update={"evaluation": evaluation, "provenance": provenance})
    events = [unavailable if index == left_out else each for index, each in enumerate(car.listed_events)]
    assert kept_assertion_applicability_problems(car.model_copy(update={"events": events}), files) == []


def test_the_checks_are_given_by_assertion_and_subject_and_a_document_with_a_condition_is_never_one() -> None:
    car = _record()
    left = next(event for event in car.listed_events if event.evaluation.status == "not_evaluated")
    shipped = {
        name: TechnicalAssertion.model_validate(load_document(SHIPPED_DOCUMENTS[name].read_text("utf-8")))
        for name in (
            "ILT.IAC.RESOURCE.AWS.IAM.NO_FULL_ADMIN_POLICY",
            "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC",
        )
    }
    only_scanners, own_condition = shipped.values()

    def found(documents: dict[str, TechnicalAssertion]) -> list[tuple[AssertionRef, str | None]]:
        return checks_with_no_scanner_result_required(
            car.listed_events, documents=documents, scanner_requirements=(), mappings=[], scanners=None
        )

    check = (left.assertion, left.subject.key)
    assert found({}) == found({left.assertion.digest: only_scanners}) == [check]
    assert found({left.assertion.digest: own_condition}) == []


def test_the_events_of_the_check_are_found_and_no_others() -> None:
    car = _record()
    assert [
        car.listed_events[index].evaluation.status_reason for index in events_of_checks_without_their_own_result(car)
    ] == ["no_scanner_report"]


@pytest.mark.parametrize(
    "unread",
    [
        {"results_read": 0},
        {"malformed_results": 1},
        {"redacted_results": 1},
        {"tool_parsing_errors": 1},
        {"results_not_listed": 1},
    ],
    ids=lambda unread: next(iter(unread)),
)
def test_a_report_that_holds_no_result_or_was_not_read_in_full_does_not_count_as_given(unread: dict[str, int]) -> None:
    scanned = CAR.model_validate(
        json.loads((VECTORS / "records" / "iac" / "local_run_scanned.json").read_text(encoding="utf-8"))
    )
    scanners = scanned.stages[Stage.PLAN].scanners
    assert scanners is not None
    assert usable_reports(scanners) == {"checkov", "trivy"}
    reports = [report.model_copy(update=unread if report.tool == "trivy" else {}) for report in scanners.reports]
    assert usable_reports(scanners.model_copy(update={"reports": reports})) == {"checkov"}
    assert usable_reports(None) == frozenset()
