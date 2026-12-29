"""The cases of ``vectors/scanner_results_not_required/cases.json``: for one assertion only scanners decide and one
subject at the plan stage of an infrastructure change, whether the check was left without a decision by scanners the
run did not need (``models.iac.scanner_results_not_required.scanner_result_not_required``)."""

from __future__ import annotations

from typing import Any

from iltero_schemas.models.common.fields import Status
from iltero_schemas.models.common.verdicts import Evaluated
from iltero_schemas.models.iac.scanner_results_not_required import scanner_result_not_required

DESCRIPTION = (
    "Each entry of cases is one check, of one assertion about one subject, at the plan stage of an infrastructure "
    "change. evaluations holds every evaluation the stage has of the check, and only_scanners_decide says whether its "
    "assertion has no condition of its own. scanner_requirements holds the groups of scanners the run requires. "
    "mapped_scanners names the scanners with a check mapped to the assertion at that stage, scanners_that_reported "
    "those that gave the stage a report, and scanners_with_a_usable_report those of them whose report the stage could "
    "use. scanner_result_not_required says whether no scanner decided the check and the run did not need one to: such "
    "a check does not make the stage incomplete."
)
Evaluation = tuple[str, Status, str | None]
NO_REPORT: Evaluation = ("none", "not_evaluated", "no_scanner_report")
CHECKOV_NOT_RUN: Evaluation = ("checkov", "not_evaluated", "scanner_not_run")
TRIVY_NOT_RUN: Evaluation = ("trivy", "not_evaluated", "scanner_not_run")
TRIVY_NAMES_ONLY_FAILURES: Evaluation = ("trivy", "not_evaluated", "tool_reports_only_failures")
TRIVY_NO_MAPPED_RESULT: Evaluation = ("trivy", "not_evaluated", "no_result_of_the_mapped_checks")
# The case whose assertion has a condition of its own, which the stage says nothing of.
OWN_CONDITION_LEFT_OUT = "the_assertions_own_condition_has_no_evaluation"
CHECKOV, TRIVY, EITHER = ["checkov"], ["trivy"], ["checkov", "trivy"]

# Each case's name, evaluations, required groups of scanners, mapped scanners and scanners that reported.
_CASES: tuple[tuple[str, list[Evaluation], list[list[str]], list[str], list[str]], ...] = (
    ("no_scanner_required_and_none_run", [NO_REPORT], [], CHECKOV, []),
    ("a_scanner_that_can_pass_the_check_required_and_not_run", [CHECKOV_NOT_RUN], [CHECKOV], CHECKOV, []),
    ("either_of_two_scanners_required_and_neither_run", [CHECKOV_NOT_RUN], [EITHER], CHECKOV, []),
    ("either_of_two_scanners_required_and_the_unmapped_one_run", [CHECKOV_NOT_RUN], [EITHER], CHECKOV, TRIVY),
    (
        "either_of_two_scanners_required_and_the_one_that_names_only_failures_run",
        [CHECKOV_NOT_RUN, TRIVY_NAMES_ONLY_FAILURES],
        [EITHER],
        EITHER,
        TRIVY,
    ),
    (
        "either_of_two_scanners_required_and_the_one_run_holds_no_result_of_the_mapped_checks",
        [CHECKOV_NOT_RUN, TRIVY_NO_MAPPED_RESULT],
        [EITHER],
        EITHER,
        TRIVY,
    ),
    ("a_scanner_not_required_holds_no_result_of_the_mapped_checks", [TRIVY_NO_MAPPED_RESULT], [], EITHER, TRIVY),
    ("a_scanner_not_mapped_to_the_check_required_and_not_run", [NO_REPORT], [TRIVY], CHECKOV, []),
    (
        "two_groups_required_and_only_the_one_not_sure_to_decide_met",
        [CHECKOV_NOT_RUN, TRIVY_NAMES_ONLY_FAILURES],
        [CHECKOV, EITHER],
        EITHER,
        TRIVY,
    ),
    ("a_scanner_not_required_fails_the_check", [("checkov", "fail", None)], [], CHECKOV, CHECKOV),
    (
        "a_scanner_not_required_does_not_report_on_the_check",
        [("checkov", "unknown", "not_reported_by_tool")],
        [],
        CHECKOV,
        CHECKOV,
    ),
    (
        "a_result_suppressed_in_the_scanned_source",
        [("checkov", "not_evaluated", "suppressed_in_source")],
        [],
        CHECKOV,
        CHECKOV,
    ),
    (
        "a_result_suppressed_in_the_scanned_source_beside_a_scanner_that_names_only_failures",
        [("checkov", "not_evaluated", "suppressed_in_source"), TRIVY_NAMES_ONLY_FAILURES],
        [],
        EITHER,
        EITHER,
    ),
    (
        "a_report_of_a_version_the_mapping_does_not_allow",
        [("checkov", "not_evaluated", "scanner_version_not_allowed")],
        [],
        CHECKOV,
        CHECKOV,
    ),
    (
        "a_report_that_holds_no_result_at_all",
        [("checkov", "not_evaluated", "no_result_in_the_report")],
        [],
        CHECKOV,
        CHECKOV,
    ),
    (
        "the_assertions_own_condition_passes_and_a_required_scanner_was_not_run",
        [("opa", "pass", None), CHECKOV_NOT_RUN],
        [EITHER],
        CHECKOV,
        TRIVY,
    ),
    ("a_required_scanner_that_names_only_failures_run", [TRIVY_NAMES_ONLY_FAILURES], [TRIVY], TRIVY, TRIVY),
    ("a_required_scanner_that_names_only_failures_not_run", [TRIVY_NOT_RUN], [TRIVY], TRIVY, []),
    (
        "a_required_scanner_mapped_to_another_version_of_the_assertion_and_not_run",
        [NO_REPORT],
        [CHECKOV],
        CHECKOV,
        [],
    ),
    (
        "either_of_two_scanners_required_and_the_unmapped_one_gave_a_report_that_cannot_be_used",
        [CHECKOV_NOT_RUN],
        [EITHER],
        CHECKOV,
        TRIVY,
    ),
    (
        "a_mapped_scanner_not_required_reported_and_has_no_evaluation_of_the_check",
        [NO_REPORT],
        [],
        CHECKOV,
        CHECKOV,
    ),
    (
        "either_of_two_mapped_scanners_required_and_the_one_run_has_no_evaluation_of_the_check",
        [NO_REPORT],
        [EITHER],
        EITHER,
        CHECKOV,
    ),
    ("no_evaluation_of_the_check", [], [], CHECKOV, []),
    (OWN_CONDITION_LEFT_OUT, [NO_REPORT], [], CHECKOV, []),
    ("the_assertions_own_condition_ended_in_an_error", [("opa", "error", "timeout")], [], CHECKOV, []),
)


def _only_scanners_decide(name: str) -> bool:
    return not name.startswith("the_assertions_own_condition")


def _usable(name: str, reported: list[str]) -> list[str]:
    return [] if name.endswith("_that_cannot_be_used") else reported


def cases() -> dict[str, Any]:
    return {
        "description": DESCRIPTION,
        "cases": [
            {
                "name": name,
                "evaluations": [
                    {"engine": engine, "status": status, "status_reason": reason}
                    for engine, status, reason in evaluations
                ],
                "only_scanners_decide": _only_scanners_decide(name),
                "scanner_requirements": [{"any_of": group} for group in groups],
                "mapped_scanners": mapped,
                "scanners_that_reported": reported,
                "scanners_with_a_usable_report": _usable(name, reported),
                "scanner_result_not_required": scanner_result_not_required(
                    [Evaluated(*evaluation) for evaluation in evaluations],
                    only_scanners_decide=_only_scanners_decide(name),
                    scanner_requirements=tuple(frozenset(group) for group in groups),
                    mapped_scanners=mapped,
                    scanners_that_reported=reported,
                    scanners_with_a_usable_report=_usable(name, reported),
                ),
            }
            for name, evaluations, groups, mapped, reported in _CASES
        ],
    }
