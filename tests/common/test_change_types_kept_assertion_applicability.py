"""The rules of ``kept_assertion_applicability_problems``: what it lists for an event of a record read with its kept
files, and what it skips."""

from __future__ import annotations

import dataclasses
import json
from typing import Any

from iltero_schemas.assertions.built_in import BUILT_INS
from iltero_schemas.change_types.common.kept_assertion_applicability import (
    ASSERTION_DOCUMENT_NOT_READABLE,
    ASSERTION_NOT_EVALUATED_BY_THE_ACTIVITY,
    kept_assertion_applicability_problems,
)
from iltero_schemas.models.common.kept_assertions import ASSERTION_NOT_GIVEN
from iltero_schemas.vectors.kept_assertion_applicability_cases import edited_assertion_case
from tests.conftest import VECTORS

CASES: dict[str, dict[str, Any]] = {
    case["name"]: case
    for case in json.loads((VECTORS / "kept_assertion_applicability" / "iac" / "cases.json").read_text("utf-8"))
}
# The events of the postponed-and-settled record that name its assertion: the plan stage's and the post-verify stage's
# settling of the check the plan stage postponed.
EVENTS = [0, 3]


def _problems(name: str) -> list[tuple[str, str]]:
    return kept_assertion_applicability_problems(*edited_assertion_case(CASES[name]))


def test_a_record_whose_events_name_only_assertions_its_activity_evaluates_lists_no_problem() -> None:
    assert _problems("iac_record_whose_assertions_its_activity_evaluates") == []


def test_an_event_whose_assertion_names_a_stage_its_activity_has_no_check_at_is_listed_at_its_stage() -> None:
    expected = [(f"events.{i}.assertion.id", ASSERTION_NOT_EVALUATED_BY_THE_ACTIVITY) for i in EVENTS]
    assert _problems("iac_record_that_evaluated_an_assertion_for_a_stage_its_activity_has_no_check_at") == expected


def test_an_event_that_settles_a_postponed_check_is_asked_at_the_plan_stage_not_its_own() -> None:
    # The postponed check's document names only the plan stage, and the valid record's post-verify event passes.
    car, files = edited_assertion_case(CASES["iac_record_whose_assertions_its_activity_evaluates"])
    settling = [e for e in car.events if e.evaluation.stage.value == "post_verify"]
    assert settling
    assert kept_assertion_applicability_problems(car, files) == []


def test_an_event_whose_assertion_document_is_not_given_is_listed() -> None:
    expected = [(f"events.{i}.assertion", ASSERTION_NOT_GIVEN) for i in EVENTS]
    assert _problems("iac_record_whose_assertion_document_is_not_given") == expected


def test_an_event_whose_assertion_document_the_contract_cannot_read_is_listed() -> None:
    expected = [(f"events.{i}.assertion", ASSERTION_DOCUMENT_NOT_READABLE) for i in EVENTS]
    assert _problems("iac_record_whose_assertion_document_the_contract_cannot_read") == expected


def test_a_built_in_assertion_whose_document_is_not_kept_is_read_from_the_one_this_package_ships() -> None:
    car, files = edited_assertion_case(CASES["iac_record_whose_assertions_its_activity_evaluates"])
    built_ins = {event.assertion.digest for event in car.events if event.assertion.id in BUILT_INS}
    assert built_ins
    kept = {key: value for key, value in files.assertions.items() if key not in built_ins}
    assert kept_assertion_applicability_problems(car, dataclasses.replace(files, assertions=kept)) == []


def test_an_event_of_a_rule_written_by_hand_in_rego_whose_policy_entry_its_activity_evaluates_lists_no_problem() -> (
    None
):
    assert _problems("iac_record_whose_hand_written_rule_its_activity_evaluates") == []


def test_an_event_of_a_rule_written_by_hand_in_rego_whose_policy_entry_is_not_given_is_listed() -> None:
    expected = [(f"events.{i}.assertion", ASSERTION_NOT_GIVEN) for i in EVENTS]
    assert _problems("iac_record_whose_hand_written_rule_has_no_policy_entry_given") == expected


def test_an_event_of_a_rule_written_by_hand_in_rego_for_a_stage_its_activity_has_no_check_at_is_listed() -> None:
    problems = _problems("iac_record_whose_hand_written_rule_names_a_stage_its_activity_has_no_check_at")
    assert problems == [("events.0.assertion.id", ASSERTION_NOT_EVALUATED_BY_THE_ACTIVITY)]
