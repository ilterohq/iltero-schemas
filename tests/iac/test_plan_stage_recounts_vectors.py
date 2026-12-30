"""The plan stage recount's conformance cases: each names a record, what is edited in it, in its kept plan and in its
reading of the plan, and the problems ``plan_stage_recount_problems`` lists."""

from __future__ import annotations

import dataclasses
import json
import sys
from typing import Any

import pytest

from iltero_schemas.change_types.common.kept_file_problems import kept_file_problems
from iltero_schemas.change_types.iac.change import IacChange
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.iac.plan_coverage import plan_coverage_problems
from iltero_schemas.models.iac.plan_exclusions import named_resource_types_of_targets
from iltero_schemas.models.iac.plan_stage_recount import (
    MORE_THAN_ONE_PLAN,
    PLAN_HIDES_WHAT_IT_DOES,
    PLAN_NOT_GIVEN,
    PLAN_NOT_READABLE,
    READING_NOT_GIVEN,
    READING_NOT_READABLE,
    plan_stage_recount_problems,
)
from iltero_schemas.models.iac.replan_recount import content_name
from iltero_schemas.models.iac.scanner_report_evidence import redacted_plan_digest_or_none
from iltero_schemas.models.iac.stage_assertions import stage_targets
from iltero_schemas.models.iac.tools.terraform_settings import settings_matched_by_inference
from iltero_schemas.vectors.kept_files import kept_files_of
from iltero_schemas.vectors.paths import HAND_MADE_RECORDS
from iltero_schemas.vectors.plan_stage_recount_cases import plan_stage_recount_case
from iltero_schemas.vectors.reader_files import reader_kept_files
from iltero_schemas.vectors.vector_signing_keys import vector_signing_keys
from tests.conftest import VECTORS
from tests.server_runs import verify_es256

CASES: list[dict[str, Any]] = json.loads(
    (VECTORS / "plan_stage_recounts" / "iac" / "cases.json").read_text(encoding="utf-8")
)
RECORDS = sorted(path.name for path in (VECTORS / "records" / "iac").glob("*.json") if path.name != "digests.json")


def _case(name: str) -> dict[str, Any]:
    return next(case for case in CASES if case["name"] == name)


@pytest.mark.parametrize("case", CASES, ids=[case["name"] for case in CASES])
def test_the_recount_lists_the_problems_each_case_names(case: dict[str, Any]) -> None:
    car, files = plan_stage_recount_case(case)
    assert isinstance(car.change, IacChange)
    assert [list(problem) for problem in plan_stage_recount_problems(car, car.change, files)] == case["problems"]


def test_the_cases_cover_every_problem_the_recount_lists() -> None:
    listed = {problem[1] for case in CASES for problem in case["problems"]}
    whole = {
        PLAN_NOT_GIVEN,
        MORE_THAN_ONE_PLAN,
        PLAN_NOT_READABLE,
        PLAN_HIDES_WHAT_IT_DOES,
        READING_NOT_GIVEN,
        READING_NOT_READABLE,
        "is not what the plan it counted leaves out",
        "does not count the resources the plan keeps and removes",
        "does not list the provider source gaps the plan it counted gives",
    }
    assert whole <= listed
    assert {problem.split()[0] for problem in listed - whole} == {"has", "counts"}


@pytest.mark.parametrize("name", [name for name in RECORDS if f"iac/{name}" not in HAND_MADE_RECORDS])
def test_a_record_the_command_line_tool_wrote_has_no_problem(name: str) -> None:
    record = json.loads((VECTORS / "records" / "iac" / name).read_text(encoding="utf-8"))
    car = CAR.model_validate(record, context={SKIP_INTEGRITY_CHECKS: True})
    if not isinstance(car.change, IacChange):
        pytest.skip("not a change that keeps a plan")
    assert plan_stage_recount_problems(car, car.change, reader_kept_files(record, kept_files_of(f"iac/{name}"))) == []


def test_a_missing_result_is_among_the_problems_a_reader_lists() -> None:
    case = _case("a_resource_whose_evaluation_the_record_leaves_out")
    car, files = plan_stage_recount_case(case)
    listed = kept_file_problems(car, files, vector_signing_keys(), verify_es256)
    assert tuple(case["problems"][0]) in listed


def test_an_assertion_whose_document_is_not_given_is_left_to_the_check_of_the_kept_assertions() -> None:
    car, files = plan_stage_recount_case(_case("a_resource_whose_evaluation_the_record_leaves_out"))
    assert isinstance(car.change, IacChange)
    assert plan_stage_recount_problems(car, car.change, dataclasses.replace(files, assertions={})) == []


def test_a_plan_kept_under_a_digest_that_is_not_its_own_is_not_read() -> None:
    car, files = plan_stage_recount_case(_case("every_resource_has_its_evaluations"))
    assert isinstance(car.change, IacChange)
    other = {name: {**plan, "changed": True} for name, plan in files.plans.items() if isinstance(plan, dict)}
    problems = plan_stage_recount_problems(car, car.change, dataclasses.replace(files, plans=other))
    assert problems == [("stages.plan", PLAN_NOT_GIVEN)]


def test_a_plan_stage_that_evaluated_no_assertion_still_needs_its_plan() -> None:
    car, files = plan_stage_recount_case(_case("every_resource_has_its_evaluations"))
    assert isinstance(car.change, IacChange)
    empty = car.model_copy(update={"events": []})
    problems = plan_stage_recount_problems(empty, car.change, dataclasses.replace(files, plans={}))
    assert problems == [("stages.plan", PLAN_NOT_GIVEN)]


def test_two_entries_named_as_the_plan_of_a_run_the_server_opened_are_listed_whether_or_not_both_are_given() -> None:
    car, files = plan_stage_recount_case(_case("every_resource_has_its_evaluations"))
    assert isinstance(car.change, IacChange)
    own = next(ref for ref in car.evidence_refs if ref.collector.tool == "terraform_plan")
    second = "sha256:" + "7" * 64
    entry = own.model_copy(update={"digest": second, "ref_id": content_name(second)})
    two = car.model_copy(update={"evidence_refs": [*car.evidence_refs, entry]})
    assert plan_stage_recount_problems(two, car.change, files) == [("stages.plan", MORE_THAN_ONE_PLAN)]


def test_a_missing_evaluation_of_a_run_the_tool_opened_is_listed() -> None:
    car, files = plan_stage_recount_case(_case("every_resource_has_its_evaluations_in_a_run_the_tool_opened"))
    assert isinstance(car.change, IacChange)
    without = [
        event.model_copy(update={"subject": event.subject.model_copy(update={"key": None, "identities": []})})
        if event.evaluation.stage is Stage.PLAN
        else event
        for event in car.listed_events
    ]
    problems = plan_stage_recount_problems(car.model_copy(update={"events": without}), car.change, files)
    assert problems and all(problem.startswith("has no evaluation of ") for _, problem in problems)


def test_an_evaluation_that_claims_another_source_of_its_assertion_does_not_hide_a_missing_one() -> None:
    car, files = plan_stage_recount_case(_case("a_resource_whose_evaluation_the_record_leaves_out"))
    assert isinstance(car.change, IacChange)
    left = car.listed_events[0]
    provenance = left.provenance.model_copy(update={"assertion_source": "custom_rego"})
    claimed = left.model_copy(update={"provenance": provenance})
    problems = plan_stage_recount_problems(
        car.model_copy(update={"events": [claimed, *car.listed_events]}), car.change, files
    )
    assert [problem.split(" for ")[0] for _, problem in problems] == [f"has no evaluation of {left.assertion.id}"]


def test_a_record_without_a_plan_stage_has_nothing_to_recount() -> None:
    car, files = plan_stage_recount_case(_case("a_resource_whose_evaluation_the_record_leaves_out"))
    assert isinstance(car.change, IacChange)
    others = {stage: each for stage, each in car.stages.items() if stage is not Stage.PLAN}
    assert plan_stage_recount_problems(car.model_copy(update={"stages": others}), car.change, files) == []


def _entry(relation: str, match: object, via: object) -> dict[str, object]:
    return {"relation": relation, "tool_data": {"tool": "terraform", "match": match}, "via": via}


@pytest.mark.parametrize(
    ("entry", "counted"),
    [
        (_entry("configures", "inferred_instance", ["bucket"]), 1),
        (_entry("configures", "inferred_instance", ["for_each", "bucket"]), 1),
        (_entry("configures", "inferred_instance", ["for_each"]), 0),
        (_entry("configures", "inferred_instance", [{"__redacted": True}]), 0),
        (_entry("configures", "instance", ["bucket"]), 0),
        (_entry("configures", {"__unknown": True}, ["bucket"]), 0),
        (_entry("targets", "inferred_instance", ["bucket"]), 0),
    ],
)
def test_only_a_setting_paired_by_inference_through_an_argument_is_counted(
    entry: dict[str, object], counted: int
) -> None:
    assert settings_matched_by_inference([{"related": [entry]}, {"related": None}]) == counted


@pytest.mark.parametrize(
    "resources",
    [{}, "", [{"related": 0}], [{"related": {}}], [{"related": [_entry("configures", "inferred_instance", "bucket")]}]],
)
def test_a_reading_of_another_shape_is_refused_and_never_counted_as_none(resources: object) -> None:
    with pytest.raises(TypeError):
        settings_matched_by_inference(resources)


def test_a_plan_nested_too_deep_for_its_redacted_plan_digest_has_no_digest_and_raises_nothing() -> None:
    # The digest wraps the plan one level deeper, so a plan can have a digest of its own and no redacted plan digest.
    plan: dict[str, object] = {}
    for _ in range(sys.getrecursionlimit()):
        plan = {"resource_changes": plan}
    assert redacted_plan_digest_or_none("terraform", plan) is None
    assert redacted_plan_digest_or_none("terraform", {"resource_changes": []}) is not None


@pytest.mark.parametrize(
    ("kept", "removed", "holds"), [(0, 0, True), (-1, 1, True), (-2, 2, False), (1, 0, False), (-1, 0, False)]
)
def test_a_resource_whose_actions_are_hidden_counts_as_kept_or_removed_but_is_always_counted(
    kept: int, removed: int, holds: bool
) -> None:
    case = _case("a_plan_that_hides_what_it_does_to_a_resource")
    scope = "/stages/plan/coverage/subjects_in_scope"
    car, files = plan_stage_recount_case(case)
    counted = car.stages[Stage.PLAN].coverage.subjects_in_scope
    edits = {f"{scope}/value": counted.value + kept, f"{scope}/removed_by_plan": counted.removed_by_plan + removed}
    car, files = plan_stage_recount_case({**case, "set_record": edits})
    (plan,) = files.plans.values()
    targets, _ = stage_targets(car, Stage.PLAN, files)
    problems = plan_coverage_problems(
        car, Stage.PLAN, "terraform", plan, named_resource_types_of_targets("terraform", targets)
    )
    assert (problems == []) is holds
