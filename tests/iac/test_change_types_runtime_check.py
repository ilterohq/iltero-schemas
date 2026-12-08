"""The ``iac_runtime_check`` activity: its declaration, its record, and the rules of its runtime stage."""

from __future__ import annotations

import copy
import json
from functools import cache
from typing import Any

import pytest
from pydantic import ValidationError

from iltero_schemas.change_types import ACTIVITIES, CHANGE_TYPES, IAC_RUNTIME_CHECK, IacRuntimeCheck
from iltero_schemas.change_types.iac.runtime_check import (
    CUT_SHORT_REASON,
    MAX_RUNTIME_EVENTS,
    cut_short_order,
    runtime_events_problem,
    runtime_resolutions_problem,
)
from iltero_schemas.models.common.assertion import Stage, TargetKind
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.change_type import CHANGE_TYPE_OF, CHECKED_CONTENT_KIND_OF
from iltero_schemas.models.common.checked_content import CheckedDeployedResources, checked_deployed_resources
from iltero_schemas.models.common.coverage import SubjectsInScope, Truncated
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.common.fields import MOST_STAGES_OF_AN_ACTIVITY
from iltero_schemas.models.common.stages import scope_counted_from
from iltero_schemas.models.iac.runtime_resolutions import BOTH_CUT_SHORT_REASON, RESOLUTIONS_CUT_SHORT_REASON
from iltero_schemas.vectors.kept_files import kept_files_of
from iltero_schemas.vectors.reader_files import reader_kept_files
from iltero_schemas.vectors.vector_reports import vector_report
from tests.common.test_models_event import _at
from tests.conftest import VECTORS
from tests.server_runs import verify_es256

TRACKED = "iac/tracked_run_runtime_check"
LOCAL = "iac/local_run_runtime_check"


def _document(name: str) -> dict[str, Any]:
    document: dict[str, Any] = json.loads((VECTORS / "records" / f"{name}.json").read_text(encoding="utf-8"))
    return document


def test_a_runtime_check_is_the_second_activity_of_the_iac_change_type() -> None:
    assert [activity.name for activity in CHANGE_TYPES["iac_change"].activities] == ["iac_change", "iac_runtime_check"]
    assert ACTIVITIES["iac_runtime_check"] is IAC_RUNTIME_CHECK
    assert CHANGE_TYPE_OF["iac_runtime_check"] == "iac_change"
    assert CHECKED_CONTENT_KIND_OF["iac_runtime_check"] == "deployed_resources"


def test_a_runtime_check_has_one_stage_that_changes_and_excepts_nothing() -> None:
    activity = IAC_RUNTIME_CHECK
    assert (activity.run_type, activity.stages) == ("runtime_check", (Stage.RUNTIME,))
    assert dict(activity.server_reference_times) == {Stage.RUNTIME: "token_issued_at"}
    assert dict(activity.required_documents) == {Stage.RUNTIME: ("record", "unresolved_resources")}
    assert activity.carried_out_matches_checked is None and dict(activity.always_evaluated) == {}
    assert activity.stage_that_applies_served_exceptions is None
    assert activity.stages_whose_checks_scanner_results_decide == frozenset({Stage.RUNTIME})
    assert activity.stages_that_apply_project_exceptions == frozenset()
    assert activity.project_may_leave_out == activity.environment_policy_may_leave_out == frozenset()


@pytest.mark.parametrize("name", [TRACKED, LOCAL])
def test_a_record_of_a_runtime_check_is_read(name: str) -> None:
    car = CAR.model_validate(_document(name))
    assert isinstance(car.change, IacRuntimeCheck)
    assert list(car.stages) == [Stage.RUNTIME] and car.expected_stages == [Stage.RUNTIME]
    assert car.stages[Stage.RUNTIME].coverage.subjects_in_scope.counted_from == "runtime_reading"


def test_the_content_a_runtime_check_checked_is_the_reading_and_the_documents_it_was_resolved_against() -> None:
    car = CAR.model_validate(_document(TRACKED))
    stage = car.stages[Stage.RUNTIME]
    assert isinstance(car.change, IacRuntimeCheck)
    assert car.change.applied_identities and IAC_RUNTIME_CHECK.checked_content(car) == CheckedDeployedResources(
        kind="deployed_resources",
        reading_digest=stage.redaction.input.digest,
        identities_digests=sorted(entry.digest for entry in car.change.applied_identities),
    )
    local = CAR.model_validate(_document(LOCAL))
    content = IAC_RUNTIME_CHECK.checked_content(local)
    assert isinstance(content, CheckedDeployedResources) and content.identities_digests == []


def test_a_runtime_stage_counts_its_scope_as_a_runtime_reading_whatever_the_kind_of_its_subjects() -> None:
    for kinds in (set(), {TargetKind.RESOURCE}):
        assert scope_counted_from(IAC_RUNTIME_CHECK, Stage.RUNTIME, kinds) == "runtime_reading"
    with pytest.raises(ValueError, match="about one kind of subject"):
        scope_counted_from(IAC_RUNTIME_CHECK, Stage.RUNTIME, {TargetKind.RESOURCE, TargetKind.DEPLOYMENT})


def test_a_runtime_reading_counts_any_number_of_resources_and_a_unit_counts_one() -> None:
    reading = {
        "counted_from": "runtime_reading",
        "source_digest": "sha256:" + "a" * 64,
        "removed_by_plan": 0,
        "excluded": [],
    }
    assert SubjectsInScope.model_validate({**reading, "value": 0}).value == 0
    assert SubjectsInScope.model_validate({**reading, "value": 7}).value == 7
    with pytest.raises(ValidationError, match="a scope counted from a unit is that one subject"):
        SubjectsInScope.model_validate({**reading, "counted_from": "deployment_unit", "value": 7})
    with pytest.raises(ValidationError, match="nothing removed by a plan or excluded"):
        SubjectsInScope.model_validate({**reading, "value": 7, "removed_by_plan": 1})


def test_a_run_the_server_opened_names_the_environment_it_read_and_a_run_the_tool_opened_may_name_none() -> None:
    server = _document(TRACKED)
    server["subject"]["environment"] = None
    with pytest.raises(ValidationError, match="names the environment the run was opened for"):
        CAR.model_validate(server)
    local = _document(LOCAL)
    local["subject"]["environment"] = None
    assert CAR.model_validate(local).subject.environment is None


FIXED_ORDER = "lists its evaluations in the order the contract fixes"


@cache
def _runtime_event() -> AssuranceEvent:
    return AssuranceEvent.model_validate(_at("runtime"))


def _event(status: str, assertion_id: str, subject_key: str) -> AssuranceEvent:
    """An evaluation at the runtime stage, with what the order of a stage cut short reads."""
    event = _runtime_event()
    return event.model_copy(
        update={
            "assertion": event.assertion.model_copy(update={"id": assertion_id}),
            "subject": event.subject.model_copy(update={"key": subject_key}),
            "evaluation": event.evaluation.model_copy(update={"status": status}),
        }
    )


def _in_the_order_of_a_cut_short_stage(count: int) -> list[AssuranceEvent]:
    """``count`` evaluations: the first two fail, the others pass, each in the order a stage cut short keeps."""
    return [
        _event("fail" if index < 2 else "pass", f"ILT.IAC.RESOURCE.VEC.CHECK{index:06d}", "sha256:" + "a" * 64)
        for index in range(count)
    ]


def _cut_short(limit: int = MAX_RUNTIME_EVENTS, reason: str = CUT_SHORT_REASON) -> Truncated:
    return Truncated(value=True, limit=limit, reason=reason)


NOT_CUT_SHORT = Truncated(value=False, limit=None, reason=None)


def test_a_runtime_stage_that_lists_more_evaluations_than_the_limit_is_refused() -> None:
    events = _in_the_order_of_a_cut_short_stage(MAX_RUNTIME_EVENTS + 1)
    assert (
        runtime_events_problem(events, NOT_CUT_SHORT)
        == f"a runtime stage lists at most {MAX_RUNTIME_EVENTS} evaluations"
    )
    assert (
        runtime_events_problem(events, _cut_short())
        == f"a runtime stage lists at most {MAX_RUNTIME_EVENTS} evaluations"
    )


def test_a_runtime_stage_cut_short_lists_exactly_the_limit_in_the_order_the_contract_fixes() -> None:
    events = _in_the_order_of_a_cut_short_stage(MAX_RUNTIME_EVENTS)
    assert runtime_events_problem(events, _cut_short()) is None
    assert runtime_events_problem(events, NOT_CUT_SHORT) is None
    below = "lists exactly 50000 evaluations, its limit"
    assert "names its limit, 50000" in str(runtime_events_problem(events[:-1], _cut_short(MAX_RUNTIME_EVENTS - 1)))
    assert below in str(runtime_events_problem(events[:-1], _cut_short()))
    assert "names one of the reasons" in str(runtime_events_problem(events, _cut_short(reason="sampled")))
    other_order = [*events[2:3], *events[:2], *events[3:]]
    assert FIXED_ORDER in str(runtime_events_problem(other_order, _cut_short()))
    passing_first = [*events[2:], *events[:2]]
    assert FIXED_ORDER in str(runtime_events_problem(passing_first, _cut_short()))


def _vector_event(description: dict[str, Any]) -> AssuranceEvent:
    """The runtime evaluation a case of ``runtime_cut_short_order`` describes."""
    event = _event(description["status"], description["assertion_id"], description["subject_key"])
    named = description["evaluator"]
    evaluator = None
    if named is not None:
        evaluator = event.provenance.evaluator.model_copy(  # type: ignore[union-attr]
            update={"engine": named["engine"], "version": named["version"], "digest": named["digest"]}
        )
    provenance = event.provenance.model_copy(update={"evaluator": evaluator})
    subject = event.subject.model_copy(update={"key": description["subject_key"]})
    return event.model_copy(update={"provenance": provenance, "subject": subject})


ORDER_CASES = json.loads((VECTORS / "runtime_cut_short_order" / "cases.json").read_text(encoding="utf-8"))["cases"]


@pytest.mark.parametrize("case", ORDER_CASES, ids=lambda case: case["name"])
def test_the_order_of_a_cut_short_stage_is_the_one_the_vectors_give(case: dict[str, Any]) -> None:
    named = {each["name"]: _vector_event(each) for each in case["events"]}
    kept = sorted(named, key=lambda name: cut_short_order(named[name]))
    assert kept == case["kept_order"]
    assert sorted(case["kept_order"]) == sorted(named)


def test_the_limit_of_a_runtime_stage_is_below_the_most_events_a_record_holds() -> None:
    assert MAX_RUNTIME_EVENTS < CAR.model_fields["events"].metadata[0].max_length


def test_a_runtime_stage_claims_its_report_of_deployed_resources_with_zero_or_many_evaluations() -> None:
    car = CAR.model_validate(_document(LOCAL))
    files = reader_kept_files(_document(LOCAL), kept_files_of(LOCAL))
    claimed = {("claimed_by_record", "report_of_deployed_resources"): None}
    assert dict(IAC_RUNTIME_CHECK.scanner_reports_results(car, files)) == claimed
    tracked = CAR.model_validate(_document(TRACKED))
    tracked_files = reader_kept_files(_document(TRACKED), kept_files_of(TRACKED))
    assert len(tracked.events) == 2
    assert dict(IAC_RUNTIME_CHECK.scanner_reports_results(tracked, tracked_files)) == claimed


def test_the_most_stages_that_bound_a_record_are_the_most_any_activity_has() -> None:
    assert MOST_STAGES_OF_AN_ACTIVITY == max(len(activity.stages) for activity in ACTIVITIES.values())


def test_only_the_runtime_stage_counts_its_scope_as_a_runtime_reading() -> None:
    document = _document("image/tracked_run_external_scan")
    document["stages"]["plan"]["coverage"]["subjects_in_scope"]["counted_from"] = "runtime_reading"
    with pytest.raises(ValidationError, match="only the runtime stage counts its scope as runtime_reading"):
        CAR.model_validate(document)


def test_the_runtime_stage_keeps_the_redacted_reading_it_counted_as_an_entry_of_the_register() -> None:
    document = _document(LOCAL)
    reading = document["stages"]["runtime"]["redaction"]["input"]["digest"]
    assert [ref["digest"] for ref in document["evidence_refs"]].count(reading) == 1
    document["evidence_refs"] = [ref for ref in document["evidence_refs"] if ref["digest"] != reading]
    # The reading is the report the stage kept, so the register's entry of the report is the one it lacks.
    with pytest.raises(ValidationError, match="the prowler report the runtime stage kept is an entry of the evidence"):
        CAR.model_validate(document)


def test_the_deployed_resources_name_the_identities_documents_sorted_each_once() -> None:
    reading, first, second = "sha256:" + "0" * 64, "sha256:" + "1" * 64, "sha256:" + "2" * 64
    assert checked_deployed_resources(reading, [first, second]).identities_digests == [first, second]
    for digests in ([second, first], [first, first]):
        with pytest.raises(ValidationError, match="named sorted, each once"):
            checked_deployed_resources(reading, digests)
    with pytest.raises(ValidationError):
        checked_deployed_resources(reading, [first] * 65)


@pytest.mark.parametrize(
    ("name", "opened_by"),
    [(TRACKED, "server"), (LOCAL, "local")],
)
def test_a_verifier_gives_a_runtime_check_the_results_of_its_property_table(name: str, opened_by: str) -> None:
    properties = vector_report("iac", {"record": {"vector": f"{name}.json"}}, verify_es256).properties
    results = {key: (found.state, found.reason) for key, found in properties}
    not_in_activity = ("not_assessed", "not_in_activity")
    server = opened_by == "server"
    assert results["integrity"] == ("claimed_by_record", "file_digests")
    assert results["source_identity"] == (
        ("not_assessed", "ci_job_held_by_server") if server else ("not_performed", "run_opened_locally")
    )
    assert results["reference_time"] == (
        ("claimed_by_record", "server") if server else ("not_performed", "runner_clock")
    )
    assert results["scanner_reports"] == ("claimed_by_record", "report_of_deployed_resources")
    for name_of_property in (
        "approval_identity",
        "plan_apply_match",
        "exceptions",
        "commit_review",
        "plan_age",
        "apply_job_approval_order",
        "received_plan_file",
        "rendered_plan",
        "pinned_plan",
        "replan_resource_actions",
    ):
        assert results[name_of_property] == not_in_activity, name_of_property
    assert results["check_after_deployment"] == ("not_assessed", "no_drift_check_supplied")
    assert results["deployment_coverage"] == ("not_assessed", None)
    assert results["stage_completeness"] == ("claimed_by_record", "expected_stages")


def test_a_runtime_stage_in_a_record_of_a_change_that_applies_a_plan_is_refused() -> None:
    document = copy.deepcopy(_document("iac/tracked_run"))
    document["expected_stages"].append("runtime")
    with pytest.raises(ValidationError, match="a record of iac_change has no runtime stage"):
        CAR.model_validate(document)


def test_a_runtime_stage_counts_the_resources_that_resolve_to_its_unit_and_lists_each() -> None:
    assert runtime_resolutions_problem(0, NOT_CUT_SHORT, 0, 0) is None
    assert "counts the resources that resolve to its unit" in str(runtime_resolutions_problem(0, NOT_CUT_SHORT, 1, 0))


def test_a_runtime_stage_whose_resolutions_were_cut_short_lists_the_limit_and_counts_more() -> None:
    cut = _cut_short(reason=RESOLUTIONS_CUT_SHORT_REASON)
    assert runtime_resolutions_problem(MAX_RUNTIME_EVENTS, cut, MAX_RUNTIME_EVENTS + 1, 0) is None
    for listed, limit, counted in (
        (MAX_RUNTIME_EVENTS - 1, MAX_RUNTIME_EVENTS, MAX_RUNTIME_EVENTS + 1),
        (MAX_RUNTIME_EVENTS, MAX_RUNTIME_EVENTS - 1, MAX_RUNTIME_EVENTS + 1),
        (MAX_RUNTIME_EVENTS, MAX_RUNTIME_EVENTS, MAX_RUNTIME_EVENTS),
    ):
        problem = runtime_resolutions_problem(listed, _cut_short(limit, RESOLUTIONS_CUT_SHORT_REASON), counted, 0)
        assert "cut short lists exactly" in str(problem)


def test_one_marker_names_both_lists_exactly_when_both_reach_the_limit() -> None:
    over = MAX_RUNTIME_EVENTS + 1
    both = _cut_short(reason=BOTH_CUT_SHORT_REASON)
    assert runtime_resolutions_problem(MAX_RUNTIME_EVENTS, both, over, MAX_RUNTIME_EVENTS) is None
    resolutions_only = _cut_short(reason=RESOLUTIONS_CUT_SHORT_REASON)
    for marker, events in ((both, 0), (resolutions_only, MAX_RUNTIME_EVENTS)):
        problem = runtime_resolutions_problem(MAX_RUNTIME_EVENTS, marker, over, events)
        assert "names its evaluations too exactly when it lists as many evaluations" in str(problem)


def test_a_stage_cut_short_for_its_resolutions_alone_lists_fewer_evaluations_than_its_limit_or_in_the_fixed_order() -> (
    None
):
    assert runtime_events_problem([], _cut_short(reason=RESOLUTIONS_CUT_SHORT_REASON)) is None
    assert runtime_events_problem([], _cut_short(reason=BOTH_CUT_SHORT_REASON)) is not None


def test_a_stage_that_lists_as_many_evaluations_as_its_limit_lists_them_in_the_fixed_order_whatever_it_says() -> None:
    events = _in_the_order_of_a_cut_short_stage(MAX_RUNTIME_EVENTS)
    for marker in (NOT_CUT_SHORT, _cut_short(), _cut_short(reason=BOTH_CUT_SHORT_REASON)):
        assert runtime_events_problem(events, marker) is None
        assert "in the order the contract fixes" in str(runtime_events_problem(events[::-1], marker))
    resolutions_only = _cut_short(reason=RESOLUTIONS_CUT_SHORT_REASON)
    assert "in the order the contract fixes" in str(runtime_events_problem(events[::-1], resolutions_only))


def _read(read_at: str) -> dict[str, Any]:
    document = _document(TRACKED)
    document["change"]["read_at"] = read_at
    return document


def test_a_reading_long_before_the_stage_is_accepted_by_the_record() -> None:
    # The record gives no lower bound: the run statement does.
    car = CAR.model_validate(_read("2026-11-20T00:00:00.000Z"))
    assert isinstance(car.change, IacRuntimeCheck) and car.change.read_at == "2026-11-20T00:00:00.000Z"


def test_a_reading_301_seconds_after_the_stage_observed_is_refused() -> None:
    with pytest.raises(ValidationError, match="no later than its runtime stage observed, allowing 300 seconds"):
        CAR.model_validate(_read("2026-12-04T21:15:01.000Z"))


def test_a_reading_300_seconds_after_the_stage_observed_is_accepted() -> None:
    assert CAR.model_validate(_read("2026-12-04T21:15:00.000Z"))
