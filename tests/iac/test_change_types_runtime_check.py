"""The ``iac_runtime_check`` activity: its declaration, its record, and the rules of its runtime stage."""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest
from pydantic import ValidationError

from iltero_schemas.change_types import ACTIVITIES, CHANGE_TYPES, IAC_RUNTIME_CHECK, IacRuntimeCheck
from iltero_schemas.change_types.iac.runtime_check import (
    resolutions_of_the_unit_problem,
    runtime_cut_short_problem,
    runtime_resolutions_problem,
)
from iltero_schemas.models.common.assertion import Stage, TargetKind
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.change_type import CHANGE_TYPE_OF, CHECKED_CONTENT_KIND_OF
from iltero_schemas.models.common.checked_content import CheckedDeployedResources, checked_deployed_resources
from iltero_schemas.models.common.coverage_parts import SubjectsInScope, Truncated
from iltero_schemas.models.common.fields import MOST_STAGES_OF_AN_ACTIVITY
from iltero_schemas.models.common.size_limits import MEBIBYTE
from iltero_schemas.models.common.stages import scope_counted_from
from iltero_schemas.models.iac.applied_identities import (
    MAX_APPLIED_IDENTITIES_BYTES,
    applied_identities_size_problem,
)
from iltero_schemas.models.iac.runtime_resolution_files import ListedResolutionFile, RuntimeCheckResolutions
from iltero_schemas.vectors.kept_files import kept_files_of
from iltero_schemas.vectors.reader_files import reader_kept_files
from iltero_schemas.vectors.vector_reports import vector_report
from tests.common.scanner_reports import scanner_report_problems_of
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


NOT_CUT_SHORT = Truncated(value=False, limit=None, reason=None)


@pytest.mark.parametrize(
    "cut_short",
    [
        Truncated(value=True, limit=None, reason=None),
        Truncated(value=True, limit=5, reason="evaluations_over_the_limit"),
        Truncated(value=False, limit=5, reason=None),
        Truncated(value=False, limit=None, reason="sampled"),
    ],
)
def test_a_runtime_stage_is_never_cut_short(cut_short: Truncated) -> None:
    assert runtime_cut_short_problem(NOT_CUT_SHORT) is None
    assert runtime_cut_short_problem(cut_short) == "a runtime stage is never cut short"


def test_a_record_of_a_runtime_stage_that_says_it_was_cut_short_is_refused() -> None:
    document = _document(TRACKED)
    document["stages"]["runtime"]["coverage"]["truncated"] = {"value": True, "limit": 2, "reason": "sampled"}
    with pytest.raises(ValidationError, match="a runtime stage is never cut short"):
        CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})


def test_a_runtime_stage_claims_its_report_of_deployed_resources_with_zero_or_many_evaluations() -> None:
    car = CAR.model_validate(_document(LOCAL))
    files = reader_kept_files(_document(LOCAL), kept_files_of(LOCAL))
    claimed = {("claimed_by_record", "report_of_deployed_resources"): None}
    assert dict(IAC_RUNTIME_CHECK.scanner_reports_results(car, scanner_report_problems_of(car, files))) == claimed
    tracked = CAR.model_validate(_document(TRACKED))
    tracked_files = reader_kept_files(_document(TRACKED), kept_files_of(TRACKED))
    assert isinstance(tracked.change, IacRuntimeCheck) and tracked.change.evaluations.count == 2
    assert (
        dict(IAC_RUNTIME_CHECK.scanner_reports_results(tracked, scanner_report_problems_of(tracked, tracked_files)))
        == claimed
    )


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
    properties = vector_report(
        "iac", {"every_accepted_record_required": False, "record": {"vector": f"{name}.json"}}, verify_es256
    ).properties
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


def test_the_resolutions_counted_are_the_subjects_in_scope() -> None:
    assert runtime_resolutions_problem(0, 0) is None
    assert runtime_resolutions_problem(7, 7) is None
    assert "counts the resources that resolve to its unit" in str(runtime_resolutions_problem(0, 1))
    assert "counts the resources that resolve to its unit" in str(runtime_resolutions_problem(2, 1))
    document = _document(TRACKED)
    document["change"]["resolutions"]["count"] = 3
    document["change"]["resolutions"]["files"][0]["count"] = 3
    with pytest.raises(ValidationError, match="counts the resources that resolve to its unit"):
        CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})


def _with_listed_resolutions(name: str, **changes: Any) -> tuple[CAR, IacRuntimeCheck]:
    """The record ``name`` with its body changed as ``changes`` say, for a rule that reads the body alone."""
    car = CAR.model_validate(_document(name))
    assert isinstance(car.change, IacRuntimeCheck)
    listed = RuntimeCheckResolutions(count=1, files=[ListedResolutionFile(digest="sha256:" + "a" * 64, count=1)])
    change = car.change.model_copy(update={"resolutions": listed, **changes})
    return car.model_copy(update={"change": change}), change


def test_a_run_the_tool_opened_lists_no_resolution() -> None:
    car, body = _with_listed_resolutions(LOCAL)
    assert "lists no resolution" in str(resolutions_of_the_unit_problem(car, body))
    own = CAR.model_validate(_document(LOCAL))
    assert isinstance(own.change, IacRuntimeCheck)
    assert resolutions_of_the_unit_problem(own, own.change) is None


def test_a_unit_without_an_applied_identities_entry_lists_no_resolution() -> None:
    car, body = _with_listed_resolutions(TRACKED, applied_identities=[])
    assert "only when its unit was served an applied identities document" in str(
        resolutions_of_the_unit_problem(car, body)
    )
    own = CAR.model_validate(_document(TRACKED))
    assert isinstance(own.change, IacRuntimeCheck)
    assert resolutions_of_the_unit_problem(own, own.change) is None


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


def test_applied_identities_documents_over_their_common_limit_are_refused_before_one_is_opened() -> None:
    document = _document(TRACKED)
    document["evidence_refs"][0]["size_bytes"] = MAX_APPLIED_IDENTITIES_BYTES
    document["evidence_refs"][1]["size_bytes"] = 1
    with pytest.raises(
        ValidationError,
        match=f"hold {MAX_APPLIED_IDENTITIES_BYTES + 1} bytes together, more than the {MAX_APPLIED_IDENTITIES_BYTES}",
    ):
        CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    document["evidence_refs"][1]["size_bytes"] = 0
    assert isinstance(CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True}).change, IacRuntimeCheck)


def test_the_applied_identities_limit_is_told_from_the_sizes_alone() -> None:
    assert applied_identities_size_problem([]) is None
    assert applied_identities_size_problem([MAX_APPLIED_IDENTITIES_BYTES]) is None
    assert applied_identities_size_problem([MAX_APPLIED_IDENTITIES_BYTES - 1, 2]) == (
        "the applied identities documents a runtime check was resolved against hold "
        f"{MAX_APPLIED_IDENTITIES_BYTES + 1} bytes together, more than the {MAX_APPLIED_IDENTITIES_BYTES} bytes "
        f"({MAX_APPLIED_IDENTITIES_BYTES // MEBIBYTE} MiB), the most it is resolved against"
    )
