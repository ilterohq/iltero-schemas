"""How a record's stages hold together, and which of its values a reader can recompute."""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest
from pydantic import ValidationError

from iltero_schemas.change_types import IAC_CHANGE, IMAGE_BUILD
from iltero_schemas.models.common.assertion import Stage, TargetKind
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.coverage import Coverage, stage_outcome
from iltero_schemas.models.common.fields import Identity
from iltero_schemas.models.common.stages import integrity_problems, scope_counted_from
from iltero_schemas.models.common.subjects import subject_key
from iltero_schemas.vectors.plans import set_pointer
from tests.conftest import VECTORS
from tests.records import (
    DEPLOYED,
    NOT_READ_BY_THE_STAGE,
    PROJECT_CONFIG,
    RECORD,
    THROUGH_PRE_DEPLOY,
    VERIFIED,
    add_built_in,
    in_event_order,
    stage_record,
)
from tests.records import set_path as _set
from tests.records import stage as _stage
from tests.server_runs import (
    served,
    served_stage_record,
)

_READER = {SKIP_INTEGRITY_CHECKS: True}


def _moved_event(index: int, stage: str) -> dict[str, Any]:
    event: dict[str, Any] = copy.deepcopy(RECORD["events"][index])
    event["evaluation"]["stage"] = stage
    event["provenance"]["served_by"] = "none" if stage == "pre_deploy" else None
    if stage == "pre_deploy":
        event["subject"].update(
            kind="change",
            key=subject_key("change", [Identity(scheme="iltero_unit", value="root")]),
            identities=[{"scheme": "iltero_unit", "value": "root"}],
        )
    return event


# A pre-deploy stage that ran no check keeps the marker that it read none of the server's reply.
PRE_DEPLOY = {
    "pre_deploy": _stage("pre_deploy", **{"approvals": NOT_READ_BY_THE_STAGE, "commit_review": NOT_READ_BY_THE_STAGE})
}
# A pre-deploy stage whose checks read an input that carries the server's reply keeps the marker that input held.
CHECKED_PRE_DEPLOY = {"pre_deploy": _stage("pre_deploy")}
POST_VERIFY = {"post_verify": _stage("post_verify")}


@pytest.mark.parametrize(
    ("document", "message"),
    [
        (stage_record(expected_stages=["plan", "plan"]), "named once each, in the order they run"),
        (stage_record(expected_stages=["pre_deploy", "plan"]), "named once each, in the order they run"),
        (stage_record(expected_stages=[]), "starts at its plan stage"),
        (stage_record(expected_stages=["post_deploy"]), "starts at its plan stage"),
        (stage_record(expected_stages=["plan", "runtime"]), "a record of iac_change has no runtime stage"),
        (
            stage_record(
                out_of_scope=[{"stage": "post_verify", "reason": "project_config", "declared_in": PROJECT_CONFIG}] * 2
            ),
            "a stage is named not in scope once",
        ),
        (
            stage_record(
                out_of_scope=[
                    {"stage": "post_deploy", "reason": "not_supported", "declared_in": None},
                    {"stage": "post_verify", "reason": "project_config", "declared_in": PROJECT_CONFIG},
                ]
            ),
            "a stage is expected or not in scope, never both",
        ),
        (
            stage_record(
                out_of_scope=[
                    {"stage": "post_verify", "reason": "project_config", "declared_in": PROJECT_CONFIG},
                    {"stage": "post_deploy", "reason": "not_supported", "declared_in": None},
                ]
            ),
            "the stages not in scope are listed in the order the stages run",
        ),
        (
            stage_record(expected_stages=["plan", "pre_deploy", "post_deploy"], out_of_scope=[]),
            "accounts for every stage of the lifecycle",
        ),
        (
            stage_record(POST_VERIFY, expected_stages=["plan", "post_deploy", "post_verify"]),
            "verifies a deployment only after its post-deploy stage",
        ),
        (
            stage_record(**{"stages.plan.coverage.subjects_in_scope.source_digest": "sha256:" + "c" * 64}),
            "counts the resources of the plan the record names",
        ),
        (
            stage_record(PRE_DEPLOY, expected_stages=["plan", "post_deploy"]),
            "stage 'pre_deploy' is not one this record expects",
        ),
        (
            served_stage_record({"pre_deploy": {**_stage("pre_deploy"), "stage": "plan"}}),
            "the pre_deploy stage record names itself plan",
        ),
        (
            served_stage_record(
                {
                    "pre_deploy": _stage(
                        "pre_deploy", **{"coverage.subjects_in_scope.counted_from": "plan_resource_enumeration"}
                    )
                }
            ),
            "the pre_deploy stage counts its scope as change_unit",
        ),
        (
            stage_record(events=[*RECORD["events"][:-1], _moved_event(-1, "pre_deploy")]),
            "every event belongs to a stage",
        ),
        (
            served_stage_record(CHECKED_PRE_DEPLOY, events=[_moved_event(0, "pre_deploy"), *RECORD["events"][1:]]),
            "grouped by stage, in the order the stages run",
        ),
        (
            in_event_order(
                served_stage_record(CHECKED_PRE_DEPLOY, events=[*RECORD["events"], _moved_event(-1, "pre_deploy")])
            ),
            "an assertion is evaluated by one stage only",
        ),
        (
            stage_record(
                **{
                    "stages.plan.coverage.subjects_per_assertion": {
                        **RECORD["stages"]["plan"]["coverage"]["subjects_per_assertion"],
                        "ILT.IAC.RESOURCE.AWS.S3.NEVER_RUN@1.0.0": 1,
                    }
                }
            ),
            "counts subjects only for the assertions it was required to evaluate",
        ),
    ],
    ids=[
        "an expected stage twice",
        "expected stages out of order",
        "no expected stage",
        "no plan stage expected",
        "runtime expected",
        "a stage named not in scope twice",
        "a stage both expected and not in scope",
        "stages not in scope out of order",
        "a lifecycle stage not accounted for",
        "verified before deployed",
        "another plan's resources",
        "a stage not expected",
        "a stage under another's name",
        "a later stage counting the plan's resources",
        "an event of a stage the record lacks",
        "events out of stage order",
        "one assertion in two stages",
        "subjects of an assertion with no event",
    ],
)
def test_a_record_whose_stages_do_not_hold_together_is_refused(document: dict[str, Any], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        CAR.model_validate(document)
    with pytest.raises(ValidationError, match=message):
        CAR.model_validate(document, context=_READER)  # the structure holds for every reader


def _with_an_edited_event_reason() -> dict[str, Any]:
    """The record with one event's reason reworded after its stage wrote its events file."""
    document = stage_record()
    document["events"][1]["evaluation"]["policy_reason"] = "assert: true; reworded"
    return document


# The first event that passed: the one a test flips to a failure.
PASSING = next(i for i, e in enumerate(RECORD["events"]) if e["evaluation"]["status"] == "pass")


def _flipped_event() -> dict[str, Any]:
    event: dict[str, Any] = copy.deepcopy(RECORD["events"][PASSING])
    event["evaluation"].update(status="fail", policy_reason="assert: false")
    return event


PASSED = {"value": "met", "reason": None, "computed_from": "status_counts", "stage": None}
WITH_GAPS = {
    "value": "has_gaps",
    "reasons": [{"reason": "required_policy_evaluation_failed", "stage": None, "detail": "1 of 5"}],
}


@pytest.mark.parametrize(
    ("document", "problems"),
    [
        (stage_record(**{"stages.plan.events.count": 4}), ["stages.plan.events"]),
        (
            stage_record(events=[*RECORD["events"][:PASSING], _flipped_event(), *RECORD["events"][PASSING + 1 :]]),
            ["stages.plan.coverage", "stages.plan.coverage"],
        ),
        (stage_record(**{"stages.plan.verdict": PASSED}), ["stages.plan.verdict"]),
        (stage_record(**{"stages.plan.evidence_status": WITH_GAPS}), ["stages.plan.evidence_status"]),
        ({**stage_record(), "coverage": {**RECORD["coverage"], "sampled": True}}, ["coverage"]),
        ({**stage_record(), "verdict": {**RECORD["verdict"], "value": "met", "reason": None}}, ["verdict"]),
        ({**stage_record(), "evidence_status": WITH_GAPS}, ["evidence_status"]),
        (_with_an_edited_event_reason(), ["stages.plan.events.digest"]),
    ],
    ids=[
        "a stage's events counted wrong",
        "an event's status edited",
        "a stage verdict its counts do not give",
        "a stage status its counts do not give",
        "a top-level coverage no stage reported",
        "a top-level verdict no stage reached",
        "a top-level status no stage reported",
        "an event edited after its stage wrote its events file",
    ],
)
def test_an_edited_value_a_reader_can_recompute_is_listed(document: dict[str, Any], problems: list[str]) -> None:
    with pytest.raises(ValidationError, match=problems[0].replace(".", r"\.")):
        CAR.model_validate(document)
    car = CAR.model_validate(document, context=_READER)
    assert [where for where, _ in integrity_problems(car)] == problems


def test_a_record_as_written_has_nothing_to_recompute() -> None:
    assert integrity_problems(CAR.model_validate(RECORD)) == []


NOT_REPORTED = {"__unknown": True, "reason": "not_reported_by_tool"}


def _plan_flags(
    flags: dict[str, Any], gaps: list[dict[str, Any]], stages: dict[str, dict[str, Any]] | None = None, **changes: Any
) -> CAR:
    """The record with the plan's ``flags`` and the plan stage's ``gaps``, its status as they give it, read without
    its derived checks."""
    plan = {f"change.plan.{flag}": value for flag, value in flags.items()}
    coverage = Coverage.model_validate({**RECORD["stages"]["plan"]["coverage"], "gaps": gaps})
    status = stage_outcome(coverage).evidence_status.model_dump(mode="json")
    stage = {"stages.plan.coverage.gaps": gaps, "stages.plan.evidence_status": status}
    document = stage_record(stages, **plan, **changes, **stage)
    return CAR.model_validate(document, context=_READER)


@pytest.mark.parametrize(
    ("flags", "gaps"),
    [
        ({"complete": False}, [{"kind": "plan_incomplete", "value": False}]),
        (
            {"complete": NOT_REPORTED, "applyable": False},
            [{"kind": "plan_incomplete", "value": NOT_REPORTED}, {"kind": "plan_not_applyable", "value": False}],
        ),
        ({"tool_version": NOT_REPORTED}, []),
    ],
    ids=["incomplete", "not reported and not applyable", "tool version not reported"],
)
def test_the_plan_stage_lists_a_gap_for_each_plan_flag_that_is_not_true(
    flags: dict[str, Any], gaps: list[dict[str, Any]]
) -> None:
    assert integrity_problems(_plan_flags(flags, gaps)) == []


@pytest.mark.parametrize(
    ("flags", "gaps"),
    [
        ({"complete": False}, []),
        ({}, [{"kind": "plan_incomplete", "value": False}]),
        ({"applyable": NOT_REPORTED}, [{"kind": "plan_not_applyable", "value": False}]),
    ],
    ids=["a flag without its gap", "a gap for a true flag", "a gap of another value"],
)
def test_plan_flag_gaps_that_do_not_match_the_plan_flags_are_a_problem(
    flags: dict[str, Any], gaps: list[dict[str, Any]]
) -> None:
    car = _plan_flags(flags, gaps)
    assert integrity_problems(car) == [
        (
            "stages.plan.coverage.gaps",
            "does not match change.plan.complete and change.plan.applyable: one gap for each that is not true, "
            "with its value",
        )
    ]
    with pytest.raises(ValidationError, match="does not match change.plan.complete and change.plan.applyable"):
        CAR.model_validate(car.model_dump(mode="json", by_alias=True))


@pytest.mark.parametrize(
    ("listed", "entry"),
    [
        ("gaps", {"kind": "timeout", "count": 1}),
        ("substituted_inputs", {"kind": "upstream_state", "source": "data.terraform_remote_state.network"}),
    ],
)
def test_a_stage_s_own_coverage_names_no_stage_for_any_reader(listed: str, entry: dict[str, Any]) -> None:
    document = copy.deepcopy(RECORD)
    coverage = document["stages"]["plan"]["coverage"]
    coverage[listed] = [{**entry, "stage": None}]
    assert CAR.model_validate(document, context=_READER)
    coverage[listed] = [{**entry, "stage": "plan"}]
    with pytest.raises(ValidationError, match="gaps and substituted inputs name no stage"):
        CAR.model_validate(document, context=_READER)


def test_only_the_plan_stage_lists_a_plan_flag_gap() -> None:
    gap = [{"kind": "plan_incomplete", "value": False}]
    later = {
        "pre_deploy": _stage(
            "pre_deploy",
            **{"coverage.gaps": gap, "approvals": NOT_READ_BY_THE_STAGE, "commit_review": NOT_READ_BY_THE_STAGE},
        )
    }
    expected = ["plan", "pre_deploy", "post_deploy"]
    changes = {"change.plan.complete": False, "stages.plan.coverage.gaps": gap}
    document = served(stage_record(later, expected_stages=expected, all_expected_stages_reported=False, **changes))
    with pytest.raises(ValidationError, match="the pre_deploy stage lists a plan-flag gap"):
        CAR.model_validate(document, context=_READER)


@pytest.mark.parametrize(
    ("field", "value"),
    [("id", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"), ("unit", "network")],
    ids=["another run", "another unit"],
)
def test_every_event_names_the_records_run(field: str, value: str) -> None:
    document = stage_record()
    _set(document, f"events.0.provenance.run.{field}", value)
    if field == "unit":
        # The event moves to the other unit whole, so only the record can tell it is not its own.
        subject = document["events"][0]["subject"]
        subject["identities"][0]["scope"] = {"unit": value}
        subject["key"] = subject_key(subject["kind"], [Identity.model_validate(subject["identities"][0])])
    with pytest.raises(ValidationError, match="every event names the record's run"):
        CAR.model_validate(document, context=_READER)


def test_a_pre_deploy_stage_counts_the_change_the_record_names() -> None:
    with_stage = served(
        stage_record(
            PRE_DEPLOY, expected_stages=["plan", "pre_deploy", "post_deploy"], all_expected_stages_reported=False
        )
    )
    CAR.model_validate(with_stage)
    with_stage["stages"]["pre_deploy"]["coverage"]["subjects_in_scope"]["source_digest"] = "sha256:" + "e" * 64
    with pytest.raises(ValidationError, match="source_digest is not change.digest"):
        CAR.model_validate(with_stage)
    where = "stages.pre_deploy.coverage.subjects_in_scope.source_digest"
    assert integrity_problems(CAR.model_validate(with_stage, context=_READER)) == [(where, "is not change.digest")]


def test_a_stage_after_the_deployment_is_always_enforcing() -> None:
    document = add_built_in(
        stage_record({"post_deploy": _stage("post_deploy", enforcement_mode="advisory")}), "post_deploy"
    )
    with pytest.raises(ValidationError, match="comes after the deployment, so its gate is enforcing"):
        CAR.model_validate(document, context=_READER)


@pytest.mark.parametrize(
    ("stage", "kinds", "basis"),
    [
        (Stage.PLAN, set(), "plan_resource_enumeration"),
        (Stage.PLAN, {TargetKind.RESOURCE}, "plan_resource_enumeration"),
        (Stage.PRE_DEPLOY, set(), "change_unit"),
        (Stage.POST_DEPLOY, {TargetKind.DEPLOYMENT}, "deployment_unit"),
        (Stage.POST_VERIFY, {TargetKind.DEPLOYMENT}, "deployment_unit"),
        (Stage.POST_VERIFY, set(), "deployment_unit"),
    ],
)
def test_a_stage_counts_by_the_kind_of_subject_its_checks_are_about(
    stage: Stage, kinds: set[TargetKind], basis: str | None
) -> None:
    assert scope_counted_from(IAC_CHANGE, stage, kinds) == basis


@pytest.mark.parametrize("kinds", [set(), {TargetKind.ARTIFACT}])
def test_a_builds_plan_stage_counts_the_artifact_it_built(kinds: set[TargetKind]) -> None:
    assert scope_counted_from(IMAGE_BUILD, Stage.PLAN, kinds) == "artifact_unit"


def test_a_builds_plan_stage_counts_no_resources() -> None:
    with pytest.raises(ValueError, match="subjects its assertions can target"):
        scope_counted_from(IMAGE_BUILD, Stage.PLAN, {TargetKind.RESOURCE})


def test_post_verify_counts_its_deployment_beside_the_resources_of_the_checks_it_settles() -> None:
    """A check the plan stage postponed is about a resource; post-verify still counts its one deployment."""
    assert scope_counted_from(IAC_CHANGE, Stage.POST_VERIFY, {TargetKind.DEPLOYMENT, TargetKind.RESOURCE}) == (
        "deployment_unit"
    )


@pytest.mark.parametrize(
    ("stage", "kinds", "message"),
    [
        (Stage.PRE_DEPLOY, {TargetKind.CHANGE, TargetKind.RESOURCE}, "about one kind of subject"),
        (Stage.PRE_DEPLOY, {TargetKind.RESOURCE}, "subjects its assertions can target"),
        (Stage.POST_VERIFY, {TargetKind.ASSURANCE}, "subjects its assertions can target"),
    ],
)
def test_a_stages_checks_are_about_one_kind_of_subject_it_can_target(
    stage: Stage, kinds: set[TargetKind], message: str
) -> None:
    with pytest.raises(ValueError, match=message):
        scope_counted_from(IAC_CHANGE, stage, kinds)


ONE_POLICY = (
    "every stage and every redacted evidence file name the redaction policy the record writes out, by its digest"
)
OTHER_POLICY_DIGEST = "sha256:" + "f" * 64


def test_a_record_redacts_under_one_policy_in_every_stage() -> None:
    document = served(
        stage_record(
            PRE_DEPLOY, expected_stages=["plan", "pre_deploy", "post_deploy"], all_expected_stages_reported=False
        )
    )
    CAR.model_validate(document)
    document["stages"]["pre_deploy"]["redaction"]["policy"]["digest"] = OTHER_POLICY_DIGEST
    with pytest.raises(ValidationError, match=ONE_POLICY):
        CAR.model_validate(document)
    with pytest.raises(ValidationError, match=ONE_POLICY):
        CAR.model_validate(document, context=_READER)


def test_a_redacted_evidence_file_names_the_records_policy() -> None:
    document = stage_record()
    redacted = next(ref for ref in document["evidence_refs"] if ref["redaction_policy"] is not None)
    redacted["redaction_policy"]["digest"] = OTHER_POLICY_DIGEST
    with pytest.raises(ValidationError, match=ONE_POLICY):
        CAR.model_validate(document)


def test_a_file_no_redaction_touched_names_no_policy() -> None:
    document = stage_record()
    redacted = document["stages"]["plan"]["redaction"]["input"]["digest"]
    for ref in document["evidence_refs"]:
        if ref["digest"] != redacted:
            ref["redaction_policy"] = None
            # A file kept with nothing redacted is kept as the pipeline gave it, so named by its own digest.
            if ref["source"] is not None:
                ref["source"]["digest"] = ref["digest"]
    CAR.model_validate(document)


@pytest.mark.parametrize("name", ["post_deploy", "post_verify"])
def test_an_infrastructure_stage_after_the_deployment_evaluates_its_always_evaluated_check(name: str) -> None:
    stages = {"post_deploy": _stage("post_deploy"), "post_verify": _stage("post_verify")}
    document = stage_record(stages)
    if name == "post_verify":
        add_built_in(document, "post_deploy")
    with pytest.raises(ValidationError, match="is evaluated once, at the .* stage, once it has reported"):
        CAR.model_validate(document, context=_READER)


@pytest.mark.parametrize(
    ("source", "name", "kind"),
    [
        (RECORD, "plan", "given_parts"),
        (THROUGH_PRE_DEPLOY, "pre_deploy", "observation"),
        (DEPLOYED, "post_deploy", "given_parts"),
        (VERIFIED, "post_verify", "observation"),
    ],
    ids=["plan", "pre_deploy", "post_deploy", "post_verify"],
)
def test_a_stage_redacts_what_it_reads(source: dict[str, Any], name: str, kind: str) -> None:
    document = copy.deepcopy(source)
    document["stages"][name]["redaction"]["input"]["kind"] = kind
    with pytest.raises(ValidationError, match=f"the {name} stage's redaction report is of the"):
        CAR.model_validate(document, context=_READER)


ADVISORY = "checks_enforced_in_advisory_mode"
ALWAYS = sorted(IAC_CHANGE.enforced_in_advisory_mode)
CHOSEN = "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC"


def _refused_with(named: list[str] | None, message: str, *, tracked: bool) -> None:
    build = served_stage_record if tracked else stage_record
    with pytest.raises(ValidationError, match=message):
        CAR.model_validate(build(**{f"stages.plan.{ADVISORY}": named}), context=_READER)


def test_a_local_run_enforces_exactly_the_checks_its_activity_always_enforces_in_advisory_mode() -> None:
    assert RECORD["stages"]["plan"][ADVISORY] == ALWAYS
    _refused_with(sorted([*ALWAYS, CHOSEN]), f"a local run enforces exactly the checks.*not {CHOSEN}", tracked=False)


def test_a_record_names_every_check_its_activity_always_enforces_in_advisory_mode() -> None:
    for tracked in (False, True):
        _refused_with(ALWAYS[1:], f"always enforces in advisory mode: {ALWAYS[0]} is missing", tracked=tracked)
        _refused_with([], f"always enforces in advisory mode: {ALWAYS[0]} is missing", tracked=tracked)


def test_a_record_names_its_checks_enforced_in_advisory_mode_sorted_each_once() -> None:
    _refused_with(ALWAYS[::-1], f"sorted by id, each once, and {ALWAYS[-2]} is not after", tracked=True)
    _refused_with([ALWAYS[0], *ALWAYS], f"sorted by id, each once, and {ALWAYS[0]} is not after", tracked=True)
    chosen = sorted([*ALWAYS, CHOSEN])
    CAR.model_validate(served_stage_record(**{f"stages.plan.{ADVISORY}": chosen}), context=_READER)


def test_the_stages_before_the_deployment_name_the_same_checks_enforced_in_advisory_mode() -> None:
    chosen = sorted([*ALWAYS, CHOSEN])
    other = {"pre_deploy": {**_stage("pre_deploy"), ADVISORY: chosen}}
    with pytest.raises(ValidationError, match="name the same checks enforced in advisory mode"):
        CAR.model_validate(
            served_stage_record(other, expected_stages=["plan", "pre_deploy", "post_deploy"]), context=_READER
        )
    both = {"pre_deploy": {**_stage("pre_deploy"), ADVISORY: chosen}}
    document = served_stage_record(
        both, expected_stages=["plan", "pre_deploy", "post_deploy"], **{f"stages.plan.{ADVISORY}": chosen}
    )
    assert CAR.model_validate(document, context=_READER).stages[Stage.PLAN].checks_enforced_in_advisory_mode == chosen


def test_a_stage_names_the_checks_enforced_in_advisory_mode_exactly_when_it_comes_before_the_deployment() -> None:
    after = add_built_in(stage_record({"post_deploy": {**_stage("post_deploy"), ADVISORY: []}}), "post_deploy")
    with pytest.raises(ValidationError, match="the post_deploy stage names the checks it enforces in advisory mode"):
        CAR.model_validate(after, context=_READER)
    before = stage_record(**{f"stages.plan.{ADVISORY}": None})
    with pytest.raises(ValidationError, match="the plan stage names the checks it enforces in advisory mode"):
        CAR.model_validate(before, context=_READER)


def _outside(assertion_id: str, version: str = "1.0.0") -> dict[str, str]:
    return {"id": assertion_id, "version": version, "digest": "sha256:" + "a" * 64, "reason": "outside_the_activity"}


def test_a_stage_lists_the_assertions_outside_its_activity_sorted_by_id_each_once() -> None:
    listed = [_outside("ILT.IAC.CHANGE.A.B"), _outside("ILT.IAC.CHANGE.C.D")]
    CAR.model_validate(stage_record(**{"stages.plan.excluded_assertions": listed}))
    message = "a stage lists the assertions its activity does not evaluate sorted by id, each once"
    for refused in ([listed[1], listed[0]], [listed[0], listed[0]]):
        with pytest.raises(ValidationError, match=message):
            CAR.model_validate(stage_record(**{"stages.plan.excluded_assertions": refused}))


def _refused_by_every_reader(document: dict[str, Any], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        CAR.model_validate(document)
    with pytest.raises(ValidationError, match=message):
        CAR.model_validate(document, context=_READER)


def test_a_stage_never_lists_an_assertion_the_record_evaluates_as_outside_its_activity() -> None:
    event = RECORD["events"][0]["assertion"]
    message = "the plan stage lists an assertion as outside its activity that the record evaluates"
    _refused_by_every_reader(
        stage_record(**{"stages.plan.excluded_assertions": [_outside(event["id"], event["version"])]}), message
    )


def test_a_stage_lists_an_assertion_the_record_evaluates_at_another_version_as_outside_its_activity_no_more() -> None:
    event = RECORD["events"][0]["assertion"]
    message = "the plan stage lists an assertion as outside its activity that the record evaluates"
    _refused_by_every_reader(
        stage_record(**{"stages.plan.excluded_assertions": [_outside(event["id"], "2.0.0")]}), message
    )


def test_a_stage_never_lists_an_assertion_another_stage_of_the_record_evaluates_as_outside_its_activity() -> None:
    later = next(e["assertion"] for e in DEPLOYED["events"] if e["evaluation"]["stage"] != "plan")
    document = copy.deepcopy(DEPLOYED)
    document["stages"]["plan"]["excluded_assertions"] = [_outside(later["id"], later["version"])]
    _refused_by_every_reader(
        document, "the plan stage lists an assertion as outside its activity that the record evaluates"
    )


def test_a_stage_never_lists_a_check_it_enforces_in_advisory_mode_as_outside_its_activity() -> None:
    enforced = RECORD["stages"]["plan"]["checks_enforced_in_advisory_mode"][0]
    message = "the plan stage lists an assertion as outside its activity that it enforces in advisory mode"
    _refused_by_every_reader(stage_record(**{"stages.plan.excluded_assertions": [_outside(enforced)]}), message)


def test_a_stage_lists_an_assertion_outside_its_activity_only_for_that_reason() -> None:
    with pytest.raises(ValidationError, match="outside_the_activity"):
        CAR.model_validate(
            stage_record(**{"stages.plan.excluded_assertions": [{**_outside("ILT.IAC.CHANGE.A.B"), "reason": "other"}]})
        )


def test_a_selected_type_count_outside_the_runtime_stage_is_refused() -> None:
    document = copy.deepcopy(RECORD)
    gap = {"kind": "not_in_the_reading_of_a_selected_type", "count": 1, "stage": None}
    document["stages"]["plan"]["coverage"]["gaps"].append(gap)
    with pytest.raises(ValidationError, match="only a runtime stage counts the resources of a selected type"):
        CAR.model_validate(document)


def _vector(name: str) -> dict[str, Any]:
    document: dict[str, Any] = json.loads((VECTORS / "records" / name).read_text(encoding="utf-8"))
    return document


def test_a_stage_other_than_a_runtime_checks_runtime_stage_may_not_name_a_bundle_without_an_evaluator() -> None:
    document = _vector("iac/tracked_run.json")
    execution = document["stages"]["plan"]["execution"]
    execution.update(evaluator=None, reason="no_evaluator_available")
    with pytest.raises(ValidationError, match="only a runtime check's runtime stage may name the bundle it loaded"):
        CAR.model_validate(document)


def test_a_runtime_stage_that_names_its_bundle_and_no_evaluator_lists_no_evaluation_an_opa_evaluator_decided() -> None:
    cases = json.loads((VECTORS / "records_invalid" / "iac" / "cases.json").read_text(encoding="utf-8"))
    case = next(c for c in cases if c["name"] == "runtime_check_row_naming_the_policy_engine_as_its_scanner")
    document = _vector("iac/tracked_run_runtime_check.json")
    for pointer, value in case["set"].items():
        set_pointer(document, pointer, value)
    with pytest.raises(ValidationError, match="Input should be .checkov., .prowler. or .trivy."):
        CAR.model_validate(document)
