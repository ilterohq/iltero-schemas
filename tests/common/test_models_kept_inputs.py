"""Every evaluation input a stage kept is the one its evaluation names, about the record's environment, change,
deployment, drift check and reports, naming files kept redacted, or not kept, in the form of who opened the run."""

from __future__ import annotations

import copy
import json
from collections.abc import Callable
from typing import Any, Literal, cast

import pytest

from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.models.common import kept_inputs
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.context import MAX_INPUT_BYTES, AssuranceContext
from iltero_schemas.models.common.kept_input_reader import (
    INPUT_NOT_CANONICAL,
    INPUT_NOT_GIVEN,
    INPUT_TOO_LARGE,
    NOT_AN_INPUT,
    read_kept_input_document,
)
from iltero_schemas.models.common.kept_inputs import (
    ANOTHER_APPLY_JOB,
    ANOTHER_CHANGE,
    ANOTHER_COMMIT_REVIEW,
    ANOTHER_DEPLOYMENT,
    ANOTHER_DRIFT_CHECK,
    ANOTHER_ENVIRONMENT,
    ANOTHER_REFERENCE_TIME,
    ANOTHER_SOURCE,
    GIVEN_FILE_DIGESTS_OF_ANOTHER_RUN,
    OTHER_RESOURCE_CATEGORIES,
    PRE_DEPLOY_GIVEN_PARTS_DIGEST_NOT_OF_THE_INPUTS,
    PRE_DEPLOY_INPUT_LACKS_A_GIVEN_PART,
    PRE_DEPLOY_INPUTS_HOLD_DIFFERENT_GIVEN_PARTS,
    REPORT_NOT_KEPT,
    kept_input_problems,
)
from iltero_schemas.profiles.stage import pre_deploy_given_parts
from iltero_schemas.vectors.kept_files import kept_files_by_digest
from tests.common.category_tables import ship_earlier
from tests.conftest import VECTORS
from tests.records import keep_events_files
from tests.register_order import list_register_in_order
from tests.server_runs import SERVED_ALLOWED_PIPELINE_DEFINITIONS

RECORD: dict[str, Any] = json.loads((VECTORS / "records" / "iac" / "local_run.json").read_text(encoding="utf-8"))
ACTIVITY: Literal["iac_change"] = "iac_change"
CONTEXT: dict[str, Any] = json.loads((VECTORS / "contexts" / "iac" / "plan_resource.json").read_text(encoding="utf-8"))


def _with_one_kept_input(
    context: dict[str, Any], data: bytes | None = None, change_digest: str = CONTEXT["change"]["digest"]
) -> tuple[CAR, dict[str, bytes], list[int]]:
    """The local run's record of the change ``change_digest`` names (the sample input's, unless given), whose every
    evaluation the policy evaluator decided names ``context`` as its input, kept as ``data`` (its canonical JSON
    unless given), with the bytes kept for it by digest and the indexes of those evaluations. The record is read
    without its integrity checks, which would compare its change digest with its plan."""
    record = copy.deepcopy(RECORD)
    record["change"]["digest"] = change_digest
    data = canonical_bytes(context) if data is None else data
    decided = [
        index
        for index, event in enumerate(record["events"])
        if event["provenance"]["input_digest"] is not None and event["provenance"]["scanner_checks"] is None
    ]
    named = {record["events"][index]["provenance"]["input_digest"] for index in decided}
    for index in decided:
        record["events"][index]["provenance"]["input_digest"] = digest(data)
    # The register lists the input the evaluations now name in place of the ones they named.
    for ref in record["evidence_refs"]:
        if ref["digest"] in named:
            ref.update(digest=digest(data), size_bytes=len(data))
    keep_events_files(record)
    return CAR.model_validate(record, context={SKIP_INTEGRITY_CHECKS: True}), {digest(data): data}, decided


def _about_the_record(sample: dict[str, Any] = CONTEXT, **environment: Any) -> dict[str, Any]:
    """``sample`` made about the local run's source, plan stage time and environment, with the parts of the environment
    ``environment`` gives changed."""
    context = copy.deepcopy(sample)
    context["source"] = copy.deepcopy(RECORD["subject"]["source"])
    context["reference_time"] = copy.deepcopy(RECORD["stages"]["plan"]["reference_time"])
    # A time from the runner's own clock is the time of the stage run.
    context["evaluation"]["timestamp"] = context["reference_time"]["value"]
    context["organization_scope"]["environment"] = {**RECORD["subject"]["environment"], **environment}
    return context


def _problems(context: dict[str, Any], inputs: dict[str, bytes] | None = None) -> list[tuple[str, str]]:
    car, kept, _ = _with_one_kept_input(context)
    return kept_input_problems(car, kept if inputs is None else inputs)


def _everywhere(context: dict[str, Any], what: str) -> list[tuple[str, str]]:
    """``what`` listed at every evaluation the policy evaluator decided."""
    _, _, decided = _with_one_kept_input(context)
    return [(f"events.{index}.provenance.input_digest", what) for index in decided]


def test_an_input_about_the_records_environment_and_change_has_no_problem() -> None:
    assert _problems(_about_the_record()) == []


def test_an_input_the_stage_did_not_keep_is_listed() -> None:
    context = _about_the_record()
    assert _problems(context, inputs={}) == _everywhere(context, INPUT_NOT_GIVEN)


def test_an_input_whose_bytes_have_another_digest_is_listed() -> None:
    context = _about_the_record()
    car, kept, _ = _with_one_kept_input(context)
    ((named, data),) = kept.items()
    assert kept_input_problems(car, {named: data + b" "}) == _everywhere(context, INPUT_NOT_GIVEN)


def test_an_input_not_kept_as_canonical_json_is_listed() -> None:
    context = _about_the_record()
    car, kept, _ = _with_one_kept_input(context, json.dumps(context, indent=2).encode("utf-8"))
    assert kept_input_problems(car, kept) == _everywhere(context, INPUT_NOT_CANONICAL)


def test_a_kept_file_that_is_not_an_evaluation_input_is_listed() -> None:
    not_an_input = {"apiVersion": "iltero.com/v1", "kind": "AssuranceContext"}
    assert _problems(not_an_input) == _everywhere(not_an_input, NOT_AN_INPUT)


def _with_its_kept_input_edited(
    name: str, stage: str, part: str, edit: Callable[[dict[str, Any]], None]
) -> tuple[CAR, dict[str, bytes], list[tuple[str, str]]]:
    """The record ``name`` whose kept input of ``stage`` that carries ``part`` is edited by ``edit``, with the files it
    kept by digest and where each evaluation of that input is named, so a problem listed for it is listed there."""
    record = json.loads((VECTORS / "records" / f"{name}.json").read_text(encoding="utf-8"))
    kept = kept_files_by_digest(name)
    decided = [
        index
        for index, event in enumerate(record["events"])
        if event["evaluation"]["stage"] == stage
        and event["provenance"]["input_digest"] is not None
        and event["provenance"]["scanner_checks"] is None
        and json.loads(kept[event["provenance"]["input_digest"]]).get(part) is not None
    ]
    named = record["events"][decided[0]]["provenance"]["input_digest"]
    context = json.loads(kept[named])
    edit(context)
    data = canonical_bytes(context)
    for index in decided:
        record["events"][index]["provenance"]["input_digest"] = digest(data)
    for ref in record["evidence_refs"]:
        if ref["digest"] == named:
            ref.update(digest=digest(data), size_bytes=len(data))
    keep_events_files(record)
    car = CAR.model_validate(record, context={SKIP_INTEGRITY_CHECKS: True})
    return car, {**kept, digest(data): data}, [(f"events.{index}.provenance.input_digest", "") for index in decided]


def _listed(
    name: str, stage: str, part: str, edit: Callable[[dict[str, Any]], None], what: str
) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    """The problems listed for the record ``name`` whose kept input carrying ``part`` is edited, and ``what`` listed
    at each evaluation of that input."""
    car, kept, where = _with_its_kept_input_edited(name, stage, part, edit)
    return kept_input_problems(car, kept), [(at, what) for at, _ in where]


def _unchanged(context: dict[str, Any]) -> None:
    """Leave the input as the stage kept it."""


def _set(path: str, value: Any) -> Callable[[dict[str, Any]], None]:
    """An edit that sets the dotted ``path`` of an input to ``value``."""

    def edit(context: dict[str, Any]) -> None:
        *parents, last = path.split(".")
        node: Any = context
        for key in parents:
            node = node[int(key)] if isinstance(node, list) else node[key]
        node[int(last) if isinstance(node, list) else last] = value

    return edit


def test_an_input_about_an_environment_of_another_name_is_listed() -> None:
    name, stage = "iac/local_run_post_verify", "post_verify"
    problems, _ = _listed(name, stage, "drift_check", _unchanged, "")
    assert problems == []
    problems, expected = _listed(
        name, stage, "drift_check", _set("organization_scope.environment.name", "staging"), ANOTHER_ENVIRONMENT
    )
    assert problems == expected


def test_an_input_written_with_other_resource_categories_than_the_records_is_listed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A stage's input names the resource categories an earlier release shipped, and the record names this release's."""
    earlier = ship_earlier(monkeypatch, "aws_placement_group")
    edit = _set("plan.resource_categories_digest", earlier)
    problems, expected = _listed("iac/local_run_deployed", "post_deploy", "deployment", edit, OTHER_RESOURCE_CATEGORIES)
    assert problems == expected


def test_an_input_about_another_deployment_than_the_records_is_listed() -> None:
    edit = _set("deployment.apply.source.tool_version", "1.15.0")
    problems, expected = _listed("iac/local_run_deployed", "post_deploy", "deployment", edit, ANOTHER_DEPLOYMENT)
    assert problems == expected


@pytest.mark.parametrize(
    ("name", "path", "value"),
    [
        ("iac/local_run_post_verify", "drift_check.tool_version", "1.15.0"),
        ("image/local_run_deploy_rolled_out", "drift_check.pods_resource_version", "999999"),
    ],
    ids=["an infrastructure change", "an image deploy"],
)
def test_an_input_whose_drift_check_is_not_the_one_the_post_verify_stage_counts_is_listed(
    name: str, path: str, value: str
) -> None:
    problems, expected = _listed(name, "post_verify", "drift_check", _set(path, value), ANOTHER_DRIFT_CHECK)
    assert problems == expected


@pytest.mark.parametrize(
    ("name", "value"),
    [("iac/local_run_deployed", "hmac-sha256:" + "a" * 64), ("iac/tracked_run_deployed", None)],
    ids=["keyed in a run the tool opened", "null in a run the server opened"],
)
def test_an_input_naming_a_file_kept_redacted_or_not_kept_in_the_form_of_another_run_is_listed(
    name: str, value: str | None
) -> None:
    edit = _set("deployment.apply.source.digest", value)
    problems, expected = _listed(name, "post_deploy", "deployment", edit, GIVEN_FILE_DIGESTS_OF_ANOTHER_RUN)
    assert problems == expected


@pytest.mark.parametrize(
    ("part", "path", "value"),
    [
        ("tests", "tests.0.file_digest", "sha256:" + "0" * 64),
        ("tests", "tests.0.image_digest", "sha256:" + "0" * 64),
    ],
    ids=["a test report of another file", "a test report of another image"],
)
def test_an_input_naming_a_report_the_records_build_does_not_name_is_listed(part: str, path: str, value: str) -> None:
    problems, expected = _listed("image/local_run_build", "plan", part, _set(path, value), REPORT_NOT_KEPT)
    assert problems == expected


def test_an_input_naming_the_reports_the_records_build_names_has_no_problem() -> None:
    problems, _ = _listed("image/local_run_build", "plan", "tests", _unchanged, "")
    assert problems == []


def test_an_input_that_says_otherwise_whether_the_environment_is_production_is_listed() -> None:
    context = _about_the_record(production=True, allowed_pipeline_definitions=SERVED_ALLOWED_PIPELINE_DEFINITIONS)
    assert _problems(context) == _everywhere(context, ANOTHER_ENVIRONMENT)


def test_an_input_about_another_change_is_listed() -> None:
    context = _about_the_record()
    car, kept, _ = _with_one_kept_input(context, change_digest="sha256:" + "0" * 64)
    assert kept_input_problems(car, kept) == _everywhere(context, ANOTHER_CHANGE)


@pytest.mark.parametrize(
    ("path", "value"),
    [
        ("source.commit.sha", "a" * 40),
        ("source.repository", {"name": "example/another"}),
        ("source.ref", {"type": "tag", "name": "v1.0.0"}),
        ("source.ref", None),
        ("source.pull_request", {"id": "77"}),
    ],
    ids=["commit", "repository", "a tag for a branch", "no branch", "pull request"],
)
def test_an_input_whose_source_is_not_the_records_is_listed(path: str, value: Any) -> None:
    context = _about_the_record()
    _set(path, value)(context)
    # An input is about one commit: its plan names the commit of its source.
    context["plan"]["source_commit"] = context["source"]["commit"]["sha"]
    assert context["source"] != RECORD["subject"]["source"]
    assert _problems(context) == _everywhere(context, ANOTHER_SOURCE)


def test_an_input_that_carries_no_source_is_not_compared_with_the_records() -> None:
    car, kept, _ = _with_one_kept_input(_about_the_record())
    (data,) = kept.values()
    context = AssuranceContext.model_validate(json.loads(data)).model_copy(update={"source": None})
    assert kept_inputs.kept_input_problem(car, Stage.PLAN, (context, {})) is None


@pytest.mark.parametrize(
    "changed",
    [{"value": "2020-01-01T00:00:00Z"}, {"source": "server"}],
    ids=["another time", "the same time from another source"],
)
def test_an_input_whose_reference_time_is_not_its_stages_is_listed(changed: dict[str, str]) -> None:
    context = _about_the_record()
    context["reference_time"] |= changed
    # A time from the runner's own clock is the time of the stage run.
    if "value" in changed:
        context["evaluation"]["timestamp"] = changed["value"]
    assert _problems(context) == _everywhere(context, ANOTHER_REFERENCE_TIME)


def test_an_input_is_held_to_the_time_of_its_own_stage_not_of_another() -> None:
    record = json.loads((VECTORS / "records" / "iac" / "tracked_run_deployed.json").read_text(encoding="utf-8"))
    of_the_plan = record["stages"]["plan"]["reference_time"]
    assert of_the_plan != record["stages"]["pre_deploy"]["reference_time"]
    edit = _set("reference_time", of_the_plan)
    problems, expected = _listed(
        "iac/tracked_run_deployed", "pre_deploy", "verified_source", edit, ANOTHER_REFERENCE_TIME
    )
    assert problems == expected


def test_one_kept_input_named_by_several_evaluations_is_listed_at_each() -> None:
    problems = _problems(
        _about_the_record(production=False, allowed_pipeline_definitions=SERVED_ALLOWED_PIPELINE_DEFINITIONS)
    )
    assert len(problems) > 1 and {what for _, what in problems} == {ANOTHER_ENVIRONMENT}


def test_an_input_larger_than_an_input_may_be_is_listed_unread() -> None:
    context = _about_the_record()
    car, kept, _ = _with_one_kept_input(context)
    ((named, _data),) = kept.items()
    assert kept_input_problems(car, {named: b" " * (MAX_INPUT_BYTES + 1)}) == _everywhere(context, INPUT_TOO_LARGE)


def test_an_input_whose_apply_job_details_or_approvals_are_not_the_ones_its_stage_kept_is_listed() -> None:
    name = "iac/tracked_run_deployed"
    record = json.loads((VECTORS / "records" / f"{name}.json").read_text(encoding="utf-8"))
    kept = kept_files_by_digest(name)
    assert kept_input_problems(CAR.model_validate(record), kept) == []
    record["stages"]["pre_deploy"]["apply_job_details"]["plan_age_limit"]["seconds"] = 3600
    pre_deploy = [index for index, event in enumerate(record["events"]) if event["evaluation"]["stage"] == "pre_deploy"]
    problems = kept_input_problems(CAR.model_validate(record, context={SKIP_INTEGRITY_CHECKS: True}), kept)
    assert problems == [(f"events.{index}.provenance.input_digest", ANOTHER_APPLY_JOB) for index in pre_deploy]


def _record_with_one_pre_deploy_input_holding_another_ci_run_attempt() -> tuple[CAR, dict[str, bytes]]:
    """The tracked infrastructure change whose first pre-deploy evaluation names an input naming another attempt of the
    CI job, beside the others that name the first, with the files kept by digest."""
    name = "iac/tracked_run_deployed"
    record = json.loads((VECTORS / "records" / f"{name}.json").read_text(encoding="utf-8"))
    kept = kept_files_by_digest(name)
    first = next(event for event in record["events"] if event["evaluation"]["stage"] == "pre_deploy")
    context = json.loads(kept[first["provenance"]["input_digest"]])
    context["verified_source"]["ci_run_attempt"] = 2
    data = canonical_bytes(context)
    old = next(ref for ref in record["evidence_refs"] if ref["digest"] == first["provenance"]["input_digest"])
    first["provenance"]["input_digest"] = digest(data)
    hex_digest = digest(data).removeprefix("sha256:")
    record["evidence_refs"].append(
        {
            **old,
            "digest": digest(data),
            "size_bytes": len(data),
            "ref_id": f"sha256-{hex_digest}",
            "path": f"units/root/pre_deploy/contexts/sha256-{hex_digest}",
        }
    )
    list_register_in_order(record)
    keep_events_files(record)
    return CAR.model_validate(record, context={SKIP_INTEGRITY_CHECKS: True}), {**kept, digest(data): data}


def test_pre_deploy_inputs_that_hold_different_given_parts_are_listed_as_one_problem() -> None:
    car, kept = _record_with_one_pre_deploy_input_holding_another_ci_run_attempt()
    problems = kept_input_problems(car, kept)
    assert problems == [("stages.pre_deploy.redaction.input.digest", PRE_DEPLOY_INPUTS_HOLD_DIFFERENT_GIVEN_PARTS)]


@pytest.mark.parametrize("name", ["iac/tracked_run_deployed", "image/tracked_run_deploy_rolled_out"])
def test_a_pre_deploy_stage_naming_a_digest_of_other_given_parts_is_listed(name: str) -> None:
    record = json.loads((VECTORS / "records" / f"{name}.json").read_text(encoding="utf-8"))
    kept = kept_files_by_digest(name)
    assert kept_input_problems(CAR.model_validate(record), kept) == []
    record["stages"]["pre_deploy"]["redaction"]["input"]["digest"] = "sha256:" + "0" * 64
    car = CAR.model_validate(record, context={SKIP_INTEGRITY_CHECKS: True})
    where = "stages.pre_deploy.redaction.input.digest"
    assert kept_input_problems(car, kept) == [(where, PRE_DEPLOY_GIVEN_PARTS_DIGEST_NOT_OF_THE_INPUTS)]


@pytest.mark.parametrize("name", ["iac/tracked_run_deployed", "image/tracked_run_deploy_rolled_out"])
def test_an_input_whose_commit_review_is_not_the_one_its_stage_kept_is_listed(name: str) -> None:
    record = json.loads((VECTORS / "records" / f"{name}.json").read_text(encoding="utf-8"))
    kept = kept_files_by_digest(name)
    record["stages"]["pre_deploy"]["commit_review"]["host_reading_id"] = "5c2e3d4f-6a71-4829-9b0c-1d2e3f4a5b6c"
    car = CAR.model_validate(record, context={SKIP_INTEGRITY_CHECKS: True})
    pre_deploy = [index for index, event in enumerate(record["events"]) if event["evaluation"]["stage"] == "pre_deploy"]
    problems = kept_input_problems(car, kept)
    assert problems == [(f"events.{index}.provenance.input_digest", ANOTHER_COMMIT_REVIEW) for index in pre_deploy]


def _record_whose_first_pre_deploy_evaluation_names_a_post_deploy_input(
    edit: Callable[[dict[str, Any]], None],
) -> tuple[CAR, dict[str, bytes], int]:
    """The tracked infrastructure change whose first pre-deploy evaluation names the input of its post-deploy stage,
    written without the parts a pre-deploy stage is given, then changed by
    ``edit``, with the files kept by digest and the index of that evaluation."""
    name = "iac/tracked_run_deployed"
    record = json.loads((VECTORS / "records" / f"{name}.json").read_text(encoding="utf-8"))
    kept = kept_files_by_digest(name)
    first = next(index for index, event in enumerate(record["events"]) if event["evaluation"]["stage"] == "pre_deploy")
    post_deploy = next(event for event in record["events"] if event["evaluation"]["stage"] == "post_deploy")
    context = json.loads(kept[post_deploy["provenance"]["input_digest"]])
    for part in pre_deploy_given_parts(ACTIVITY):
        del context[part]
    edit(context)
    data = canonical_bytes(context)
    old = next(ref for ref in record["evidence_refs"] if ref["digest"] == post_deploy["provenance"]["input_digest"])
    record["events"][first]["provenance"]["input_digest"] = digest(data)
    hex_digest = digest(data).removeprefix("sha256:")
    if digest(data) != old["digest"]:
        record["evidence_refs"].append(
            {
                **old,
                "digest": digest(data),
                "size_bytes": len(data),
                "ref_id": f"sha256-{hex_digest}",
                "path": f"units/root/pre_deploy/contexts/sha256-{hex_digest}",
            }
        )
        list_register_in_order(record)
    keep_events_files(record)
    return CAR.model_validate(record, context={SKIP_INTEGRITY_CHECKS: True}), {**kept, digest(data): data}, first


def test_a_pre_deploy_input_that_omits_a_given_part_is_listed_and_does_not_stop_the_check(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The input is written for another stage, so its re-plan check would be listed first; this test is of what follows.
    monkeypatch.setattr(kept_inputs, "_difference", lambda _car, _stage, _context: None)
    car, kept, first = _record_whose_first_pre_deploy_evaluation_names_a_post_deploy_input(_unchanged)
    problems = kept_input_problems(car, kept)
    assert (f"events.{first}.provenance.input_digest", PRE_DEPLOY_INPUT_LACKS_A_GIVEN_PART) in problems


def test_a_pre_deploy_input_with_another_problem_is_not_compared_for_its_given_parts() -> None:
    car, kept, first = _record_whose_first_pre_deploy_evaluation_names_a_post_deploy_input(
        _set("organization_scope.environment.production", not RECORD["subject"]["environment"]["production"])
    )
    problems = kept_input_problems(car, kept)
    assert (f"events.{first}.provenance.input_digest", ANOTHER_ENVIRONMENT) in problems
    assert PRE_DEPLOY_INPUT_LACKS_A_GIVEN_PART not in {what for _, what in problems}


def test_checking_one_stage_needs_the_inputs_of_that_stage_alone() -> None:
    name = "iac/tracked_run_deployed"
    record = json.loads((VECTORS / "records" / f"{name}.json").read_text(encoding="utf-8"))
    car, kept = CAR.model_validate(record), kept_files_by_digest(name)
    of_stage = {
        stage: {
            event["provenance"]["input_digest"]: index
            for index, event in enumerate(record["events"])
            if event["evaluation"]["stage"] == stage and event["provenance"]["input_digest"] in kept
        }
        for stage in ("pre_deploy", "post_deploy")
    }
    only = {named: kept[named] for named in of_stage["pre_deploy"]}
    assert only and of_stage["post_deploy"]
    assert kept_input_problems(car, only, stage=Stage.PRE_DEPLOY) == []
    missing = [
        (f"events.{index}.provenance.input_digest", INPUT_NOT_GIVEN) for index in of_stage["post_deploy"].values()
    ]
    assert kept_input_problems(car, only, stage=Stage.POST_DEPLOY) == missing
    assert kept_input_problems(car, only) == missing


def test_a_stage_given_as_text_is_checked_as_the_stage_it_names_and_another_name_is_refused() -> None:
    record = json.loads((VECTORS / "records" / "iac/tracked_run_deployed.json").read_text(encoding="utf-8"))
    car = CAR.model_validate(record)
    assert kept_input_problems(car, {}, stage=cast(Stage, "post_deploy")) != []
    with pytest.raises(ValueError, match="not a valid Stage"):
        kept_input_problems(car, {}, stage=cast(Stage, "no_stage"))


def test_one_input_is_checked_at_the_stage_its_text_names_and_another_name_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The input is written for another stage, so its re-plan check would be found first; this test is of what follows.
    monkeypatch.setattr(kept_inputs, "_difference", lambda _car, _stage, _context: None)
    car, kept, first = _record_whose_first_pre_deploy_evaluation_names_a_post_deploy_input(_unchanged)
    provenance = car.events_if_listed[first].provenance
    assert provenance.input_digest is not None
    read = read_kept_input_document(kept[provenance.input_digest], provenance.input_digest)
    problem = kept_inputs.kept_input_problem(car, cast(Stage, "pre_deploy"), read)
    assert problem == PRE_DEPLOY_INPUT_LACKS_A_GIVEN_PART
    with pytest.raises(ValueError, match="not a valid Stage"):
        kept_inputs.kept_input_problem(car, cast(Stage, "no_stage"), read)
