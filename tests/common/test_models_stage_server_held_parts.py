"""What a record's stage keeps of the parts only the server holds: the approvals and the commit review its evaluations
read, or the unknown marker in their place."""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest
from pydantic import ValidationError

from iltero_schemas.assertions import COMMITS_REVIEWED_ID
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.stages import integrity_problems
from iltero_schemas.models.common.unknown_markers import NotReadByTheStage, NotSuppliedByTheServer
from tests.conftest import VECTORS
from tests.records import (
    THROUGH_PRE_DEPLOY,
    UNKNOWN,
    stage_record,
    valid_case_record,
    with_commit_review_check,
)
from tests.server_runs import (
    served,
)

_READER = {SKIP_INTEGRITY_CHECKS: True}
HEAD = THROUGH_PRE_DEPLOY["subject"]["source"]["commit"]["sha"]
# The review the server serves, as of the deployed record's source commit.
_SERVED: dict[str, Any] = json.loads(
    (VECTORS / "contexts" / "iac" / "pre_deploy_change.json").read_text(encoding="utf-8")
)["commit_review"]
READING: dict[str, Any] = {
    **_SERVED,
    "head_commit": HEAD,
    "commits_not_reviewed": [{"commit": HEAD, "reason": "no_qualifying_approval"}],
}
REVIEWED = {
    key: value
    for key, value in READING.items()
    if key not in ("commits_not_reviewed", "commits_not_reviewed_list_complete")
} | {"outcome": "reviewed"}
NO_STARTING_POINT = {
    key: READING[key] for key in ("host_reading_id", "host_reading_digest", "decided_at", "repository", "head_commit")
} | {"outcome": "no_review_starting_point", "written_by": UNKNOWN}


def _reading_no_server_held_parts(document: dict[str, Any]) -> dict[str, Any]:
    """``document`` with its pre-deploy stage's checks reading no values from the server."""
    for event in document["events"]:
        if event["evaluation"]["stage"] == "pre_deploy":
            event["provenance"]["served_by"] = "none"
    return document


def _failed_review() -> dict[str, Any]:
    """The record of a run the server opened whose commit review check failed, so its stage keeps a review read."""
    return served(with_commit_review_check(THROUGH_PRE_DEPLOY, "fail", None))


def _keeping(document: dict[str, Any], kept: dict[str, Any]) -> dict[str, Any]:
    document["stages"]["pre_deploy"]["commit_review"] = kept
    return document


def test_the_pre_deploy_stage_keeps_the_commit_review_it_read_from_the_server() -> None:
    car = CAR.model_validate(_keeping(_failed_review(), READING), context=_READER)
    kept = car.stages[Stage.PRE_DEPLOY].commit_review
    assert kept is not None and not isinstance(kept, NotSuppliedByTheServer | NotReadByTheStage)
    assert (kept.head_commit, kept.decided_at) == (HEAD, READING["decided_at"])
    CAR.model_validate(_keeping(_failed_review(), NO_STARTING_POINT), context=_READER)


def test_a_stage_whose_results_read_values_from_the_server_may_keep_the_unknown_marker() -> None:
    car = CAR.model_validate(served(THROUGH_PRE_DEPLOY), context=_READER)
    assert isinstance(car.stages[Stage.PRE_DEPLOY].commit_review, NotSuppliedByTheServer)


def test_a_stage_whose_results_read_no_values_from_the_server_keeps_the_unknown_marker() -> None:
    with pytest.raises(
        ValidationError, match="keeps the unknown marker for its commit review when its results read no"
    ):
        CAR.model_validate(
            _keeping(_reading_no_server_held_parts(served(THROUGH_PRE_DEPLOY)), READING), context=_READER
        )


@pytest.mark.parametrize(("stage", "kept"), [("post_deploy", UNKNOWN), ("post_deploy", READING), ("pre_deploy", None)])
def test_a_stage_keeps_a_commit_review_or_the_unknown_marker_exactly_where_its_input_carries_one(
    stage: str, kept: dict[str, Any] | None
) -> None:
    document = served(THROUGH_PRE_DEPLOY)
    document["stages"][stage]["commit_review"] = kept
    with pytest.raises(
        ValidationError, match=f"the {stage} stage keeps a commit review, or the unknown marker, exactly"
    ):
        CAR.model_validate(document, context=_READER)


@pytest.mark.parametrize(("status", "kept"), [("pass", REVIEWED), ("fail", READING), ("fail", NO_STARTING_POINT)])
def test_a_stage_keeps_the_commit_review_its_check_decided_from(status: str, kept: dict[str, Any]) -> None:
    document = served(with_commit_review_check(THROUGH_PRE_DEPLOY, status, None))
    with pytest.raises(ValidationError, match="the pre_deploy stage keeps the commit review its .* check decided from"):
        CAR.model_validate(document, context=_READER)
    CAR.model_validate(_keeping(document, kept), context=_READER)


@pytest.mark.parametrize(("status", "kept"), [("pass", READING), ("pass", NO_STARTING_POINT), ("fail", REVIEWED)])
def test_a_stages_commit_review_is_reviewed_exactly_when_its_check_passed(status: str, kept: dict[str, Any]) -> None:
    document = _keeping(served(with_commit_review_check(THROUGH_PRE_DEPLOY, status, None)), kept)
    with pytest.raises(ValidationError, match="commit review is reviewed exactly when its .* check passed"):
        CAR.model_validate(document, context=_READER)


def test_a_stage_keeps_the_unknown_marker_when_its_check_could_not_read_a_commit_review() -> None:
    document = served(with_commit_review_check(THROUGH_PRE_DEPLOY, "unknown", "not_supplied_by_the_server"))
    CAR.model_validate(document, context=_READER)
    with pytest.raises(
        ValidationError, match="keeps the unknown marker when its .* check could not read a commit review"
    ):
        CAR.model_validate(_keeping(document, READING), context=_READER)


def test_a_stage_evaluates_its_commit_review_check_at_most_once() -> None:
    document = _keeping(served(with_commit_review_check(THROUGH_PRE_DEPLOY, "pass", None)), REVIEWED)
    check = next(e for e in document["events"] if e["assertion"]["id"] == COMMITS_REVIEWED_ID)
    again = copy.deepcopy(check)
    again["evaluation"].update(status="unknown", status_reason="not_supplied_by_the_server")
    document["events"].append(again)
    with pytest.raises(
        ValidationError, match="evaluates ILT.COMMON.CHANGE.SOURCE.COMMITS_REVIEWED at most once, so it keeps one"
    ):
        CAR.model_validate(document, context=_READER)


def test_a_stages_commit_review_was_decided_no_later_than_the_stages_reference_time() -> None:
    late = {**READING, "decided_at": "2099-01-01T00:00:00Z"}
    with pytest.raises(ValidationError, match="commit review was decided no later than the stage's reference time"):
        CAR.model_validate(_keeping(_failed_review(), late), context=_READER)


def test_a_stages_commit_review_decided_after_the_stage_observed_it_holds_by_its_reference_time() -> None:
    """The review and the stage's reference time are on one clock; the stage's own observed time is not compared."""
    document = _failed_review()
    stage = document["stages"]["pre_deploy"]
    stage["reference_time"] = {"value": "2099-01-01T00:00:00Z", "source": "server"}
    kept = {**READING, "decided_at": "2099-01-01T00:00:00Z"}
    CAR.model_validate(_keeping(document, kept), context=_READER)


def test_an_infrastructure_changes_commit_review_is_of_its_source_commit_unless_it_says_it_is_not() -> None:
    other = "9d1f00a000000000000000000000000000000000"
    for kept in (
        {**READING, "head_commit": other},
        {**NO_STARTING_POINT, "outcome": "source_commit_not_verified_commit"},
    ):
        with pytest.raises(ValidationError, match="commit review is of the record's source commit, unless it is"):
            CAR.model_validate(_keeping(_failed_review(), kept), context=_READER)
    not_verified = {**NO_STARTING_POINT, "outcome": "source_commit_not_verified_commit", "head_commit": other}
    CAR.model_validate(_keeping(_failed_review(), not_verified), context=_READER)


def test_an_infrastructure_change_keeps_no_commit_review_about_an_images_build() -> None:
    kept = {**NO_STARTING_POINT, "outcome": "build_commit_not_verified_commit"}
    with pytest.raises(ValidationError, match="a record of iac_change keeps no commit review that is build_commit_not"):
        CAR.model_validate(_keeping(_failed_review(), kept), context=_READER)


def _image_deploy_whose_commit_review_check_passed() -> dict[str, Any]:
    """The accepted image deploy record whose commit review check passed, from its records_valid case."""
    return valid_case_record("image", "image_deploy_of_a_run_the_server_opened_whose_commit_review_check_passed")


@pytest.mark.parametrize("build_commit", ["1" * 40, None])
def test_an_image_deploys_commit_review_says_when_the_build_named_another_commit(build_commit: str | None) -> None:
    document = _image_deploy_whose_commit_review_check_passed()
    CAR.model_validate(document)
    document["change"]["build"]["build_commit"] = build_commit
    with pytest.raises(ValidationError, match="is build_commit_not_verified_commit exactly when the accepted build's"):
        CAR.model_validate(document, context=_READER)


@pytest.mark.parametrize(("field", "value"), [("repository_id", "712400319"), ("head_commit", "2" * 40)])
def test_an_image_deploys_commit_review_is_of_its_accepted_builds_verified_commit_and_repository(
    field: str, value: str
) -> None:
    document = _image_deploy_whose_commit_review_check_passed()
    kept = document["stages"]["pre_deploy"]["commit_review"]
    if field == "repository_id":
        kept["repository"][field] = value
    else:
        kept[field] = value
    with pytest.raises(
        ValidationError, match="commit review is of the accepted build's verified commit and repository"
    ):
        CAR.model_validate(document, context=_READER)


def _approval(subject: dict[str, str], approval_id: str = "apr_0001") -> dict[str, Any]:
    return {
        "id": approval_id,
        "actor": {"provider": "iltero_user_id", "id": "3f2a1b4c-5d6e-4f70-8a9b-1c2d3e4f5a6b", "account_kind": "user"},
        "roles": ["security"],
        "status": "approved",
        "subject": subject,
        "method": "iltero_review",
        "independence": "independent",
        "authorship": "could_not_tell",
        "policy_version": None,
        "timestamp": "2026-09-22T13:05:30.000Z",
        "reviewer_configuration": {"outcome": "no_reviewers_required", "read_at": "2026-09-22T13:05:30.000Z"},
        "bound_to": None,
    }


def _pre_deploy_reading(*approvals: dict[str, Any]) -> dict[str, Any]:
    """The record of a run the server opened, with a pre-deploy stage whose checks read ``approvals`` from it."""
    document = served(THROUGH_PRE_DEPLOY)
    document["stages"]["pre_deploy"]["approvals"] = list(approvals)
    return document


def test_a_stage_lists_the_approvals_its_checks_read_of_its_change_or_run() -> None:
    of_change = _approval({"kind": "change", "digest": THROUGH_PRE_DEPLOY["change"]["digest"]})
    of_run = _approval({"kind": "run", "id": THROUGH_PRE_DEPLOY["run"]["id"]}, "apr_0002")
    CAR.model_validate(_pre_deploy_reading(of_change, of_run), context=_READER)


@pytest.mark.parametrize("listed", [False, True], ids=["no_approval", "one_approval"])
def test_a_stage_whose_results_read_no_values_from_the_server_keeps_the_unknown_marker_for_its_approvals(
    listed: bool,
) -> None:
    of_change = _approval({"kind": "change", "digest": THROUGH_PRE_DEPLOY["change"]["digest"]})
    document = served(THROUGH_PRE_DEPLOY)
    for event in document["events"]:
        if event["evaluation"]["stage"] == "pre_deploy":
            event["provenance"]["served_by"] = "none"
    document["stages"]["pre_deploy"]["approvals"] = [of_change] if listed else []
    with pytest.raises(ValidationError, match="the pre_deploy stage keeps the unknown marker for its approvals when"):
        CAR.model_validate(document, context=_READER)


def test_a_stage_whose_results_read_values_from_the_server_may_keep_the_unknown_marker_for_its_approvals() -> None:
    document = served(THROUGH_PRE_DEPLOY)
    assert document["stages"]["pre_deploy"]["approvals"] == UNKNOWN
    car = CAR.model_validate(document, context=_READER)
    assert car.stages[Stage.PRE_DEPLOY].listed_approvals == []
    assert integrity_problems(car) == []


@pytest.mark.parametrize(
    ("approvals", "message"),
    [
        (
            [_approval({"kind": "run", "id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"})],
            "only approvals of a change or of",
        ),
        ([_approval({"kind": "run", "id": THROUGH_PRE_DEPLOY["run"]["id"]})] * 2, "lists each approval once"),
    ],
    ids=["another run", "listed twice"],
)
def test_a_stage_lists_no_approval_of_another_run_and_each_once(approvals: list[dict[str, Any]], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        CAR.model_validate(_pre_deploy_reading(*approvals), context=_READER)


def test_an_approval_of_another_change_is_an_integrity_problem() -> None:
    document = _pre_deploy_reading(_approval({"kind": "change", "digest": "sha256:" + "e" * 64}))
    what = "lists approval apr_0001 of another change: another change type, unit, environment or checked content"
    with pytest.raises(ValidationError, match=f"stages.pre_deploy.approvals {what}"):
        CAR.model_validate(document)
    car = CAR.model_validate(document, context=_READER)
    assert integrity_problems(car) == [("stages.pre_deploy.approvals", what)]


def test_a_forged_change_digest_is_reported_with_every_digest_bound_to_the_change() -> None:
    document = _pre_deploy_reading(_approval({"kind": "change", "digest": THROUGH_PRE_DEPLOY["change"]["digest"]}))
    document["change"]["digest"] = "sha256:" + "e" * 64
    with pytest.raises(
        ValidationError, match="change.digest is not the digest of the change type, unit, environment and plan"
    ):
        CAR.model_validate(document)
    assert [where for where, _ in integrity_problems(CAR.model_validate(document, context=_READER))] == [
        "change.digest",
        "stages.pre_deploy.coverage.subjects_in_scope.source_digest",
        "stages.pre_deploy.approvals",
    ]


def test_only_a_stage_whose_input_carries_approvals_keeps_them_or_the_unknown_marker() -> None:
    with pytest.raises(ValidationError, match="the plan stage keeps approvals, or the unknown marker, exactly where"):
        CAR.model_validate(stage_record(**{"stages.plan.approvals": []}), context=_READER)
    document = _pre_deploy_reading()
    document["stages"]["pre_deploy"]["approvals"] = None
    with pytest.raises(
        ValidationError, match="the pre_deploy stage keeps approvals, or the unknown marker, exactly where"
    ):
        CAR.model_validate(document, context=_READER)


def _of_change(**changes: Any) -> dict[str, Any]:
    subject = {"kind": "change", "digest": THROUGH_PRE_DEPLOY["change"]["digest"]}
    return {**_approval(subject), "authorship": "not_an_author", **changes}


def test_an_approval_saying_not_an_author_is_kept_beside_a_review_that_lists_its_writers() -> None:
    document = _keeping(_failed_review(), READING)
    document["stages"]["pre_deploy"]["approvals"] = [_of_change()]
    CAR.model_validate(document, context=_READER)


@pytest.mark.parametrize(
    ("kept", "reason"),
    [
        (NO_STARTING_POINT, "the commit review's outcome is no_review_starting_point"),
        ({**READING, "written_by": UNKNOWN}, "the commit review's writers are the unknown marker"),
    ],
    ids=["outcome that read no authors", "writers are the marker"],
)
def test_an_approval_saying_not_an_author_is_refused_where_the_server_did_not_read_every_author(
    kept: dict[str, Any], reason: str
) -> None:
    document = _keeping(_failed_review(), kept)
    document["stages"]["pre_deploy"]["approvals"] = [_of_change()]
    with pytest.raises(ValidationError, match=f"says its approver is not an author of the change, but {reason}"):
        CAR.model_validate(document, context=_READER)
    document["stages"]["pre_deploy"]["approvals"] = [_of_change(authorship="could_not_tell")]
    CAR.model_validate(document, context=_READER)


def test_an_approval_saying_not_an_author_is_refused_beside_the_unknown_marker_for_the_commit_review() -> None:
    document = served(THROUGH_PRE_DEPLOY)
    document["stages"]["pre_deploy"]["approvals"] = [_of_change()]
    with pytest.raises(ValidationError, match="but the commit review is the unknown marker"):
        CAR.model_validate(document, context=_READER)
    document["stages"]["pre_deploy"]["approvals"] = [_of_change(authorship="could_not_tell")]
    CAR.model_validate(document, context=_READER)
