"""An approval says ``not_an_author`` only where the server read every author of the change."""

from __future__ import annotations

import copy
import json
from typing import Any, get_args

import pytest
from pydantic import TypeAdapter

from iltero_schemas.models.common.approval_authorship import (
    OUTCOMES_THAT_JUDGE_EVERY_COMMIT_COUNTED,
    OUTCOMES_THAT_JUDGE_NOT_EVERY_COMMIT_COUNTED,
    check_authorship_against_commit_review,
)
from iltero_schemas.models.common.commit_review import CommitReview, CommitReviewOutcome
from iltero_schemas.models.common.server_held_parts import Approval
from iltero_schemas.models.common.unknown_markers import NotReadByTheStage, NotSuppliedByTheServer
from iltero_schemas.vectors import VECTORS
from tests.common.test_models_server_held_parts import OF_RUN

REVIEW: TypeAdapter[Any] = TypeAdapter(CommitReview)
MARKER = NotSuppliedByTheServer.model_validate({"__unknown": True, "reason": "not_supplied_by_the_server"})
UNKNOWN_WRITERS = {"__unknown": True, "reason": "not_supplied_by_the_server"}
SERVED: dict[str, Any] = json.loads(
    (VECTORS / "contexts" / "iac" / "pre_deploy_change.json").read_text(encoding="utf-8")
)["commit_review"]
START = SERVED["review_starting_point"]
READING = {
    **{
        key: SERVED[key]
        for key in ("host_reading_id", "host_reading_digest", "decided_at", "repository", "head_commit")
    },
    "written_by": UNKNOWN_WRITERS,
}
OUTCOME_SHAPES: dict[str, dict[str, Any]] = {
    "too_many_commits": {
        "review_starting_point": START,
        "counted_since": SERVED["counted_since"],
        "commits_counted": 140,
    },
    "no_review_starting_point": {},
    "review_starting_point_not_in_history": {"review_starting_point": START},
    "head_commit_before_review_starting_point": {"review_starting_point": START},
    "source_commit_not_verified_commit": {},
    "build_commit_not_verified_commit": {},
}
APPROVALS = [Approval.model_validate(OF_RUN)]
COULD_NOT_TELL = [Approval.model_validate({**OF_RUN, "authorship": "could_not_tell"})]
REFUSAL = "an approval says its approver is not an author of the change, but "


def _review_with_outcome(outcome: str) -> Any:
    return REVIEW.validate_python({**READING, "outcome": outcome, **OUTCOME_SHAPES[outcome]})


def test_every_commit_review_outcome_is_classified_as_judging_every_commit_it_counted_or_not() -> None:
    every_outcome = set(get_args(CommitReviewOutcome))
    assert OUTCOMES_THAT_JUDGE_EVERY_COMMIT_COUNTED | OUTCOMES_THAT_JUDGE_NOT_EVERY_COMMIT_COUNTED == every_outcome
    assert not OUTCOMES_THAT_JUDGE_EVERY_COMMIT_COUNTED & OUTCOMES_THAT_JUDGE_NOT_EVERY_COMMIT_COUNTED


def test_the_outcomes_that_judge_every_commit_are_those_whose_review_may_list_its_writers() -> None:
    review_classes = get_args(get_args(CommitReview)[0])
    lists_writers = {
        get_args(review_class.model_fields["outcome"].annotation)[0]
        for review_class in review_classes
        if review_class.lists_writers
    }
    assert lists_writers == OUTCOMES_THAT_JUDGE_EVERY_COMMIT_COUNTED


def test_every_outcome_that_judged_not_every_commit_is_tested() -> None:
    assert set(OUTCOME_SHAPES) == OUTCOMES_THAT_JUDGE_NOT_EVERY_COMMIT_COUNTED


@pytest.mark.parametrize("outcome", sorted(OUTCOMES_THAT_JUDGE_NOT_EVERY_COMMIT_COUNTED))
def test_an_approval_saying_not_an_author_is_refused_beside_an_outcome_that_judged_not_every_commit(
    outcome: str,
) -> None:
    review = _review_with_outcome(outcome)
    with pytest.raises(ValueError, match=f"{REFUSAL}the commit review's outcome is {outcome}"):
        check_authorship_against_commit_review(APPROVALS, review)
    check_authorship_against_commit_review(COULD_NOT_TELL, review)


def test_an_approval_saying_not_an_author_is_refused_beside_the_unknown_marker_for_the_commit_review() -> None:
    with pytest.raises(ValueError, match=f"{REFUSAL}the commit review is the unknown marker"):
        check_authorship_against_commit_review(APPROVALS, MARKER)
    check_authorship_against_commit_review(COULD_NOT_TELL, MARKER)


def test_an_approval_saying_not_an_author_is_refused_beside_writers_that_are_the_unknown_marker() -> None:
    review = REVIEW.validate_python(
        {**SERVED, "written_by": UNKNOWN_WRITERS, "commits_not_reviewed_list_complete": True}
    )
    with pytest.raises(ValueError, match=f"{REFUSAL}the commit review's writers are the unknown marker"):
        check_authorship_against_commit_review(APPROVALS, review)
    check_authorship_against_commit_review(COULD_NOT_TELL, review)


def test_an_approval_saying_not_an_author_is_accepted_beside_a_review_that_lists_its_writers() -> None:
    check_authorship_against_commit_review(APPROVALS, REVIEW.validate_python(SERVED))


def test_an_input_without_a_commit_review_or_one_the_stage_did_not_read_is_not_compared() -> None:
    marker = NotReadByTheStage.model_validate({"__unknown": True, "reason": "not_read_by_the_stage"})
    check_authorship_against_commit_review(APPROVALS, None)
    check_authorship_against_commit_review(APPROVALS, marker)


def _not_named(role: str, outcome: str) -> dict[str, Any]:
    return {"role": role, "outcome": outcome}


@pytest.mark.parametrize("role", ["commit_author", "commit_committer"])
@pytest.mark.parametrize("outcome", ["no_account", "deleted_account", "account_of_another_kind"])
def test_an_approval_saying_not_an_author_is_refused_beside_a_writer_of_the_commits_with_no_account(
    role: str, outcome: str
) -> None:
    unnamed = copy.deepcopy(SERVED)
    unnamed["written_by"].append(_not_named(role, outcome))
    unnamed["written_by"].sort(key=lambda writer: (writer["role"], writer["outcome"]))
    review = REVIEW.validate_python(unnamed)
    with pytest.raises(
        ValueError, match=f"{REFUSAL}the commit review names an author or committer of the change's commits"
    ):
        check_authorship_against_commit_review(APPROVALS, review)
    check_authorship_against_commit_review(COULD_NOT_TELL, review)


def test_a_merge_commits_writer_with_no_account_does_not_stop_an_approval_saying_not_an_author() -> None:
    unnamed = copy.deepcopy(SERVED)
    unnamed["written_by"].append({"role": "merge_commit_author", "outcome": "no_account"})
    check_authorship_against_commit_review(APPROVALS, REVIEW.validate_python(unnamed))


def _counting_no_commit(earlier_reading: dict[str, Any] | None) -> Any:
    head = START["commit"] if earlier_reading is None else "7a3c11e000000000000000000000000000000000"
    return REVIEW.validate_python(
        {
            **{key: SERVED[key] for key in ("host_reading_id", "host_reading_digest", "decided_at", "repository")},
            "outcome": "reviewed",
            "head_commit": head,
            "review_starting_point": START,
            "counted_since": {"commit": head, "earlier_reading": earlier_reading},
            "commits_counted": 0,
            "written_by": [],
        }
    )


def test_an_approval_saying_not_an_author_is_refused_where_the_head_commit_is_the_review_starting_point() -> None:
    review = _counting_no_commit(None)
    with pytest.raises(
        ValueError,
        match=f"{REFUSAL}the commit review's head commit is its review starting point and it counted no commit",
    ):
        check_authorship_against_commit_review(APPROVALS, review)
    check_authorship_against_commit_review(COULD_NOT_TELL, review)


def test_an_approval_saying_not_an_author_is_accepted_where_a_count_since_an_earlier_reading_counted_no_commit() -> (
    None
):
    earlier = {
        "host_reading_id": "9c1d2e3f-4a5b-4c6d-8e7f-0a1b2c3d4e5f",
        "host_reading_digest": "sha256:" + "7" * 64,
        "decided_at": "2026-09-10T08:00:00Z",
    }
    check_authorship_against_commit_review(APPROVALS, _counting_no_commit(earlier))
