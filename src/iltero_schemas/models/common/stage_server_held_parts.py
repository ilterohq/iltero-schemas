"""What a stage keeps of the parts only the server holds: the approvals and the commit review its evaluations read.

A stage keeps the list or the unknown marker its input held, and a kept commit review is one of the record's change
type, decided no later than the stage's reference time.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from iltero_schemas.assertions.paths import COMMITS_REVIEWED_ID
from iltero_schemas.change_types.image.deploy import ImageDeploy
from iltero_schemas.models.common.approval_authorship import check_authorship_against_commit_review
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.change_type import IAC_CHANGE_ACTIVITY, IMAGE_DEPLOY_ACTIVITY
from iltero_schemas.models.common.fields import parse_timestamp
from iltero_schemas.models.common.unknown_markers import NotReadByTheStage, NotSuppliedByTheServer
from iltero_schemas.profiles import reads_part

if TYPE_CHECKING:
    from iltero_schemas.change_types.common.activity import Activity
    from iltero_schemas.models.common.car import CAR, StageRecord

__all__ = ["check_approvals", "check_commit_review"]


def _results_read_server_held_parts(car: CAR, stage: Stage) -> bool:
    """Whether any of a stage's results read values from the server."""
    return any(e.evaluation.stage is stage and e.provenance.served_by == "server" for e in car.events_if_listed)


def _inputs_carry_server_held_parts(car: CAR, stage: Stage) -> bool:
    """Whether any of a stage's evaluations ran over an input that carries the server's reply, supplied or not."""
    return any(
        e.evaluation.stage is stage and e.provenance.served_by is not None and e.provenance.input_digest is not None
        for e in car.events_if_listed
    )


def check_approvals(car: CAR, stage: Stage, record: StageRecord) -> None:
    """A stage keeps the approvals its evaluations read, or the unknown marker the input held in their place: the
    marker when its results read no values from the server. It lists each approval once, each of a change or of this
    record's run.

    Which change is an integrity check (``change_digest_problems``). Whether a stage whose results read values from
    the server kept the list or the marker its input held is decided by replaying that input.
    """
    if record.approvals is not None and (
        isinstance(record.approvals, NotReadByTheStage) == _inputs_carry_server_held_parts(car, stage)
    ):
        raise ValueError(
            f"the {stage.value} stage keeps the marker that it read no approvals exactly when none of its "
            "evaluations read an input that carries them"
        )
    if isinstance(record.approvals, list) and not _results_read_server_held_parts(car, stage):
        raise ValueError(
            f"the {stage.value} stage keeps the unknown marker for its approvals when its results read no values from "
            "the server"
        )
    approvals = record.listed_approvals
    if len({approval.id for approval in approvals}) != len(approvals):
        raise ValueError(f"the {stage.value} stage lists each approval once")
    if any(a.subject.kind == "run" and a.subject.id != car.run.id for a in approvals):
        raise ValueError(f"the {stage.value} stage lists only approvals of a change or of this record's run")
    check_authorship_against_commit_review(approvals, record.commit_review)


# The commit review outcome a record of each change type never keeps: the other type's commit that is not verified.
_NOT_AN_OUTCOME_OF: dict[str, str] = {
    IAC_CHANGE_ACTIVITY: "build_commit_not_verified_commit",
    IMAGE_DEPLOY_ACTIVITY: "source_commit_not_verified_commit",
}


def check_commit_review(car: CAR, activity: Activity, stage: Stage, record: StageRecord) -> None:
    """A stage whose input carries a commit review keeps it, or the unknown marker the input held in its place: the
    marker when its results read no values from the server, or when its check of the commits could not read one, and
    the review when that check passed or failed. It evaluates that check at most once, and the review is reviewed
    exactly when the check passed.

    A kept review is one of the record's change type, decided no later than the stage's reference time, and of what the
    server verified: for an infrastructure change, its head commit is the record's source commit unless the outcome
    says it is not; for an image deploy, its head commit and repository are the accepted build's verified commit and
    repository, and it says the build named another commit exactly when it did. Whether a stage whose results read
    values from the server kept the review or the marker its input held is decided by replaying that input.
    """
    review = record.commit_review
    if (review is not None) != reads_part(activity.name, stage, "commit_review"):
        raise ValueError(
            f"the {stage.value} stage keeps a commit review, or the unknown marker, exactly where its input carries one"
        )
    if review is None:
        return
    checks = [
        e.evaluation
        for e in car.events_if_listed
        if e.evaluation.stage is stage and e.assertion.id == COMMITS_REVIEWED_ID
    ]
    if len(checks) > 1:
        raise ValueError(
            f"the {stage.value} stage evaluates {COMMITS_REVIEWED_ID} at most once, so it keeps one reading"
        )
    from_server = _results_read_server_held_parts(car, stage)
    if isinstance(review, NotReadByTheStage) == _inputs_carry_server_held_parts(car, stage):
        raise ValueError(
            f"the {stage.value} stage keeps the marker that it read no commit review exactly when none of its "
            "evaluations read an input that carries it"
        )
    if isinstance(review, NotReadByTheStage):
        return
    marker = isinstance(review, NotSuppliedByTheServer)
    if not marker and not from_server:
        raise ValueError(
            f"the {stage.value} stage keeps the unknown marker for its commit review when its results read no values "
            "from the server"
        )
    # A check that passed or failed without values from the server is refused by the record's provenance rules.
    if marker and from_server and any(check.status in ("pass", "fail") for check in checks):
        raise ValueError(
            f"the {stage.value} stage keeps the commit review its {COMMITS_REVIEWED_ID} check decided from"
        )
    if not marker and any(
        check.status == "unknown" and check.status_reason == "not_supplied_by_the_server" for check in checks
    ):
        raise ValueError(
            f"the {stage.value} stage keeps the unknown marker when its {COMMITS_REVIEWED_ID} check could not read a "
            "commit review"
        )
    if isinstance(review, NotSuppliedByTheServer):  # as ``marker``, written so the type checker narrows ``review``
        return
    decided = [check.status for check in checks if check.status in ("pass", "fail")]
    if any((status == "pass") != (review.outcome == "reviewed") for status in decided):
        raise ValueError(
            f"the {stage.value} stage's commit review is reviewed exactly when its {COMMITS_REVIEWED_ID} check passed"
        )
    if review.outcome == _NOT_AN_OUTCOME_OF[car.change.activity]:
        raise ValueError(f"a record of {car.change.activity} keeps no commit review that is {review.outcome}")
    if parse_timestamp(review.decided_at) > parse_timestamp(record.reference_time.value):
        raise ValueError(
            f"the {stage.value} stage's commit review was decided no later than the stage's reference time"
        )
    if isinstance(car.change, ImageDeploy):
        build = car.change.build
        if build is None or (review.head_commit, review.repository) != (build.verified_commit, build.repository):
            raise ValueError(
                f"the {stage.value} stage's commit review is of the accepted build's verified commit and repository"
            )
        if (review.outcome == "build_commit_not_verified_commit") != (build.build_commit != build.verified_commit):
            raise ValueError(
                f"the {stage.value} stage's commit review is build_commit_not_verified_commit exactly when the "
                "accepted build's build_commit is not its verified_commit"
            )
        return
    if (review.outcome == "source_commit_not_verified_commit") != (review.head_commit != car.subject.source.commit.sha):
        raise ValueError(
            f"the {stage.value} stage's commit review is of the record's source commit, unless it is "
            "source_commit_not_verified_commit, which names the verified commit"
        )
