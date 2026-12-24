"""What an approval's ``authorship`` may say beside the commit review of the same input.

An approval says ``not_an_author`` only when the server read every author of the change. When the commit review is the
unknown marker, lists its writers as the unknown marker, has an outcome that judged no commit or not every commit,
names an author or committer of the change's commits, or the author of its pull request, whom the git host did not
link to an account, or counted no commit because the head commit is the review starting point, the server cannot have
told, so such an approval is refused.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Final

from iltero_schemas.models.common.commit_review import CommitReview, CommitsNotReviewed, CommitsReviewed
from iltero_schemas.models.common.commit_writers import ROLES_OF_THE_PULL_REQUESTS_COMMITS, WriterNotNamed
from iltero_schemas.models.common.server_held_parts import Approval
from iltero_schemas.models.common.unknown_markers import NotReadByTheStage, NotSuppliedByTheServer

__all__ = [
    "OUTCOMES_THAT_JUDGE_EVERY_COMMIT_COUNTED",
    "OUTCOMES_THAT_JUDGE_NOT_EVERY_COMMIT_COUNTED",
    "check_authorship_against_commit_review",
]

# The commit review outcomes under which the server judged every commit it counted, so it may list their writers and
# say that an approver is not an author. A new outcome belongs to one of the two sets: a test refuses one in neither.
OUTCOMES_THAT_JUDGE_EVERY_COMMIT_COUNTED: Final[frozenset[str]] = frozenset({"reviewed", "not_reviewed"})
# The outcomes under which the server judged no commit, or not every commit it counted, so it cannot say that an
# approver is not an author.
OUTCOMES_THAT_JUDGE_NOT_EVERY_COMMIT_COUNTED: Final[frozenset[str]] = frozenset(
    {
        "too_many_commits",
        "no_review_starting_point",
        "review_starting_point_not_in_history",
        "head_commit_before_review_starting_point",
        "source_commit_not_verified_commit",
        "build_commit_not_verified_commit",
    }
)


def _why_the_authors_were_not_all_read(
    review: CommitReview | NotSuppliedByTheServer | NotReadByTheStage | None,
) -> str | None:
    """Why the server cannot have read every author of the change given ``review``; None when it may have."""
    if review is None or isinstance(review, NotReadByTheStage):
        return None
    if isinstance(review, NotSuppliedByTheServer):
        return "the commit review is the unknown marker"
    if review.outcome not in OUTCOMES_THAT_JUDGE_EVERY_COMMIT_COUNTED or not isinstance(
        review, CommitsReviewed | CommitsNotReviewed
    ):
        return f"the commit review's outcome is {review.outcome}"
    if isinstance(review.written_by, NotSuppliedByTheServer):
        return "the commit review's writers are the unknown marker"
    if any(
        isinstance(writer, WriterNotNamed) and writer.role in ROLES_OF_THE_PULL_REQUESTS_COMMITS
        for writer in review.written_by
    ):
        return (
            "the commit review names an author or committer of the change's commits, or the author of its pull "
            "request, whom the git host did not link to an account"
        )
    if review.counted_since.earlier_reading is None and review.commits_counted == 0:
        return "the commit review's head commit is its review starting point and it counted no commit"
    return None


def check_authorship_against_commit_review(
    approvals: Sequence[Approval], review: CommitReview | NotSuppliedByTheServer | NotReadByTheStage | None
) -> None:
    """Raise ``ValueError`` if an approval says ``not_an_author`` while ``review`` is the unknown marker, lists its
    writers as the unknown marker, has an outcome that judged no commit or not every commit, names an author or
    committer of the change's commits, or the author of its pull request, whom the git host did not link to an account,
    or counted no commit because its head commit is its review starting point."""
    reason = _why_the_authors_were_not_all_read(review)
    if reason is not None and any(approval.authorship == "not_an_author" for approval in approvals):
        raise ValueError(
            f"an approval says its approver is not an author of the change, but {reason}, so the server did not read "
            "every author"
        )
