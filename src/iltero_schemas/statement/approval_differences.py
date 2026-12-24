"""How the approvals a stage keeps differ from what a run statement signs and what the stage's commit review lists, for
``differences.compare_record``.

Starters. Iltero Platform never records a CI deployment review by the account that started the run, or the attempt the
review is for, as ``independent``: it refuses it, or records ``self_permitted_by_policy`` where the environment's policy
permits it. This repeats that check from what the run statement signs: an approval a CI deployment review gave, whose
record says its approver is ``independent``, differs when the approver's account (``provider`` and ``id``) is the
account the statement names as the run's starter (``run.run_started_by``) or as the starter of the attempt the approval
is bound to (``ci_job.attempt_started_by`` of a stage of that attempt of the statement's CI run). Accounts are compared
as given: each CI system names its accounts in one namespace (``models.common.accounts``).

The comparison is of accounts, not of people, and whether the approver is otherwise independent stays the server's word.
A review made in Iltero names the approver by their Iltero user id in the organization, which no CI system names as a
starter, so it is not compared. An approval whose independence the server could not tell, or whose self-approval the
policy permits, is not compared. A starter the statement does not name is compared with nothing. A stage whose
approvals are a marker in place of a list is not compared.

Authors. An approval whose record says its approver is ``not_an_author`` differs when the approver's account is a writer
the stage's commit review lists in the role ``pull_request_author``, ``commit_author`` or ``commit_committer``
(``models.common.commit_writers.ROLES_OF_THE_PULL_REQUESTS_COMMITS``); the author and committer of a merge commit do not
count as authors. Only accounts of the same provider are compared, by provider and id. An approver named by an Iltero
user id is never compared, because the git host names no author that way. A writer the review gives as the unknown
marker, or a review that is the unknown marker, is not compared. The review lists the writers of the commits it counted
only, so an author of a commit it did not count is not covered: one before the review starting point, or, for a count
that starts after an earlier reading, one up to that reading's head commit. Neither is a co-author credited in a
commit message.

Settings. When the statement's settings say an approval by an author of the change is ``not_counted``, a stage that
keeps an approval whose authorship is ``author_permitted_by_policy`` differs: the server would have left it out.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING

from iltero_schemas.models.common.accounts import ILTERO_USER_ID_PROVIDER, CiStarter, CiStarterNamed
from iltero_schemas.models.common.commit_review import CommitsNotReviewed, CommitsReviewed
from iltero_schemas.models.common.commit_writers import ROLES_OF_THE_PULL_REQUESTS_COMMITS, WriterNamed
from iltero_schemas.statement.reasons import (
    AUTHOR_APPROVAL_THE_SETTINGS_REFUSE,
    INDEPENDENT_APPROVAL_BY_THE_RUN_OR_ATTEMPT_STARTER,
    NOT_AN_AUTHOR_APPROVAL_BY_AN_AUTHOR,
)

if TYPE_CHECKING:
    from iltero_schemas.models.common.car import StageRecord
    from iltero_schemas.models.common.run_settings_values import ChangeAuthorApprovals
    from iltero_schemas.models.common.run_statement import RunClosePredicate

__all__ = ["ProviderAndId", "Starters", "approval_differences", "starters_of"]

# An account as the contract names it: its provider and its id there.
ProviderAndId = tuple[str, str]


@dataclass(frozen=True)
class Starters:
    """The accounts a run statement names as starters: the run's, and each attempt's of the statement's CI run (the
    attempts stages of any unit name), with the id of that CI run (None when the statement lists no stage)."""

    run: ProviderAndId | None
    by_attempt: Mapping[int, ProviderAndId]
    ci_run_id: str | None


def _named(starter: CiStarter | None) -> ProviderAndId | None:
    if isinstance(starter, CiStarterNamed):
        return (starter.account.provider, starter.account.id)
    return None


def starters_of(predicate: RunClosePredicate) -> Starters:
    """The starters ``predicate`` signs."""
    jobs = [stage.ci_job for unit in predicate.units for stage in unit.stages]
    by_attempt: dict[int, ProviderAndId] = {}
    for job in jobs:
        account = _named(job.attempt_started_by)
        if account is not None:
            by_attempt[job.ci_run_attempt] = account
    return Starters(_named(predicate.run.run_started_by), by_attempt, jobs[0].ci_run_id if jobs else None)


def _starter_difference(stage: StageRecord, starters: Starters) -> list[tuple[str, str]]:
    """The first ``independent`` approval of a CI deployment review that ``stage`` keeps whose approver is a starter
    ``starters`` names, the run's starter first."""
    for approval in stage.listed_approvals:
        if approval.method != "ci_deployment_review" or approval.independence != "independent":
            continue
        account = (approval.actor.provider, approval.actor.id)
        bound = approval.bound_to
        attempt = (
            starters.by_attempt.get(bound.ci_run_attempt)
            if bound is not None and bound.ci_run_id == starters.ci_run_id
            else None
        )
        if account == starters.run:
            starter = "the run's starter"
        elif account == attempt:
            starter = "the starter of the attempt the approval is for"
        else:
            continue
        return [
            (
                INDEPENDENT_APPROVAL_BY_THE_RUN_OR_ATTEMPT_STARTER,
                f"an approval the {stage.stage.value} stage keeps says its approver is independent, but the run "
                f"statement names that account as {starter}",
            )
        ]
    return []


def _authors_of(stage: StageRecord) -> set[ProviderAndId]:
    """The accounts the stage's commit review lists as an author or committer of the change's commits, or the author of
    its pull request; none for a marker."""
    review = stage.commit_review
    if not isinstance(review, CommitsReviewed | CommitsNotReviewed) or not isinstance(review.written_by, list):
        return set()
    return {
        (writer.account.provider, writer.account.id)
        for writer in review.written_by
        if isinstance(writer, WriterNamed) and writer.role in ROLES_OF_THE_PULL_REQUESTS_COMMITS
    }


def _author_difference(stage: StageRecord) -> list[tuple[str, str]]:
    """The first approval ``stage`` keeps that says its approver is ``not_an_author`` whose account is one of the
    authors its commit review lists."""
    authors = _authors_of(stage)
    for approval in stage.listed_approvals:
        account = (approval.actor.provider, approval.actor.id)
        if (
            approval.authorship == "not_an_author"
            and approval.actor.provider != ILTERO_USER_ID_PROVIDER
            and (account in authors)
        ):
            return [
                (
                    NOT_AN_AUTHOR_APPROVAL_BY_AN_AUTHOR,
                    f"an approval the {stage.stage.value} stage keeps says its approver is not an author of the "
                    "change, but the stage's commit review lists that account as an author or committer of the "
                    "change's commits, or the author of its pull request",
                )
            ]
    return []


def _refused_author_difference(
    stage: StageRecord, change_author_approvals: ChangeAuthorApprovals | None
) -> list[tuple[str, str]]:
    """A difference when the settings do not count an approval by an author and ``stage`` keeps one the policy
    permitted."""
    if change_author_approvals == "not_counted" and any(
        approval.authorship == "author_permitted_by_policy" for approval in stage.listed_approvals
    ):
        return [
            (
                AUTHOR_APPROVAL_THE_SETTINGS_REFUSE,
                f"the run statement signs that an approval by an author of the change is not counted, but the "
                f"{stage.stage.value} stage keeps one the policy permitted",
            )
        ]
    return []


def approval_differences(
    stage: StageRecord, starters: Starters, change_author_approvals: ChangeAuthorApprovals | None
) -> list[tuple[str, str]]:
    """The differences, each a code of ``reasons`` and a sentence, between the approvals ``stage`` keeps and what
    ``starters``, the statement's setting ``change_author_approvals`` and the stage's commit review say: at most one of
    each kind."""
    return [
        *_starter_difference(stage, starters),
        *_author_difference(stage),
        *_refused_author_difference(stage, change_author_approvals),
    ]
