"""How the approvals a stage keeps differ from the starters a run statement signs, for ``differences.compare_record``.

Iltero Platform never records a CI deployment review by the account that started the run, or the attempt the review is
for, as ``independent``: it refuses it, or records ``self_permitted_by_policy`` where the environment's policy permits
it. This repeats that check from what the run statement signs: an approval a CI deployment review gave, whose record
says its approver is ``independent``, differs when the approver's account (``provider`` and ``id``) is the account the
statement names as the run's starter (``run.run_started_by``) or as the starter of the attempt the approval is bound to
(``ci_job.attempt_started_by`` of a stage of that attempt of the statement's CI run). Accounts are compared as given:
each CI system names its accounts in one namespace (``models.common.accounts``).

The comparison is of accounts, not of people, and whether the approver is otherwise independent stays the server's word.
A review made in Iltero names the approver by their Iltero user id in the organization, which no CI system
names as a starter, so it is not compared. An approval whose independence the server could not tell, or whose
self-approval the policy permits, is not compared. A starter the statement does not name is compared with nothing. A
stage whose approvals are a marker in place of a list is not compared.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING

from iltero_schemas.models.common.accounts import CiStarter, CiStarterNamed
from iltero_schemas.statement.reasons import INDEPENDENT_APPROVAL_BY_THE_RUN_OR_ATTEMPT_STARTER

if TYPE_CHECKING:
    from iltero_schemas.models.common.car import StageRecord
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


def approval_differences(stage: StageRecord, starters: Starters) -> list[tuple[str, str]]:
    """At most one difference, as a code of ``reasons`` and a sentence: the first ``independent`` approval of a CI
    deployment review that ``stage`` keeps whose approver is a starter ``starters`` names, the run's starter first."""
    if not isinstance(stage.approvals, list):
        return []
    for approval in stage.approvals:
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
