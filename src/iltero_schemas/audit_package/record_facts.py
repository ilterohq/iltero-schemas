"""Facts about a record and its run statement that the population table and the period report both give.

Each reader is a pure function of the record or the run statement it is given. Where a fact is not known, the reader
says so with a code and never leaves it blank by silence: a marker the record keeps in place of a part is named, not
dropped.
"""

from __future__ import annotations

from collections import Counter
from typing import Final

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, StageRecord
from iltero_schemas.models.common.reviewer_configuration import approver_authority
from iltero_schemas.models.common.run_statement import RunStatement
from iltero_schemas.models.common.run_statement_server_parts import VerifiedCiJob
from iltero_schemas.models.common.server_held_parts import Approval
from iltero_schemas.models.common.unknown_markers import NotReadByTheStage, NotSuppliedByTheServer
from iltero_schemas.models.iac.resource_exceptions import ExceptedResourceFailure

__all__ = [
    "APPROVALS_KEPT_CODES",
    "accepted_stages",
    "approvals_by_neither_a_starter_nor_an_author_count",
    "approvals_kept",
    "approvers",
    "commit_review_outcome",
    "deploy_job",
    "deploy_window",
    "distinct_approvals",
    "independent_approval_count",
    "independent_approver_accounts",
    "project_exceptions_files",
    "served_exceptions_used",
]

# What a record says of the approvals its stages kept: a stage kept a list (which may be empty); the server supplied
# none; no check of the stage read them; or no stage of the record carries approvals.
APPROVALS_KEPT_CODES: Final = ("kept", "not_supplied_by_the_server", "not_read_by_the_stage", "not_applicable")
# The stage whose token and CI job say where a change was deployed from.
_DEPLOY_STAGE: Final = Stage.PRE_DEPLOY.value


def _stages(car: CAR) -> list[StageRecord]:
    """The record's stages in the order of the lifecycle."""
    return [car.stages[stage] for stage in Stage if stage in car.stages]


def approvals_kept(car: CAR) -> str:
    """What the record says of its approvals, one of ``APPROVALS_KEPT_CODES``: ``kept`` when any stage keeps a list,
    even when another stage keeps a marker in its place; otherwise the code of the first marker a stage keeps in its
    place; ``not_applicable`` when no stage carries approvals."""
    markers = []
    for stage in _stages(car):
        if isinstance(stage.approvals, list):
            return "kept"
        if isinstance(stage.approvals, NotSuppliedByTheServer | NotReadByTheStage):
            markers.append(stage.approvals.reason)
    return markers[0] if markers else "not_applicable"


def distinct_approvals(car: CAR) -> list[Approval]:
    """The approvals the record's stages kept, each once by its id, in the order they are first kept."""
    found: dict[str, Approval] = {}
    for stage in _stages(car):
        for approval in stage.listed_approvals:
            found.setdefault(approval.id, approval)
    return list(found.values())


def approvers(car: CAR) -> tuple[str, ...]:
    """One item for each distinct approval id, sorted, so an approver who gave two approvals has two items:
    ``<provider>:<id> <independence> <authorship> <authority>``. ``independence`` is the server's word on whether the
    approver is independent of whoever started the run or the attempt. ``authorship`` is the server's word on whether
    the approver is an author of the change (``not_an_author``, ``author_permitted_by_policy``, or ``could_not_tell``,
    which never means not an author). ``authority`` is what the approver is measured against the reviewers the
    environment required (``reviewer_configuration.approver_authority``). An id may hold spaces, so a reader splits an
    item from the right, three times."""
    return tuple(
        sorted(
            f"{approval.actor.provider}:{approval.actor.id} {approval.independence} {approval.authorship} "
            f"{approver_authority(approval)}"
            for approval in distinct_approvals(car)
        )
    )


def independent_approval_count(car: CAR) -> int:
    """How many distinct approvals the server found independent of whoever started the run or the attempt. It says
    nothing of whether the approver is an author of the change: that is the ``authorship`` in each item of
    ``approvers``. It counts approvals, not people: one approver who gave two approvals counts twice."""
    return sum(1 for approval in distinct_approvals(car) if approval.independence == "independent")


def approvals_by_neither_a_starter_nor_an_author_count(car: CAR) -> int:
    """How many distinct approvals the server found both independent of whoever started the run or the attempt and
    given by someone who is none of the change's authors (``not_an_author``). One approval must pass both tests."""
    return sum(
        1
        for approval in distinct_approvals(car)
        if approval.independence == "independent" and approval.authorship == "not_an_author"
    )


def independent_approver_accounts(car: CAR) -> tuple[str, ...]:
    """The accounts of the distinct approvals the server found independent of whoever started the run or the attempt, as
    ``<provider>:<id>``, sorted, each once: the people counted once, by account. Like the count, it says nothing of
    whether the approver is an author of the change."""
    return tuple(
        sorted(
            {
                f"{approval.actor.provider}:{approval.actor.id}"
                for approval in distinct_approvals(car)
                if approval.independence == "independent"
            }
        )
    )


def commit_review_outcome(car: CAR) -> str | None:
    """The outcome of the commit review of the latest stage that keeps one, even when a later stage keeps a marker in
    its place; otherwise the code of the marker the latest stage that keeps one keeps in its place; otherwise None."""
    outcome: str | None = None
    marker: str | None = None
    for stage in _stages(car):
        review = stage.commit_review
        if isinstance(review, NotSuppliedByTheServer | NotReadByTheStage):
            marker = review.reason
        elif review is not None:
            outcome = review.outcome
    return outcome or marker


def served_exceptions_used(car: CAR) -> tuple[tuple[str, int], ...] | None:
    """Each served exception that covers a failed result of the record, with how many failed results it covers,
    sorted by id; None when no stage of the record applied served exceptions, and empty when a stage did and none
    covered a failed result."""
    applied = [stage.served_exceptions for stage in _stages(car) if stage.served_exceptions is not None]
    if not applied:
        return None
    covered: Counter[str] = Counter()
    for used in applied:
        for failure in used.excepted_failures:
            if isinstance(failure, ExceptedResourceFailure):
                covered[failure.exception_id] += 1
            else:
                covered.update({entry.exception_id for entry in failure.excepted_findings})
    return tuple(sorted(covered.items()))


def project_exceptions_files(car: CAR) -> tuple[str, ...] | None:
    """The digests of the project's exceptions files the record's stages applied, sorted, each once; None when no stage
    ran scanners, and empty when a stage did and none applied a file."""
    ran = [stage.scanners for stage in _stages(car) if stage.scanners is not None]
    if not ran:
        return None
    return tuple(
        sorted({scanners.local_exceptions.digest for scanners in ran if scanners.local_exceptions is not None})
    )


def deploy_job(statement: RunStatement, unit: str) -> VerifiedCiJob | None:
    """The CI job the server verified at the pre-deploy stage of ``unit``, or None when the unit has no such stage."""
    for each in statement.predicate.units:
        if each.unit == unit:
            return next((stage.ci_job for stage in each.stages if stage.stage == _DEPLOY_STAGE), None)
    return None


def deploy_window(statement: RunStatement, unit: str) -> tuple[str, str] | None:
    """When the change could have been deployed: from the time the server issued the unit's pre-deploy token to the
    time the run ended; None when the unit has no pre-deploy stage. The window is wide: the run statement signs no
    narrower time."""
    for each in statement.predicate.units:
        if each.unit == unit:
            started = next((stage.token_issued_at for stage in each.stages if stage.stage == _DEPLOY_STAGE), None)
            return None if started is None else (started, statement.predicate.run.ended_at)
    return None


def accepted_stages(statement: RunStatement, unit: str) -> tuple[str, ...] | None:
    """The stages at which the run statement accepted a record of ``unit``, in the order of the lifecycle; None when
    the statement lists no such unit."""
    for each in statement.predicate.units:
        if each.unit == unit:
            return tuple(stage.stage for stage in each.stages if stage.accepted_records)
    return None
