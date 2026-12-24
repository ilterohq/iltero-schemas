"""Every exception a record names is exactly the one the copy its stage kept gives the result.

A project writes its own exceptions in a file. A stage that applied the project's own exceptions file keeps a byte copy
of it (``models.iac.local_exceptions.LocalExceptionsUsed``). A reader reads that copy and works out again, for each
result the scanned source suppressed, which exception covers it: the same assertion, the resource's address in the
plan, the run's environment and the stage's reference time (``exception_in_force``). The record must name that
exception, or none when none covers it: naming another claims an approval the file does not give, and leaving one out
hides one it does. Whether an exception is in force is judged at the stage's reference time, which is only as
trustworthy as its source.

The server serves its own exceptions to a run it opened (``models.common.served_exception_problems``). For a change made
with an IaC tool, a served exception covers a failed result about a resource: ``resource_failures_covered`` works out
which failed results of the stage the kept copy covers (``served_exception_for``), by the resource's address in the
plan, and the record must name exactly those.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING, cast

from iltero_schemas.canonical.common.encoding import digest
from iltero_schemas.models.common.checked_content import CheckedPlan
from iltero_schemas.models.common.exception_terms import exception_in_force
from iltero_schemas.models.common.fields import Identity
from iltero_schemas.models.common.served_exceptions import ServedException, served_exception_for
from iltero_schemas.models.iac.local_exceptions import LocalException, read_local_exceptions
from iltero_schemas.models.iac.resource_exceptions import (
    NO_EXCEPTION_FOR_THE_ASSERTION_AND_RESOURCE,
    ExceptedResourceFailure,
    resource_scope_key,
)
from iltero_schemas.models.iac.scanner_evaluator import SUPPRESSED_IN_SOURCE, ScannerEvaluator
from iltero_schemas.models.iac.tool_names import ADDRESS_SCHEMES

if TYPE_CHECKING:
    from iltero_schemas.models.common.assertion import Stage
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.event import AssuranceEvent
    from iltero_schemas.models.common.kept_files import KeptFiles
    from iltero_schemas.models.common.server_held_parts import Engine

__all__ = ["LEFT_OUT", "NOT_GIVEN", "NOT_KEPT", "NOT_READABLE", "local_exception_problems", "resource_failures_covered"]

NOT_KEPT = "the record does not keep an exceptions file with the digest the stage names"
NOT_READABLE = "is not a project's exceptions file the contract can read"
NOT_GIVEN = "names an exception the kept exceptions file does not give this result"
LEFT_OUT = "names no exception, but the kept exceptions file gives this result one"


def _address(event: AssuranceEvent) -> Identity | None:
    """The identity the event's subject has in the plan, by its address; None for a subject the plan names no address
    for."""
    content = event.provenance.checked_content
    scheme = ADDRESS_SCHEMES.get(content.tool) if isinstance(content, CheckedPlan) else None
    return next((each for each in event.subject.identities if each.scheme == scheme), None)


def _given(car: CAR, event: AssuranceEvent, exceptions: list[LocalException]) -> LocalException | None:
    """The exception the kept file gives the event's result, worked out as the stage worked it out."""
    identity = _address(event)
    if identity is None:
        return None
    at = car.stages[event.evaluation.stage].reference_time.value
    keys = [resource_scope_key(identity)]
    return exception_in_force(exceptions, event.assertion.id, keys, car.subject.environment_name, at)


def local_exception_problems(car: CAR, files: KeptFiles) -> list[tuple[str, str]]:
    """Every stage's exceptions file that cannot be read from its kept copy, and every suppressed scanner result whose
    named exception, or lack of one, is not what that file gives it, as (where, what) pairs.

    Call only on a record whose structure holds (``check_structure``): each named exception is then from its stage's
    file. A stage that applied no file names no exception, so it has nothing to check.
    """
    problems: list[tuple[str, str]] = []
    for stage, record in car.stages.items():
        used = record.scanners.local_exceptions if record.scanners is not None else None
        if used is None:
            continue
        where = f"stages.{stage.value}.scanners.local_exceptions"
        data = files.local_exceptions.get(used.digest)
        if data is None or digest(data) != used.digest:
            problems.append((where, NOT_KEPT))
            continue
        try:
            exceptions = read_local_exceptions(data, used.file_path).spec.exceptions
        except ValueError:
            problems.append((where, NOT_READABLE))
            continue
        for index, event in enumerate(car.events_if_listed):
            evaluator = event.provenance.evaluator
            if (
                event.evaluation.stage is not stage
                or not isinstance(evaluator, ScannerEvaluator)
                or event.evaluation.status_reason != SUPPRESSED_IN_SOURCE
            ):
                continue
            named, given = evaluator.local_exception, _given(car, event, exceptions)
            at = f"events.{index}.provenance.evaluator.local_exception"
            if named is None and given is not None:
                problems.append((at, LEFT_OUT))
            elif named is not None and (given is None or given.id != named.id):
                problems.append((at, NOT_GIVEN))
    return problems


def resource_failures_covered(
    car: CAR, stage: Stage, exceptions: Sequence[ServedException], files: KeptFiles
) -> list[ExceptedResourceFailure]:
    """The failed results of ``stage`` about a resource that ``exceptions``, the kept copy of those the server served
    it, cover: each failed result about a resource the plan names an address for, by that address, with the exception
    ``served_exception_for`` gives it at the stage's reference time. The kept ``files`` are not read again."""
    at = car.stages[stage].reference_time.value
    covered: list[ExceptedResourceFailure] = []
    for event in car.events_if_listed:
        identity = _address(event)
        if event.evaluation.stage is not stage or event.evaluation.status != "fail" or identity is None:
            continue
        found = served_exception_for(
            exceptions,
            event.assertion,
            [resource_scope_key(identity)],
            car.subject.environment_name,
            at,
            NO_EXCEPTION_FOR_THE_ASSERTION_AND_RESOURCE,
        )
        if isinstance(found, ServedException):
            covered.append(
                ExceptedResourceFailure(
                    kind="resources",
                    assertion=event.assertion,
                    resource=identity,
                    engine=cast("Engine", event.engine),
                    exception_id=found.id,
                )
            )
    return covered
