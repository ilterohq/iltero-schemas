"""Every failed result a record names as covered by an exception the server served is one the copy its stage kept gives.

The server serves its own exceptions to a run it opened. The stage that applies them keeps a canonical copy of the
``ServedExceptions`` document it was served (``models.common.served_exceptions.ServedExceptionsUsed``) and names each
failed result an exception covers. A reader reads that copy, checks it was served to the record's run and stage for the
record's environment, with only exceptions of the kind the record's activity applies
(``Activity.served_exception_scope_kind``), and works out again which failed results of the stage the copy's
exceptions cover, as the record's activity works them out (``Activity.served_exception_coverage``): for a change made
with an IaC tool, each failed result about a resource (``models.iac.exception_evidence``); for an image deploy, each
failed check of the deployed image's findings (``change_types.image.excepted_findings``). The record must name exactly
those. That shows the record agrees with the copy it kept; only the server can show the copy is what it served.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from iltero_schemas.canonical.common.encoding import canonical_bytes, digest
from iltero_schemas.change_types.common.registry import ACTIVITIES
from iltero_schemas.models.common.sent_documents import within_json_shape
from iltero_schemas.models.common.served_exceptions import MAX_SERVED_EXCEPTIONS_BYTES, ServedExceptions
from iltero_schemas.models.common.strict_json import strict_json

if TYPE_CHECKING:
    from iltero_schemas.models.common.assertion import Stage
    from iltero_schemas.models.common.car import CAR, StageRecord
    from iltero_schemas.models.common.kept_files import KeptFiles

__all__ = [
    "SERVED_ELSEWHERE",
    "SERVED_LEFT_OUT",
    "SERVED_NOT_GIVEN",
    "SERVED_NOT_KEPT",
    "SERVED_NOT_READABLE",
    "kept_served_exceptions",
    "served_exception_problems",
]

SERVED_NOT_KEPT = "the record does not keep, as canonical JSON, the served exceptions with the digest the stage names"
SERVED_NOT_READABLE = "is not a served exceptions document the contract can read"
SERVED_ELSEWHERE = (
    "holds exceptions served to another run or stage, for another environment, or of a kind the stage does not apply"
)
SERVED_NOT_GIVEN = "names a failed result the kept served exceptions do not cover, or not with that exception"
SERVED_LEFT_OUT = "leaves out a failed result the kept served exceptions cover"


def kept_served_exceptions(record: StageRecord, files: KeptFiles) -> ServedExceptions | None:
    """The exceptions the server served the stage ``record``, as the copy it kept gives them, or None when it applies
    none or its copy does not hold (``served_exception_problems`` says why)."""
    if record.served_exceptions is None:
        return None
    named = record.served_exceptions.digest
    read = _read_served(files.served_exceptions.get(named), named)
    return None if isinstance(read, str) else read


def _read_served(data: bytes | None, named: str) -> ServedExceptions | str:
    """The served exceptions document the stage kept, or the problem with its copy."""
    if data is None or digest(data) != named:
        return SERVED_NOT_KEPT
    # Each byte is at most one value, so the byte limit bounds the values too; only the nesting is checked here.
    if len(data) > MAX_SERVED_EXCEPTIONS_BYTES or not within_json_shape(data, MAX_SERVED_EXCEPTIONS_BYTES):
        return SERVED_NOT_READABLE
    try:
        document = strict_json(data, "a served exceptions document")
        canonical = canonical_bytes(document)
    except ValueError:
        return SERVED_NOT_READABLE
    if canonical != data:
        return SERVED_NOT_KEPT
    try:
        return ServedExceptions.model_validate(document)
    except ValueError:
        return SERVED_NOT_READABLE


def served_exception_problems(car: CAR, files: KeptFiles, only: Stage | None = None) -> list[tuple[str, str]]:
    """Every stage's copy of the exceptions the server served it that cannot be read or was served elsewhere, and every
    failed result the stage names as covered, or leaves out, against what that copy gives, as (where, what) pairs.

    Call on every record a stage of which applied served exceptions, once its structure holds (``check_structure``).
    With ``only``, the problems of that stage alone.
    """
    problems: list[tuple[str, str]] = []
    activity = ACTIVITIES[car.change.activity]
    coverage, kind = activity.served_exception_coverage, activity.served_exception_scope_kind
    for stage, record in car.stages.items():
        used = record.served_exceptions
        if used is None or only not in (None, stage):
            continue
        where = f"stages.{stage.value}.served_exceptions"
        served = _read_served(files.served_exceptions.get(used.digest), used.digest)
        if isinstance(served, str):
            problems.append((where, served))
            continue
        exceptions = served.spec.exceptions
        if (
            served.metadata.run_id != car.run.id
            or served.metadata.stage is not stage
            or any(exception.scope.environment != car.subject.environment_name for exception in exceptions)
            or any(exception.scope.kind != kind for exception in exceptions)
        ):
            problems.append((where, SERVED_ELSEWHERE))
            continue
        covered = [] if coverage is None else coverage(car, stage, exceptions, files)
        given = {failure.order: failure for failure in covered}
        named = {failure.order: failure for failure in used.excepted_failures}
        failures = f"{where}.excepted_failures"
        if any(given.get(order) != failure for order, failure in named.items()):
            problems.append((failures, SERVED_NOT_GIVEN))
        if set(given) - set(named):
            problems.append((failures, SERVED_LEFT_OUT))
    return problems
