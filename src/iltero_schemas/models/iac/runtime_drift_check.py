"""The drift check of a runtime check's record (``RuntimeDriftCheck``): the rules the record alone gives it, the rules
its kept files give it, and the result it gives the ``check_after_deployment`` property.

A runtime check's pipeline may read the deployed resources of the record's unit back from the cloud twice, with the IaC
tool, and say what differs from the unit's current state. The record keeps only that claim. A reader checks it against
what the record keeps: the applied identities document the run was served for the unit, which lists every resource the
unit's state held when the document was recorded. The state may have moved since, so the drift check names the
addresses the readings read that the document does not list, and the addresses the document lists that the readings
did not read; the counts must reconcile with the document. Nothing here shows that the current state is the one a
tracked change applied, so the result a drift check gives is the pipeline's word.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import TYPE_CHECKING, Final

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.fields import (
    NANOSECONDS_PER_SECOND,
    RUNNER_CLOCK_ALLOWANCE_SECONDS,
    nanoseconds_between,
)
from iltero_schemas.models.common.given_file_digests import form_problem
from iltero_schemas.models.common.verification_states import VerificationState, first_problem_detail
from iltero_schemas.models.iac.given_file_digests import drift_check_given_file_digests
from iltero_schemas.models.iac.resource_identities import ResourceIdentities
from iltero_schemas.models.iac.runtime_resolutions import length_refusal, read_kept_document, register_size_of
from iltero_schemas.models.iac.scanner_evidence_reading import Problems

if TYPE_CHECKING:
    from iltero_schemas.change_types.iac.runtime_check import IacRuntimeCheck
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.kept_files import KeptFiles
    from iltero_schemas.models.iac.applied_identities import AppliedIdentities
    from iltero_schemas.models.iac.drift_check import RuntimeDriftCheck

__all__ = [
    "DRIFT_CHECK_DOES_NOT_MATCH",
    "DRIFT_CHECK_SUPPLIED_BY_THE_PIPELINE",
    "DRIFT_CHECK_WHERE",
    "NO_DRIFT_CHECK_SUPPLIED",
    "check_runtime_drift_check",
    "runtime_drift_check_problems",
    "runtime_drift_check_results",
]

# Where a problem of the drift check is reported.
DRIFT_CHECK_WHERE: Final = "change.drift_check"
# The results the ``check_after_deployment`` property gives a runtime check, by whether it supplied a drift check and
# what the kept files say of it: the pipeline supplied none; its drift check does not agree with the applied identities
# document it is compared with; it does, and only the pipeline says the readings were made.
NO_DRIFT_CHECK_SUPPLIED: Final[tuple[VerificationState, str]] = ("not_assessed", "no_drift_check_supplied")
DRIFT_CHECK_DOES_NOT_MATCH: Final[tuple[VerificationState, str]] = (
    "failed",
    "drift_check_does_not_match_the_applied_identities",
)
DRIFT_CHECK_SUPPLIED_BY_THE_PIPELINE: Final[tuple[VerificationState, str]] = (
    "claimed_by_record",
    "drift_check_supplied_by_the_pipeline",
)


def _unit_entry(car: CAR, body: IacRuntimeCheck) -> AppliedIdentities | None:
    """The entry of the applied identities document the record's unit was served, or None when it was served none."""
    return next((each for each in body.applied_identities if each.unit == car.unit), None)


def check_runtime_drift_check(car: CAR, body: IacRuntimeCheck) -> None:
    """Raise ``ValueError`` unless the drift check of ``body`` (a runtime check's body) holds with the record: it
    names one only when its unit was served an applied identities document; its readings' digests have the form of who
    opened the run; its first reading was made no earlier than the document was recorded, allowing for the runner's
    clock; and its second reading was made no later than the runtime stage observed."""
    check = body.drift_check
    if check is None:
        return
    entry = _unit_entry(car, body)
    if entry is None:
        raise ValueError(
            "a runtime check carries a drift check only when its unit was served an applied identities document, "
            "which the readings are compared with"
        )
    problem = form_problem(drift_check_given_file_digests(check), car.run.opened_by)
    if problem is not None:
        raise ValueError(problem)
    allowance = RUNNER_CLOCK_ALLOWANCE_SECONDS * NANOSECONDS_PER_SECOND
    if nanoseconds_between(check.first_reading_at, entry.bound_at) > allowance:
        raise ValueError(
            "a runtime check's drift check was first read no earlier than its unit's applied identities document was "
            f"recorded, allowing {RUNNER_CLOCK_ALLOWANCE_SECONDS} seconds for the runner's clock"
        )
    if nanoseconds_between(car.stages[Stage.RUNTIME].observed_at, check.second_reading_at) > 0:
        raise ValueError("the runtime stage was observed no earlier than the drift check's second reading")


def _listed_addresses(car: CAR, body: IacRuntimeCheck, files: KeptFiles) -> set[str] | None:
    """The addresses the unit's applied identities document lists, resolved or not, those the server withholds
    included (they are in the unit's state), or None when the files do not give the document: the checks of the
    record's kept documents report that."""
    entry = _unit_entry(car, body)
    if entry is None:
        return None
    document = read_kept_document(
        files.identities, entry.digest, ResourceIdentities, "resource_identities", register_size_of(car, entry.digest)
    )
    if not isinstance(document, ResourceIdentities) or document.unit != entry.unit:
        return None
    return {each.iac.address for each in document.resolved} | {each.address for each in document.unresolved}


def _reconciliation_problems(check: RuntimeDriftCheck, listed: set[str]) -> list[str]:
    """Every way ``check`` does not reconcile with ``listed``, the addresses the unit's applied identities document
    lists."""
    not_read = set(check.addresses_not_in_the_state)
    not_listed = set(check.addresses_not_in_the_applied_identities)
    problems: list[str] = []
    if not not_read <= listed:
        problems.append("names as not in the state only addresses the unit's applied identities document lists")
    if not_listed & listed:
        problems.append(
            "names as not in the applied identities only addresses the unit's applied identities document does not list"
        )
    if check.resources_read != len(listed) - len(not_read & listed) + len(not_listed - listed):
        problems.append(
            "read the resources the unit's applied identities document lists, less those not in the state, plus those "
            "not in the applied identities"
        )
    read = (listed - not_read) | not_listed
    drifted = {each.address for each in [*check.differences, *check.first_reading_only_differences]}
    if not drifted <= read:
        problems.append("names as drifted only resources the readings read")
    return problems


def runtime_drift_check_problems(car: CAR, body: IacRuntimeCheck, files: KeptFiles) -> Problems:
    """Every way the drift check of ``body`` does not agree with the applied identities document of the record's unit
    that ``files`` holds, as (where, what) pairs. Empty when the record names no drift check. A document the files do
    not give is a problem, so a drift check is never taken for agreeing with a document that cannot be read."""
    check = body.drift_check
    if check is None:
        return []
    entry = _unit_entry(car, body)
    refusal = length_refusal(files.identities.get(entry.digest), register_size_of(car, entry.digest)) if entry else None
    if refusal is not None:
        return [(DRIFT_CHECK_WHERE, f"the unit's applied identities document {refusal}")]
    listed = _listed_addresses(car, body, files)
    if listed is None:
        return [(DRIFT_CHECK_WHERE, "the unit's applied identities document is not one the files give")]
    return [(DRIFT_CHECK_WHERE, problem) for problem in _reconciliation_problems(check, listed)]


def runtime_drift_check_results(
    car: CAR, body: IacRuntimeCheck, files: KeptFiles
) -> Mapping[tuple[VerificationState, str], str | None]:
    """The result of the ``check_after_deployment`` property that holds for a runtime check: no drift check supplied
    when ``body`` names none, which never means no drift; failed, with the first problem, when its drift check does not
    agree with the unit's applied identities document; the pipeline's claim otherwise."""
    if body.drift_check is None:
        return MappingProxyType({NO_DRIFT_CHECK_SUPPLIED: None})
    problems = runtime_drift_check_problems(car, body, files)
    if problems:
        return MappingProxyType({DRIFT_CHECK_DOES_NOT_MATCH: first_problem_detail(problems)})
    return MappingProxyType({DRIFT_CHECK_SUPPLIED_BY_THE_PIPELINE: None})
