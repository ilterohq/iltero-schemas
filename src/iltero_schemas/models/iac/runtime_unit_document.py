"""What a runtime check's record alone says of its unit's applied identities document: whether the unit was served one,
whether it is the latest, and what the stage's evaluations and gaps then have to say.

A unit that was served no document (always so in a run the tool opened) has nothing to match what the reading names
against: every evaluation of the stage is not evaluated for want of a resolved subject, and a run the server opened
lists the gap ``no_applied_identities_for_the_unit``. A document older than the latest apply of the unit leaves out the
resources that apply added: the stage lists the gap ``applied_identities_older_than_the_latest_apply``. An evaluation
without a subject that could not be made for want of a resolved subject needs a reason in the record: a resource of a
selected type its checks could not see, or a list cut short.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.coverage_gaps import (
    APPLIED_IDENTITIES_OLDER_THAN_THE_LATEST_APPLY,
    NO_APPLIED_IDENTITIES_FOR_THE_UNIT,
    SELECTED_TYPE_GAP_KINDS,
    WITHHELD_BY_THE_SERVER_OF_A_SELECTED_TYPE,
    UnitDocumentGap,
    count_of,
)
from iltero_schemas.models.iac.runtime_resolutions import SUBJECT_UNRESOLVED

if TYPE_CHECKING:
    from iltero_schemas.change_types.iac.runtime_check import IacRuntimeCheck
    from iltero_schemas.models.common.car import CAR


def unit_document_problem(car: CAR, body: IacRuntimeCheck) -> str | None:
    """Why the record's gaps and evaluations do not agree with whether its unit was served an applied identities
    document, and whether that document is the latest, or None."""
    stage = car.stages[Stage.RUNTIME]
    gaps = stage.coverage.gaps
    entry = next((each for each in body.applied_identities if each.unit == car.unit), None)
    listed = {gap.kind for gap in gaps if isinstance(gap, UnitDocumentGap)}
    tracked = car.run.opened_by == "server"
    if (NO_APPLIED_IDENTITIES_FOR_THE_UNIT in listed) != (tracked and entry is None):
        return (
            f"a runtime check lists the gap {NO_APPLIED_IDENTITIES_FOR_THE_UNIT} exactly when it is of a run the "
            "server opened and its unit was served no applied identities document"
        )
    later_apply = entry is not None and entry.later_apply_without_a_document is not None
    if (APPLIED_IDENTITIES_OLDER_THAN_THE_LATEST_APPLY in listed) != later_apply:
        return (
            f"a runtime check lists the gap {APPLIED_IDENTITIES_OLDER_THAN_THE_LATEST_APPLY} exactly when its "
            "unit's applied identities entry names a later apply whose document the server did not accept"
        )
    withheld = count_of(gaps, WITHHELD_BY_THE_SERVER_OF_A_SELECTED_TYPE)
    if withheld > (0 if entry is None else len(entry.withheld_addresses)):
        return (
            "a runtime check lists no more resources withheld by the server than the addresses its unit's applied "
            "identities entry names"
        )
    runtime = [event for event in car.events if event.evaluation.stage is Stage.RUNTIME]
    if entry is None:
        if any((event.evaluation.status, event.evaluation.status_reason) != SUBJECT_UNRESOLVED for event in runtime):
            return (
                "a runtime check whose unit was served no applied identities document evaluates no resource: each of "
                "its evaluations is not evaluated for want of a resolved subject"
            )
    elif not (count_of(gaps, *SELECTED_TYPE_GAP_KINDS) or stage.coverage.truncated.value) and any(
        event.subject.key is None and event.evaluation.status_reason == SUBJECT_UNRESOLVED[1] for event in runtime
    ):
        return (
            "a runtime check lists an evaluation without a subject that was not evaluated for want of a resolved "
            "subject only when its stage lists a resource of a selected type its checks could not see, or was cut short"
        )
    return None
