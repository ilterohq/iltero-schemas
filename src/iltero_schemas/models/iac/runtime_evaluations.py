"""The evaluations of a runtime stage that follow from the unit's applied identities document rather than from a
scanner's result, and how a reader checks them against the files the stage kept.

An assertion of the stage gets, for the unit:

* an evaluation about each resource of the reading that resolves to the unit and that its target selects, when it has
  any: the verdict a scanner's results give it when a kept scanner check mapping decides the assertion, and otherwise
  ``not_evaluated`` with ``evaluator_unavailable``, since no evaluator ran;
* otherwise one evaluation without a subject: ``not_evaluated`` with ``subject_unresolved`` when the unit's document
  names a resource its target selects that its checks could not see (withheld by the server, not named by the reading,
  read before the document was recorded, or listed without a cloud identifier), and ``not_applicable`` with
  ``no_subject_in_scope`` when it names none. A unit with no applied identities document has nothing to match what the
  reading names against, so each of its evaluations is ``not_evaluated`` with ``subject_unresolved``: in a run the tool
  opened, about each resource of a kind the target selects that the reading names, and without a subject when it
  names none.

An assertion about a deployment or the assurance history is never evaluated by a runtime check
(``profiles.evaluated_profile``): ``change_types.common.kept_assertion_applicability`` lists an evaluation of one.

An evaluation the stage lacks is a problem: a stage that holds more than a record may keep is refused by the writer
and has no record.

The evaluations are those of the record's files (``runtime_evaluation_reading``), put back together with what their
check's row and the record say once (``runtime_events``); a problem names an evaluation by its place in the order of
all the files, counted from 0.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING

from pydantic import ValidationError

from iltero_schemas.models.common.assertion import Stage, Target
from iltero_schemas.models.common.coverage import RESOLUTIONS_CUT_SHORT_REASON
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.common.fields import Identity
from iltero_schemas.models.common.kept_assertions import ASSERTION_NOT_GIVEN, kept_target
from iltero_schemas.models.common.subjects import CLOUD_IDENTITY_SCHEMES, subject_key
from iltero_schemas.models.iac.identity_resolution import (
    READ_IDENTITY_SCHEME_OF_PROVIDER,
    ReadIdentity,
    identity_key,
    read_identity_named,
)
from iltero_schemas.models.iac.runtime_evaluation_reading import EVALUATION_PLACE
from iltero_schemas.models.iac.runtime_resolutions import (
    NOTHING_SELECTED,
    SUBJECT_UNRESOLVED,
    KeptApplied,
    TypedResolution,
    kept_applied,
    named_of_a_selected_type,
    selected_resolutions,
    typed_resolutions,
)
from iltero_schemas.models.iac.scanner_evidence_reading import Problems
from iltero_schemas.models.iac.tool_names import ADDRESS_SCHEMES, IacTool
from iltero_schemas.models.iac.unread_resources import (
    UnreadEntry,
    selected_by,
    unread_entries,
)

if TYPE_CHECKING:
    from iltero_schemas.change_types.iac.runtime_check import IacRuntimeCheck
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.kept_files import KeptFiles
    from iltero_schemas.models.iac.scanner_reports.prowler_reading import ProwlerReading

WHERE = "stages.runtime.scanners"
# Where the problems of a stage whose reading is empty are: it keeps no scanners block, only its evaluations.
EMPTY_READING_WHERE = "change.evaluations"
# The status and reason of an evaluation about a resource no kept scanner check mapping decides: no evaluator ran.
EVALUATOR_UNAVAILABLE = ("not_evaluated", "evaluator_unavailable")


@dataclass(frozen=True)
class Expected:
    """What an evaluation of one resource, or without a subject, must say: the statuses and reasons it may give, the
    first being the one it is placed by, and the key of its subject (none for one without a subject)."""

    statuses: tuple[tuple[str, str], ...]
    key: str | None


def cloud_value(event: AssuranceEvent) -> str | None:
    """The cloud identity an evaluation is about, or None for one without a subject."""
    cloud = [identity.value for identity in event.subject.identities if identity.scheme in CLOUD_IDENTITY_SCHEMES]
    return cloud[0] if event.subject.key is not None and len(cloud) == 1 else None


def tracked_key(tool: IacTool, unit: str, address: str, identity: ReadIdentity) -> str:
    """The key of the subject of a resource of the unit that resolves from ``identity`` at ``address``."""
    local = Identity(scheme=ADDRESS_SCHEMES[tool], value=address, scope={"unit": unit})
    return subject_key("resource", [local, Identity(scheme=identity.scheme, value=identity.value, scope=None)])


def evaluations_by_assertion(
    events: Sequence[AssuranceEvent],
) -> dict[tuple[str, str, str], list[tuple[int, AssuranceEvent]]]:
    """The evaluations of the runtime stage, each with its place in the order of the files, by the assertion each cites
    (its id, version and digest)."""
    by_assertion: dict[tuple[str, str, str], list[tuple[int, AssuranceEvent]]] = {}
    for index, event in enumerate(events):
        cite = (event.assertion.id, event.assertion.version, event.assertion.digest)
        by_assertion.setdefault(cite, []).append((index, event))
    return by_assertion


def where_of(car: CAR) -> str:
    """Where the problems of the stage's evaluations are: its scanners block, or its events when it keeps none."""
    return WHERE if car.stages[Stage.RUNTIME].scanners is not None else EMPTY_READING_WHERE


def listed_evaluation_problems(
    assertion_id: str,
    events: Sequence[tuple[int, AssuranceEvent]],
    expected: Mapping[str | None, Expected],
    where: str,
    one_for: str,
    checked: set[int],
) -> Problems:
    """What differs between an assertion's evaluations and ``expected``, by the cloud identity each is about (none for
    an evaluation without a subject). The problem of the evaluations as a whole is at ``where``; it says the stage
    "does not list exactly one evaluation of" the assertion, then ``one_for``."""
    not_one_each = (where, f"does not list exactly one evaluation of {assertion_id}{one_for}")
    problems: Problems = []
    found: dict[str | None, tuple[int, AssuranceEvent]] = {}
    extra = False
    for index, event in events:
        checked.add(index)
        about = cloud_value(event)
        if about in found or about not in expected:
            extra = True
        else:
            found[about] = (index, event)
    for about, wanted in expected.items():
        if about not in found:
            extra = True
            continue
        index, event = found[about]
        if (event.evaluation.status, event.evaluation.status_reason) not in wanted.statuses:
            says = " or ".join(f"{status} with the reason {reason}" for status, reason in wanted.statuses)
            problems.append((f"{EVALUATION_PLACE}.{index}.evaluation", f"should be {says}"))
    if extra:
        problems.append(not_one_each)
    return problems


def reading_names(reading: ProwlerReading) -> set[tuple[str, str, str]] | None:
    """The identities the reading names, by key, or None when one is no identifier of its provider."""
    try:
        return {identity_key(read_identity_named(reading.covers.provider, arn)) for arn in reading.resource_arns}
    except ValidationError:
        return None


def unit_unread(
    car: CAR, change: IacRuntimeCheck, applied: KeptApplied | None, named: set[tuple[str, str, str]] | None
) -> Sequence[UnreadEntry] | None:
    """What the unit's applied identities document leaves unseen by the stage's checks (``unread_entries``), given the
    identities ``named`` the reading names, one entry for each tool, provider and resource type, since an assertion
    selects by type alone; None when the files do not say: a run the tool opened has none, a document
    is not given (``applied`` is None), or the stage lists only some of its resolutions, so what the reading did not
    name is unknown."""
    cut_short = car.stages[Stage.RUNTIME].coverage.truncated
    unit_document = (
        None
        if applied is None or named is None
        else next((d for d in applied.documents if d.entry.unit == car.unit), None)
    )
    if (
        applied is None
        or named is None
        or unit_document is None
        or (cut_short.value and cut_short.reason == RESOLUTIONS_CUT_SHORT_REASON)
    ):
        return None
    kinds = {
        (entry.tool, entry.provider, entry.resource_type): entry
        for entry in unread_entries(unit_document, applied.index, named, change.read_at)
    }
    return list(kinds.values())


def problems_without_a_subject(
    car: CAR,
    change: IacRuntimeCheck,
    target: Target,
    reading: ProwlerReading | None,
    events: Sequence[tuple[int, AssuranceEvent]],
    unread: Sequence[UnreadEntry] | None,
    checked: set[int],
) -> Problems:
    """The evaluations of an assertion whose ``target`` selects no resource of the unit that the reading names and
    resolves to it (see the module docstring). ``unread`` is what the unit's document leaves unseen, or None when the
    files do not say, so either form of the evaluation without a subject is accepted."""
    assertion_id = events[0][1].assertion.id
    if all(entry.unit != car.unit for entry in change.applied_identities):
        names = named_of_a_selected_type(target, reading) if reading and car.run.opened_by == "local" else []
        if reading and names:
            scheme = READ_IDENTITY_SCHEME_OF_PROVIDER[reading.covers.provider]
            of_names: dict[str | None, Expected] = {
                name: Expected(
                    (SUBJECT_UNRESOLVED,), subject_key("resource", [Identity(scheme=scheme, value=name, scope=None)])
                )
                for name in names
            }
            return listed_evaluation_problems(
                assertion_id,
                events,
                of_names,
                where_of(car),
                " for each resource of its kind the reading names",
                checked,
            )
        allowed: tuple[tuple[str, str], ...] = (SUBJECT_UNRESOLVED,)
    elif unread is None:
        allowed = (SUBJECT_UNRESOLVED, NOTHING_SELECTED)
    else:
        selected = any(selected_by(entry, [target]) for entry in unread)
        allowed = (SUBJECT_UNRESOLVED if selected else NOTHING_SELECTED,)
    return listed_evaluation_problems(
        assertion_id, events, {None: Expected(allowed, None)}, where_of(car), ", without a subject", checked
    )


def undecided_problems(
    car: CAR,
    change: IacRuntimeCheck,
    reading: ProwlerReading | None,
    events: Sequence[tuple[int, AssuranceEvent]],
    files: KeptFiles,
    unread: Sequence[UnreadEntry] | None,
    typed: Sequence[TypedResolution],
    checked: set[int],
) -> Problems:
    """The evaluations of an assertion no kept scanner check mapping decides at the runtime stage, whatever evaluator
    they name: about each resource of the unit its target selects, not evaluated for want of an evaluator, and when
    it selects none, as ``problems_without_a_subject`` says."""
    target = kept_target(events[0][1], files)
    if target is None:
        checked.update(index for index, _ in events)
        return [(f"{EVALUATION_PLACE}.{index}.assertion", ASSERTION_NOT_GIVEN) for index, _ in events]
    subjects = selected_resolutions(target, typed)
    if not subjects:
        return problems_without_a_subject(car, change, target, reading, events, unread, checked)
    expected: dict[str | None, Expected] = {
        each.identity.value: Expected(
            (EVALUATOR_UNAVAILABLE,),
            tracked_key(each.resolution.tool, car.unit, each.resolution.address, each.identity),
        )
        for each in subjects
    }
    problems = listed_evaluation_problems(
        events[0][1].assertion.id,
        events,
        expected,
        where_of(car),
        " for each resource of the unit its target selects",
        checked,
    )
    problems += [
        (
            f"{EVALUATION_PLACE}.{index}.provenance.evaluator",
            "names an evaluator, although no scanner check mapping decides the assertion",
        )
        for index, event in events
        if event.provenance.evaluator is not None
    ]
    return problems


def empty_reading_problems(
    car: CAR, change: IacRuntimeCheck, files: KeptFiles, events: Sequence[AssuranceEvent]
) -> Problems:
    """The evaluations of a stage whose reading is empty, checked against the unit's document alone: the stage keeps
    no report and no mapping, so every assertion is one no mapping decides, and none selects a resource the reading
    names."""
    unread = unit_unread(car, change, kept_applied(change, files), set())
    typed = typed_resolutions(change.resolutions)
    problems: Problems = []
    for of_assertion in evaluations_by_assertion(events).values():
        problems += undecided_problems(car, change, None, of_assertion, files, unread, typed, set())
    return problems
