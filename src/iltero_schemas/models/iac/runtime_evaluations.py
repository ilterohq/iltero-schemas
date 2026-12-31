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
  opened, about each resource in a category the target selects that the reading names, and without a subject when it
  names none.

An assertion about a deployment or the assurance history is never evaluated by a runtime check
(``profiles.evaluated_profile``): ``change_types.common.kept_assertion_applicability`` lists an evaluation of one.

An evaluation the stage lacks is a problem: a stage that holds more than a record may keep is refused by the writer
and has no record.

The evaluations are those of the record's files (``runtime_evaluation_reading``), put back together with what their
check's row and the record say once (``runtime_events``) and given one at a time; a check of one assertion's evaluations
(``AssertionCheck``) keeps what it needs of each, never the evaluation. The files give an assertion's evaluations
together, so one assertion's checks are held at a time (``OneAssertionAtATime``) and only the problems they find are
kept when the next assertion begins. A problem names an evaluation by its place in the order of all the files,
counted from 0.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol

from pydantic import ValidationError

from iltero_schemas.categories.common.shipped import categories_of_digest
from iltero_schemas.models.common.assertion import Stage, Target
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.common.kept_assertions import ASSERTION_NOT_GIVEN, kept_target
from iltero_schemas.models.common.subjects import CLOUD_IDENTITY_SCHEMES
from iltero_schemas.models.iac.identity_resolution import (
    identity_key,
    read_identity_named,
)
from iltero_schemas.models.iac.runtime_evaluation_reading import EVALUATION_PLACE
from iltero_schemas.models.iac.runtime_resolutions import (
    NOTHING_SELECTED,
    SUBJECT_UNRESOLVED,
    KeptApplied,
    named_of_a_selected_type,
)
from iltero_schemas.models.iac.scanner_evidence_reading import Problems
from iltero_schemas.models.iac.unread_resources import (
    UnreadEntry,
    selected_by,
    unread_entries,
)

if TYPE_CHECKING:
    from iltero_schemas.change_types.iac.runtime_check import IacRuntimeCheck
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.kept_files import KeptFiles
    from iltero_schemas.models.iac.resolved_resources import ResolvedResources
    from iltero_schemas.models.iac.scanner_reports.deployed_resources_reading import DeployedResourcesReading

__all__ = [
    "AssertionCheck",
    "AssertionDocumentNotGiven",
    "AssertionReference",
    "EMPTY_READING_WHERE",
    "EVALUATOR_UNAVAILABLE",
    "EmptyReadingEvaluationsCheck",
    "FinishedProblems",
    "ListedEvaluationsCheck",
    "OneAssertionAtATime",
    "Statuses",
    "UndecidedAssertionCheck",
    "WHERE",
    "assertion_reference_of",
    "check_undecided",
    "check_without_a_subject",
    "cloud_value",
    "reading_names",
    "unit_unread",
]

WHERE = "stages.runtime.scanners"
# Where the problems of a stage whose reading is empty are: it keeps no scanners block, only its evaluations.
EMPTY_READING_WHERE = "change.evaluations"
# The status and reason of an evaluation about a resource no kept scanner check mapping decides: no evaluator ran.
EVALUATOR_UNAVAILABLE = ("not_evaluated", "evaluator_unavailable")


Statuses = tuple[tuple[str, str], ...]


class AssertionCheck(Protocol):
    """A check of the evaluations of one assertion against what the kept files say they must be, given the evaluations
    one at a time in the order of the files."""

    def see(self, index: int, event: AssuranceEvent) -> bool:
        """Take the evaluation at place ``index`` into account; True when the check examined it, so it is not left for
        the problem of an evaluation no check examined."""
        ...

    def problems(self, *, all_seen: bool) -> Problems:
        """What differs, once the evaluations have been seen. ``all_seen`` is False when some evaluations were not
        given, so only what the ones seen prove is listed, not what the lack of an evaluation would."""
        ...


AssertionReference = tuple[str, str, str]


def assertion_reference_of(event: AssuranceEvent) -> AssertionReference:
    """What names the assertion an evaluation is of: its id, version and digest."""
    return (event.assertion.id, event.assertion.version, event.assertion.digest)


@dataclass(frozen=True)
class FinishedProblems:
    """What one check lists once its assertion's evaluations have all been seen: ``if_all_seen`` when every evaluation
    of the files was given, ``if_some_not_seen`` when some were not."""

    if_all_seen: Problems
    if_some_not_seen: Problems

    def problems_if(self, *, all_seen: bool) -> Problems:
        """What the check lists, as ``AssertionCheck.problems`` gives it for ``all_seen``."""
        return self.if_all_seen if all_seen else self.if_some_not_seen


class OneAssertionAtATime:
    """Holds the checks of the assertion whose evaluations are being given, one assertion at a time, because the files
    put an assertion's evaluations together. When the evaluations of another assertion begin, and at the end, the
    checks of the one before are asked what they list and let go of: only their problems are kept. ``checks_of`` gives
    the checks of the assertion an evaluation is of. The files' own check (``numbered_files.check_sequence``) refuses
    files whose evaluations are not in order, a file not given between two files read included, and a refused reading
    uses none of these problems; an assertion that nevertheless comes again after another was finished has what it
    lists added to what it listed before."""

    def __init__(self, checks_of: Callable[[AssuranceEvent], list[AssertionCheck]]) -> None:
        self._checks_of = checks_of
        self._current: AssertionReference | None = None
        self._checks: list[AssertionCheck] = []
        self._finished: dict[AssertionReference, list[FinishedProblems]] = {}

    def see(self, index: int, event: AssuranceEvent) -> bool:
        """Give the evaluation at place ``index`` to the checks of its assertion; True when one examined it. Every check
        sees the evaluation, so none is left out by another's answer."""
        reference = assertion_reference_of(event)
        if reference != self._current:
            self._let_go()
            self._current = reference
            self._checks = self._checks_of(event)
        return any([check.see(index, event) for check in self._checks])

    def finished(self) -> Mapping[AssertionReference, list[FinishedProblems]]:
        """The problems of the checks of each assertion seen, by assertion in the order they were first seen, and for
        each in the order of its checks. Call once the last evaluation has been given."""
        self._let_go()
        return self._finished

    def _let_go(self) -> None:
        if self._current is None:
            return
        done = [
            FinishedProblems(check.problems(all_seen=True), check.problems(all_seen=False)) for check in self._checks
        ]
        before = self._finished.get(self._current)
        if before is not None:
            done = [
                FinishedProblems(
                    first.if_all_seen + second.if_all_seen, first.if_some_not_seen + second.if_some_not_seen
                )
                for first, second in zip(before, done, strict=True)
            ]
        self._finished[self._current] = done
        self._current = None
        self._checks = []


def cloud_value(event: AssuranceEvent) -> str | None:
    """The cloud identity an evaluation is about, or None for one without a subject."""
    cloud = [identity.value for identity in event.subject.identities if identity.scheme in CLOUD_IDENTITY_SCHEMES]
    return cloud[0] if event.subject.key is not None and len(cloud) == 1 else None


def _where_of(car: CAR) -> str:
    """Where the problems of the stage's evaluations are: its scanners block, or its events when it keeps none."""
    return WHERE if car.stages[Stage.RUNTIME].scanners is not None else EMPTY_READING_WHERE


class ListedEvaluationsCheck:
    """What differs between an assertion's evaluations and ``expected``, the statuses and reasons each may give by the
    cloud identity it is about (none for an evaluation without a subject). The problem of the evaluations as a whole is
    at ``where``; it says the stage "does not list exactly one evaluation of" the assertion, then ``one_for``. It
    keeps which identities it met and the problem of each that is not what it should be, never an evaluation."""

    def __init__(self, assertion_id: str, expected: Mapping[str | None, Statuses], where: str, one_for: str) -> None:
        self._not_one_each = (where, f"does not list exactly one evaluation of {assertion_id}{one_for}")
        self._expected = expected
        self._found: set[str | None] = set()
        self._wrong: dict[str | None, tuple[str, str]] = {}
        self._extra = False

    def see(self, index: int, event: AssuranceEvent) -> bool:
        about = cloud_value(event)
        if about in self._found or about not in self._expected:
            self._extra = True
            return True
        self._found.add(about)
        wanted = self._expected[about]
        if (event.evaluation.status, event.evaluation.status_reason) not in wanted:
            says = " or ".join(f"{status} with the reason {reason}" for status, reason in wanted)
            self._wrong[about] = (f"{EVALUATION_PLACE}.{index}.evaluation", f"should be {says}")
        return True

    def problems(self, *, all_seen: bool) -> Problems:
        problems = [self._wrong[about] for about in self._expected if about in self._wrong]
        if self._extra or (all_seen and any(about not in self._found for about in self._expected)):
            problems.append(self._not_one_each)
        return problems


class AssertionDocumentNotGiven:
    """The check of an assertion whose document is not given: each of its evaluations is listed. ``examines`` says
    whether that counts as the check having examined the evaluation."""

    def __init__(self, *, examines: bool) -> None:
        self._examines = examines
        self._indexes: list[int] = []

    def see(self, index: int, event: AssuranceEvent) -> bool:
        self._indexes.append(index)
        return self._examines

    def problems(self, *, all_seen: bool) -> Problems:
        return [(f"{EVALUATION_PLACE}.{index}.assertion", ASSERTION_NOT_GIVEN) for index in self._indexes]


def reading_names(reading: DeployedResourcesReading) -> set[tuple[str, str, str]] | None:
    """The identities the reading names, by key, or None when one is no identifier of its provider."""
    try:
        provider = reading.covers.provider
        return {identity_key(read_identity_named(provider, name)) for name in reading.resource_identifiers}
    except ValidationError:
        return None


def unit_unread(
    car: CAR, change: IacRuntimeCheck, applied: KeptApplied | None, named: set[tuple[str, str, str]] | None
) -> Sequence[UnreadEntry] | None:
    """What the unit's applied identities document leaves unseen by the stage's checks (``unread_entries``), given the
    identities ``named`` the reading names, one entry for each tool, provider and resource type, since an assertion
    selects by type alone; None when the files do not say: a run the tool opened has none, a document
    is not given (``applied`` is None)."""
    unit_document = None if applied is None or named is None else applied.unit_document
    if applied is None or named is None or unit_document is None:
        return None
    kinds = {
        (entry.tool, entry.provider, entry.resource_type): entry
        for entry in unread_entries(unit_document, applied.index, named, change.read_at)
    }
    return list(kinds.values())


def check_without_a_subject(
    car: CAR,
    change: IacRuntimeCheck,
    target: Target,
    reading: DeployedResourcesReading | None,
    assertion_id: str,
    unread: Sequence[UnreadEntry] | None,
) -> ListedEvaluationsCheck:
    """The check of the evaluations of an assertion whose ``target`` selects no resource of the unit that the reading
    names and resolves to it (see the module docstring). ``unread`` is what the unit's document leaves unseen, or None
    when the files do not say, so either form of the evaluation without a subject is accepted."""
    if all(entry.unit != car.unit for entry in change.applied_identities):
        table = categories_of_digest(change.resource_categories_digest)
        names = named_of_a_selected_type(target, reading, table) if reading and car.run.opened_by == "local" else []
        if reading and names:
            of_names: dict[str | None, Statuses] = {name: (SUBJECT_UNRESOLVED,) for name in names}
            return ListedEvaluationsCheck(
                assertion_id, of_names, _where_of(car), " for each resource in its category the reading names"
            )
        allowed: Statuses = (SUBJECT_UNRESOLVED,)
    elif unread is None:
        allowed = (SUBJECT_UNRESOLVED, NOTHING_SELECTED)
    else:
        selected = any(selected_by(entry, [target]) for entry in unread)
        allowed = (SUBJECT_UNRESOLVED if selected else NOTHING_SELECTED,)
    return ListedEvaluationsCheck(assertion_id, {None: allowed}, _where_of(car), ", without a subject")


class UndecidedAssertionCheck:
    """The check of an assertion no kept scanner check mapping decides, whose target selects resources of the unit: its
    evaluations are listed (``listed``), and none names an evaluator."""

    def __init__(self, listed: ListedEvaluationsCheck) -> None:
        self._listed = listed
        self._named_an_evaluator: list[int] = []

    def see(self, index: int, event: AssuranceEvent) -> bool:
        if event.provenance.evaluator is not None:
            self._named_an_evaluator.append(index)
        return self._listed.see(index, event)

    def problems(self, *, all_seen: bool) -> Problems:
        return [
            *self._listed.problems(all_seen=all_seen),
            *(
                (
                    f"{EVALUATION_PLACE}.{index}.provenance.evaluator",
                    "names an evaluator, although no scanner check mapping decides the assertion",
                )
                for index in self._named_an_evaluator
            ),
        ]


class _EvaluatorUnavailableForSelected(Mapping[str | None, Statuses]):
    """What ``ListedEvaluationsCheck`` expects of the evaluations of an assertion whose target selects some of the
    resolved resources: each is ``not_evaluated`` with ``evaluator_unavailable``, listed by cloud identity in the order
    of the files. It holds the groups the target selects (``ResolvedResources``), never a copy of the resources."""

    def __init__(self, resources: ResolvedResources, groups: Sequence[int]) -> None:
        self._resources = resources
        self._groups = groups
        self._selected = frozenset(groups)

    def _place_of(self, about: str | None) -> int | None:
        places = [
            place
            for scheme in CLOUD_IDENTITY_SCHEMES
            if about is not None and (place := self._resources.place_of(scheme, about)) is not None
        ]
        selected = [place for place in places if self._resources.group_at(place) in self._selected]
        return min(selected, default=None)

    def __contains__(self, about: object) -> bool:
        return isinstance(about, str) and self._place_of(about) is not None

    def __getitem__(self, about: str | None) -> Statuses:
        if self._place_of(about) is None:
            raise KeyError(about)
        return (EVALUATOR_UNAVAILABLE,)

    def __iter__(self) -> Iterator[str | None]:
        return (self._resources.resolution_at(place).identity.value for place in self._resources.in_order(self._groups))

    def __len__(self) -> int:
        return self._resources.count_selected(self._groups)


def check_undecided(
    car: CAR,
    change: IacRuntimeCheck,
    reading: DeployedResourcesReading | None,
    first: AssuranceEvent,
    files: KeptFiles,
    unread: Sequence[UnreadEntry] | None,
    resources: ResolvedResources,
) -> AssertionCheck:
    """The check of the evaluations of the assertion ``first`` is an evaluation of, when no kept scanner check mapping
    decides it at the runtime stage, whatever evaluator they name: about each resource of the unit its target selects,
    not evaluated for want of an evaluator, and when it selects none, as ``check_without_a_subject`` says."""
    target = kept_target(first, files)
    if target is None:
        return AssertionDocumentNotGiven(examines=True)
    groups = resources.selected_groups(target)
    if not resources.count_selected(groups):
        return check_without_a_subject(car, change, target, reading, first.assertion.id, unread)
    listed = ListedEvaluationsCheck(
        first.assertion.id,
        _EvaluatorUnavailableForSelected(resources, groups),
        _where_of(car),
        " for each resource of the unit its target selects",
    )
    return UndecidedAssertionCheck(listed)


class EmptyReadingEvaluationsCheck:
    """The check of the evaluations of a stage whose reading is empty, against the unit's document alone: the stage
    keeps no report and no mapping, so every assertion is one no mapping decides, and none selects a resource the
    reading names. ``applied`` is the unit's applied identities documents, already read, and ``resources`` the
    record's resolutions. Evaluations are given to ``see`` one at a time."""

    def __init__(
        self,
        car: CAR,
        change: IacRuntimeCheck,
        files: KeptFiles,
        applied: KeptApplied | None,
        resources: ResolvedResources,
    ) -> None:
        unread = unit_unread(car, change, applied, set())
        self._by_assertion = OneAssertionAtATime(
            lambda event: [check_undecided(car, change, None, event, files, unread, resources)]
        )

    def see(self, index: int, event: AssuranceEvent) -> None:
        """Take the evaluation at place ``index`` into account."""
        self._by_assertion.see(index, event)

    def problems(self, *, all_seen: bool) -> Problems:
        """What differs, once the evaluations have been seen (see ``AssertionCheck.problems``)."""
        return [
            problem
            for checks in self._by_assertion.finished().values()
            for problem in checks[0].problems_if(all_seen=all_seen)
        ]
