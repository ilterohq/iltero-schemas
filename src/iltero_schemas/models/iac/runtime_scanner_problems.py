"""The reader's check that a runtime check's record follows from the report of the deployed resources it kept.

A runtime stage keeps the one report the pipeline supplied, as the stage kept it (the reading), the observations read
from it and the scanner check mappings it applied. ``runtime_scanner_problems`` reads those files and checks that:

* the mapped checks are the ones the kept mappings name for the report's scanner at the runtime stage, and the kept
  report holds exactly what the contract keeps of a report read against them;
* the observations are the ones that report gives;
* the record's time and the accounts and regions it says the reading covered are the ones the report gives;
* the resources the record lists, and those the unresolved resources document lists, are the ones the report names;
* each assertion a mapping decides is evaluated once for each resource of the unit its target selects, with the verdict
  the observations give it (``models.iac.scanner_verdicts.deployed_resource_verdict_of``); every other assertion, and
  an assertion that selects none, is evaluated as ``models.iac.runtime_evaluations`` says, whatever evaluator the
  record names.

A run the tool opened resolves no resource to a unit, so it decides no assertion about a resource. Each resource the
reading names in a category a required assertion selects is then listed not evaluated for want of a subject
(``subject_unresolved``), about its cloud identity alone, and the stage is incomplete, rather than the assertion
applying to nothing.

A runtime stage whose reading is empty keeps no report, so there is nothing for these checks to follow from: its
evaluations are checked against the unit's applied identities document alone
(``runtime_evaluations.EmptyReadingEvaluationsCheck``), and a stage with no report and a reading that is not empty is
listed, whatever the evaluation files give.

The check is given the documents and the resolutions already read (``scanner_problems_of``), so a reader that also
checks the resolutions reads each file once (``runtime_file_checks``); ``runtime_scanner_problems`` reads them itself.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

from pydantic import ValidationError

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.common.kept_assertions import kept_assertion
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.models.common.subjects import CLOUD_IDENTITY_SCHEMES
from iltero_schemas.models.iac.identity_resolution import read_identity_named
from iltero_schemas.models.iac.runtime_evaluation_reading import (
    EVALUATION_PLACE,
    BothObservers,
    EvaluationObserver,
    IgnoreEvaluations,
    check_evaluations,
)
from iltero_schemas.models.iac.runtime_evaluations import (
    WHERE,
    AssertionCheck,
    AssertionDocumentNotGiven,
    EmptyReadingEvaluationsCheck,
    OneAssertionAtATime,
    assertion_reference_of,
    check_undecided,
    check_without_a_subject,
    reading_names,
    unit_unread,
)
from iltero_schemas.models.iac.runtime_resolution_reading import (
    ResolutionsRead,
    read_resolution_files,
    reading_names_problems,
)
from iltero_schemas.models.iac.runtime_resolutions import (
    KeptApplied,
    KeptDocuments,
    RuntimeResolution,
    read_kept_documents,
)
from iltero_schemas.models.iac.scanner_check_mapping import (
    AssertionMapping,
    ScannerCheckMapping,
    ScannerChecks,
    checks_to_run,
)
from iltero_schemas.models.iac.scanner_evaluator import ScannerEvaluator
from iltero_schemas.models.iac.scanner_evidence_reading import (
    Problems,
    kept_mappings,
    scanner_checks_by_digest,
    subject_problem,
)
from iltero_schemas.models.iac.scanner_observations import ScannerObservations
from iltero_schemas.models.iac.scanner_report_evidence import runtime_observations_problem
from iltero_schemas.models.iac.scanner_reports.deployed_resources_reading import DeployedResourcesReading
from iltero_schemas.models.iac.scanner_reports.readers import TOOL_READINGS
from iltero_schemas.models.iac.scanner_verdicts import deployed_resource_verdict_of
from iltero_schemas.models.iac.unread_resources import UnreadEntry
from iltero_schemas.models.iac.unresolved_resources import EMPTY_READING_DIGEST, UnresolvedResources

if TYPE_CHECKING:
    from iltero_schemas.change_types.iac.runtime_check import IacRuntimeCheck
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.iac.resolved_resources import ResolvedResources
    from iltero_schemas.models.iac.stage_scanners import ScannerReport, Scanners

__all__ = [
    "ScannerEvaluationsCheck",
    "ScannerProblems",
    "reading_resource_problems",
    "runtime_scanner_problems",
    "scanner_problems_of",
]


def _reading_problems(change: IacRuntimeCheck, reading: DeployedResourcesReading) -> Problems:
    """How the time and the accounts and regions the record names differ from what its kept report gives."""
    problems: Problems = []
    if change.read_at != reading.read_at:
        problems.append(("change.read_at", "is not the time the kept report names for its findings"))
    covered = reading.covers
    expected = [covered.model_dump(mode="json")] if covered.accounts or covered.regions else []
    if [entry.model_dump(mode="json") for entry in change.reading_covers] != expected:
        problems.append(
            ("change.reading_covers", "is not the accounts and regions the findings of the kept report name")
        )
    return problems


@dataclass(frozen=True)
class _SharedFacts:
    """What the checks of a stage's evaluations share: the record, what its kept files say of the scanner's report
    (the mapped checks and the observations), and what the unit's applied identities documents leave unseen."""

    car: CAR
    change: IacRuntimeCheck
    reading: DeployedResourcesReading
    files: KeptFiles
    by_digest: Mapping[str, tuple[AssertionMapping, ScannerChecks]]
    observed: ScannerObservations
    unread: Sequence[UnreadEntry] | None
    resources: ResolvedResources


class _MapsAnAssertionAtAnotherStage:
    """The check of an assertion a mapping decides at a stage the assertion is not evaluated at."""

    def see(self, index: int, event: AssuranceEvent) -> bool:
        return False

    def problems(self, *, all_seen: bool) -> Problems:
        return [(WHERE, "maps an assertion at a stage it is not evaluated at")]


class _ResourceVerdictsCheck:
    """The check of the evaluations of an assertion a runtime entry decides, whose target selects the resources of
    ``groups`` (``ResolvedResources``): one for each resource, the one the observations give it. It keeps the places of
    the resources whose evaluation was met and how each differs from its verdict, never the evaluation, and never a copy
    of the selected resources."""

    def __init__(
        self, shared: _SharedFacts, entry: AssertionMapping, checks: ScannerChecks, groups: Sequence[int]
    ) -> None:
        self._shared = shared
        self._entry = entry
        self._checks = checks
        self._groups = groups
        self._selected = frozenset(groups)
        self._verdict_of = deployed_resource_verdict_of(checks, shared.observed)
        self._met: set[int] = set()
        self._issues: dict[int, tuple[str, str]] = {}
        self._first_without_a_subject: int | None = None

    def see(self, index: int, event: AssuranceEvent) -> bool:
        if event.subject.key is None:
            if self._first_without_a_subject is None:
                self._first_without_a_subject = index
            return False
        scanner = event.provenance.evaluator
        cloud = [identity for identity in event.subject.identities if identity.scheme in CLOUD_IDENTITY_SCHEMES]
        if not isinstance(scanner, ScannerEvaluator) or len(cloud) != 1:
            return False
        resources = self._shared.resources
        place = resources.place_of(cloud[0].scheme, cloud[0].value)
        if place is None or resources.group_at(place) not in self._selected:
            return False
        issue = subject_problem(
            self._shared.by_digest,
            self._entry,
            self._checks,
            (index, event, scanner),
            self._verdict_of(resources.resolution_at(place).identity),
            EVALUATION_PLACE,
        )
        self._met.add(place)
        if issue is None:
            self._issues.pop(place, None)
        else:
            self._issues[place] = issue
        return True

    def problems(self, *, all_seen: bool) -> Problems:
        problems: Problems = []
        if self._first_without_a_subject is not None:
            problems.append(
                (
                    f"{EVALUATION_PLACE}.{self._first_without_a_subject}.subject",
                    "names no resource although the target selects some",
                )
            )
        # An evaluation not given may be the one a resource's is. The one problem of the evaluations the record lacks
        # goes where the first resource without its evaluation is; finding it walks the resources in the order of the
        # files no further than the ones met and one more.
        first_missing = (
            next((place for place in self._shared.resources.in_order(self._groups) if place not in self._met), None)
            if all_seen
            else None
        )
        for place in sorted(self._issues):
            if first_missing is not None and place > first_missing:
                problems.append(
                    (WHERE, f"keeps a {self._checks.tool} report that gives an evaluation the record lacks")
                )
                first_missing = None
            problems.append(self._issues[place])
        if first_missing is not None:
            problems.append((WHERE, f"keeps a {self._checks.tool} report that gives an evaluation the record lacks"))
        return problems


def _check_decided(
    shared: _SharedFacts, entry: AssertionMapping, checks: ScannerChecks, first: AssuranceEvent
) -> AssertionCheck:
    """The check of the evaluations of the assertion ``first`` is an evaluation of, which ``entry`` decides at the
    runtime stage from ``checks``: one for each resource of the unit its target selects, the one the observations give
    it, and otherwise as ``check_without_a_subject`` says."""
    assertion = kept_assertion(first, shared.files)
    if assertion is None:
        return AssertionDocumentNotGiven(examines=False)
    if checks.stage not in assertion.spec.stages:
        return _MapsAnAssertionAtAnotherStage()
    groups = shared.resources.selected_groups(assertion.spec.target)
    if not shared.resources.count_selected(groups):
        return check_without_a_subject(
            shared.car, shared.change, assertion.spec.target, shared.reading, first.assertion.id, shared.unread
        )
    return _ResourceVerdictsCheck(shared, entry, checks, groups)


class ScannerEvaluationsCheck:
    """Every way the stage's evaluations are not what the kept files give, found as they are given one at a time, in
    the order of the files (see the module docstring). The checks of one assertion's evaluations are held at a time:
    one for each entry of a kept mapping that decides it at the runtime stage, or the one check of an assertion no
    mapping decides."""

    def __init__(self, shared: _SharedFacts, mappings: Sequence[ScannerCheckMapping], report: ScannerReport) -> None:
        self._shared = shared
        # The entries that decide an assertion at the runtime stage from this report's tool, by the assertion they name,
        # and the order a stage's mappings give them in.
        self._entries: dict[tuple[str, str, str], list[tuple[AssertionMapping, ScannerChecks]]] = {}
        self._order: list[tuple[tuple[str, str, str], int]] = []
        for mapping in mappings:
            for entry in mapping.spec.assertion_mappings:
                reference = (entry.assertion.id, entry.assertion.version, entry.assertion.digest)
                for checks in entry.scanner_checks:
                    if checks.stage is Stage.RUNTIME and checks.tool == report.tool:
                        found = self._entries.setdefault(reference, [])
                        self._order.append((reference, len(found)))
                        found.append((entry, checks))
        self._by_assertion = OneAssertionAtATime(self._checks_of)
        self._not_examined: list[tuple[int, bool]] = []

    def _checks_of(self, event: AssuranceEvent) -> list[AssertionCheck]:
        shared = self._shared
        decided = [
            _check_decided(shared, entry, checks, event)
            for entry, checks in self._entries.get(assertion_reference_of(event), [])
        ]
        if decided:
            return decided
        return [
            check_undecided(
                shared.car, shared.change, shared.reading, event, shared.files, shared.unread, shared.resources
            )
        ]

    def see(self, index: int, event: AssuranceEvent) -> None:
        """Take the evaluation at place ``index`` into account."""
        if not self._by_assertion.see(index, event):
            self._not_examined.append((index, isinstance(event.provenance.evaluator, ScannerEvaluator)))

    def problems(self, *, all_seen: bool) -> Problems:
        """What differs, once the evaluations have been seen (see ``AssertionCheck.problems``)."""
        finished = self._by_assertion.finished()
        problems: Problems = []
        for reference, position in self._order:
            if reference in finished:
                problems += finished[reference][position].problems_if(all_seen=all_seen)
        for reference, checks in finished.items():
            if reference not in self._entries:
                problems += checks[0].problems_if(all_seen=all_seen)
        for index, by_a_scanner in self._not_examined:
            if by_a_scanner:
                problems.append(
                    (
                        f"{EVALUATION_PLACE}.{index}.provenance.scanner_checks",
                        "names no scanner checks entry of its stage's scanner check mappings, or a resource of the "
                        "unit the report does not name",
                    )
                )
            else:
                problems.append((f"{EVALUATION_PLACE}.{index}.evaluation", "is not an evaluation the kept files give"))
        return list(dict.fromkeys(problems))


def reading_resource_problems(
    car: CAR,
    change: IacRuntimeCheck,
    unresolved: UnresolvedResources | None,
    applied: KeptApplied | None,
    reading: DeployedResourcesReading,
    resolutions: Sequence[RuntimeResolution],
) -> Problems:
    """What the record lists that is not what the reading names, and each name that is no identifier of its provider;
    ``unresolved`` is what the files hold as the unresolved resources document."""
    try:
        named = [read_identity_named(reading.covers.provider, name) for name in reading.resource_identifiers]
    except ValidationError:
        return [("the reading", "names a resource that is no identifier of its cloud provider")]
    return reading_names_problems(car, change, unresolved, applied, named, resolutions)


def _scanner_check(
    car: CAR,
    change: IacRuntimeCheck,
    files: KeptFiles,
    scanners: Scanners,
    kept: KeptDocuments,
    resolved: ResolutionsRead,
    problems: Problems,
) -> ScannerEvaluationsCheck | None:
    """The check of the stage's evaluations against the report it kept, or None when the kept files do not give what it
    needs; ``problems`` gets what is wrong with them, and the problems of the reading that do not depend on the
    evaluations. What needs every resolution is checked only when the resolution files were all given and hold."""
    mappings = kept_mappings(scanners, files, WHERE, problems)
    if len(mappings) != len(scanners.scanner_check_mappings):
        return None
    try:
        by_digest = scanner_checks_by_digest(mappings)
    except ValueError as refused:
        problems.append((f"{WHERE}.scanner_check_mappings", str(refused)))
        return None
    report = scanners.reports[0]
    try:
        mapped = checks_to_run(mappings, report.tool, Stage.RUNTIME)
    except ValueError:
        problems.append(
            (WHERE, f"keeps scanner check mappings that name no check of {report.tool} for the runtime stage")
        )
        return None
    observed, document, problem = runtime_observations_problem(report, files, mapped)
    if observed is None:
        problems.append((f"{WHERE}.reports.0", problem or ""))
        return None
    # The reading refuses exactly the reports the observations' reader refuses, which it has just read.
    reading = TOOL_READINGS[report.tool](document, mapped)
    applied = kept.applied
    problems += _reading_problems(change, reading)
    if resolved.files_read == "complete":
        problems += reading_resource_problems(car, change, kept.unresolved, applied, reading, resolved.resolutions)
    shared = _SharedFacts(
        car,
        change,
        reading,
        files,
        by_digest,
        observed,
        unit_unread(car, change, applied, reading_names(reading)),
        resolved.resources,
    )
    return ScannerEvaluationsCheck(shared, mappings, report)


def runtime_scanner_problems(car: CAR, change: IacRuntimeCheck, files: KeptFiles) -> Problems:
    """Every way a runtime check's record does not follow from the report it kept, as (where, what) pairs (see the
    module docstring). Call only on a record whose structure holds (``check_structure``). The documents are read first,
    then the resolution files and the evaluation files after them, each once, one file at a time. What needs every
    resolution is checked only when they are all given and hold."""
    kept = read_kept_documents(car, change, files)
    resolved = read_resolution_files(car, change, files, kept.applied)
    return scanner_problems_of(car, change, files, kept, resolved, None).problems


@dataclass(frozen=True)
class ScannerProblems:
    """What ``scanner_problems_of`` found: the problems, as (where, what) pairs, and how far the evaluation files could
    be read (``EvaluationsChecked.files_read``)."""

    problems: Problems
    files_read: Literal["complete", "some_not_given", "refused"]


def scanner_problems_of(
    car: CAR,
    change: IacRuntimeCheck,
    files: KeptFiles,
    kept: KeptDocuments,
    resolved: ResolutionsRead,
    observer: EvaluationObserver | None,
) -> ScannerProblems:
    """What ``runtime_scanner_problems`` lists, from the documents ``kept`` and the resolutions ``resolved`` already
    read, with how far the evaluation files could be read. The evaluation files are read here, once each, one file at a
    time. Each evaluation of each file that is read is also given to ``observer`` when there is one, whatever the
    record and the other files say; what the observer keeps holds for the record only when the files read are
    ``complete`` and there is no problem. A problem is listed once, however many resources it is about, such as the
    one that a kept report gives an evaluation the record lacks."""
    stage = car.stages[Stage.RUNTIME]
    scanners = stage.scanners
    complete = resolved.files_read == "complete"

    def observed(check: EvaluationObserver | None) -> EvaluationObserver:
        if check is None:
            return IgnoreEvaluations() if observer is None else observer
        return check if observer is None else BothObservers(check, observer)

    if scanners is None:
        # Only an empty reading keeps no scanner report: it has no observation to follow from, and no mapping.
        if stage.redaction.input.digest != EMPTY_READING_DIGEST:
            checked = check_evaluations(car, change, files, observed(None), resolved)
            missing = (WHERE, "is missing although the reading is not empty")
            found = list(dict.fromkeys([*resolved.problems, *checked.problems, missing]))
            return ScannerProblems(found, checked.files_read)
        if not complete:
            checked = check_evaluations(car, change, files, observed(None), resolved)
            return ScannerProblems(list(dict.fromkeys([*resolved.problems, *checked.problems])), checked.files_read)
        empty_check = EmptyReadingEvaluationsCheck(car, change, files, kept.applied, resolved.resources)
        checked = check_evaluations(car, change, files, observed(empty_check), resolved)
        if checked.files_read == "refused" or (checked.files_read == "complete" and checked.problems):
            return ScannerProblems(checked.problems, checked.files_read)
        return ScannerProblems(
            [*checked.problems, *empty_check.problems(all_seen=checked.files_read == "complete")], checked.files_read
        )
    # The problems of the evaluation files come first; what does not need the evaluations is checked all the same.
    others: Problems = []
    check = _scanner_check(car, change, files, scanners, kept, resolved, others)
    if not complete:
        # What needs every resolution cannot be compared: the evaluations are only counted.
        checked = check_evaluations(car, change, files, observed(None), resolved)
        found = list(dict.fromkeys([*resolved.problems, *checked.problems, *others]))
        return ScannerProblems(found, checked.files_read)
    checked = check_evaluations(car, change, files, observed(check), resolved)
    if check is None or checked.files_read == "refused" or (checked.files_read == "complete" and checked.problems):
        return ScannerProblems([*checked.problems, *others], checked.files_read)
    return ScannerProblems(
        [*checked.problems, *others, *check.problems(all_seen=checked.files_read == "complete")], checked.files_read
    )
