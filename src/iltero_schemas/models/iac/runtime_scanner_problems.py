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
reading names of a kind a required assertion selects is then listed not evaluated for want of a subject
(``subject_unresolved``), about its cloud identity alone, and the stage is incomplete, rather than the assertion
applying to nothing.

A runtime stage whose reading is empty keeps no report, so there is nothing for these checks to follow from: its
evaluations are checked against the unit's applied identities document alone
(``runtime_evaluations.EmptyReadingEvaluationsCheck``), and a stage with no report and a reading that is not empty is
listed, whatever the evaluation files give.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING

from pydantic import ValidationError

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.common.kept_assertions import kept_assertion
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.models.common.subjects import CLOUD_IDENTITY_SCHEMES
from iltero_schemas.models.iac.identity_resolution import ReadIdentity, read_identity_named
from iltero_schemas.models.iac.runtime_evaluation_reading import EVALUATION_PLACE, IgnoreEvaluations, check_evaluations
from iltero_schemas.models.iac.runtime_evaluations import (
    WHERE,
    AssertionCheck,
    AssertionDocumentNotGiven,
    EmptyReadingEvaluationsCheck,
    check_undecided,
    check_without_a_subject,
    reading_names,
    unit_unread,
)
from iltero_schemas.models.iac.runtime_resolution_reading import (
    ResolutionsRead,
    read_resolutions,
    reading_names_problems,
)
from iltero_schemas.models.iac.runtime_resolutions import (
    KeptApplied,
    RuntimeResolution,
    TypedResolution,
    kept_applied,
    selected_resolutions,
    typed_resolutions,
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
from iltero_schemas.models.iac.scanner_reports.prowler_reading import ProwlerReading
from iltero_schemas.models.iac.scanner_reports.readers import TOOL_READINGS
from iltero_schemas.models.iac.scanner_verdicts import deployed_resource_verdict_of
from iltero_schemas.models.iac.unread_resources import UnreadEntry
from iltero_schemas.models.iac.unresolved_resources import EMPTY_READING_DIGEST

if TYPE_CHECKING:
    from iltero_schemas.change_types.iac.runtime_check import IacRuntimeCheck
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.iac.stage_scanners import ScannerReport, Scanners


def reading_problems(change: IacRuntimeCheck, reading: ProwlerReading) -> Problems:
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
    reading: ProwlerReading
    files: KeptFiles
    by_digest: Mapping[str, tuple[AssertionMapping, ScannerChecks]]
    observed: ScannerObservations
    unread: Sequence[UnreadEntry] | None
    typed: Sequence[TypedResolution]


class _MapsAnAssertionAtAnotherStage:
    """The check of an assertion a mapping decides at a stage the assertion is not evaluated at."""

    def see(self, index: int, event: AssuranceEvent) -> bool:
        return False

    def problems(self, *, all_seen: bool) -> Problems:
        return [(WHERE, "maps an assertion at a stage it is not evaluated at")]


class _ResourceVerdictsCheck:
    """The check of the evaluations of an assertion a runtime entry decides, whose target selects ``subjects``: one for
    each resource, the one the observations give it. It keeps, for each resource, whether its evaluation was met and
    how it differs from its verdict, never the evaluation."""

    def __init__(
        self,
        shared: _SharedFacts,
        entry: AssertionMapping,
        checks: ScannerChecks,
        subjects: Sequence[RuntimeResolution],
    ) -> None:
        self._shared = shared
        self._entry = entry
        self._checks = checks
        self._verdict_of = deployed_resource_verdict_of(checks, shared.observed)
        self._by_cloud: dict[tuple[str, str], ReadIdentity] = {
            (each.identity.scheme, each.identity.value): each.identity for each in subjects
        }
        self._order = [(each.identity.scheme, each.identity.value) for each in subjects]
        self._met: set[tuple[str, str]] = set()
        self._issues: dict[tuple[str, str], tuple[str, str]] = {}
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
        key = (cloud[0].scheme, cloud[0].value)
        identity = self._by_cloud.get(key)
        if identity is None:
            return False
        shared = self._shared
        issue = subject_problem(
            shared.by_digest,
            self._entry,
            self._checks,
            (index, event, scanner),
            self._verdict_of(identity),
            EVALUATION_PLACE,
        )
        self._met.add(key)
        if issue is None:
            self._issues.pop(key, None)
        else:
            self._issues[key] = issue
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
        for key in self._order:
            if key not in self._met:
                # An evaluation not given may be the one this resource's is.
                if all_seen:
                    problems.append(
                        (WHERE, f"keeps a {self._checks.tool} report that gives an evaluation the record lacks")
                    )
            elif key in self._issues:
                problems.append(self._issues[key])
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
    subjects = selected_resolutions(assertion.spec.target, shared.typed)
    if not subjects:
        return check_without_a_subject(
            shared.car, shared.change, assertion.spec.target, shared.reading, first.assertion.id, shared.unread
        )
    return _ResourceVerdictsCheck(shared, entry, checks, subjects)


class _OneAssertion:
    """The checks of one assertion's evaluations: one for each entry of a kept mapping that decides it at the runtime
    stage, or the one check of an assertion no mapping decides."""

    def __init__(self, decided: list[AssertionCheck], undecided: AssertionCheck | None) -> None:
        self.decided = decided
        self.undecided = undecided

    def see(self, index: int, event: AssuranceEvent) -> bool:
        # Every check sees the evaluation, so none is left out by another's answer.
        answers = [check.see(index, event) for check in [*self.decided, *([self.undecided] if self.undecided else [])]]
        return any(answers)


class ScannerEvaluationsCheck:
    """Every way the stage's evaluations are not what the kept files give, found as they are given one at a time, in
    the order of the files (see the module docstring)."""

    def __init__(self, shared: _SharedFacts, mappings: Sequence[ScannerCheckMapping], report: ScannerReport) -> None:
        self._shared = shared
        # The entries that decide an assertion at the runtime stage from this report's tool, by the assertion they cite,
        # and the order a stage's mappings give them in.
        self._entries: dict[tuple[str, str, str], list[tuple[AssertionMapping, ScannerChecks]]] = {}
        self._order: list[tuple[tuple[str, str, str], int]] = []
        for mapping in mappings:
            for entry in mapping.spec.assertion_mappings:
                cite = (entry.assertion.id, entry.assertion.version, entry.assertion.digest)
                for checks in entry.scanner_checks:
                    if checks.stage is Stage.RUNTIME and checks.tool == report.tool:
                        found = self._entries.setdefault(cite, [])
                        self._order.append((cite, len(found)))
                        found.append((entry, checks))
        self._assertions: dict[tuple[str, str, str], _OneAssertion] = {}
        self._not_examined: list[tuple[int, bool]] = []

    def see(self, index: int, event: AssuranceEvent) -> None:
        """Take the evaluation at place ``index`` into account."""
        cite = (event.assertion.id, event.assertion.version, event.assertion.digest)
        one = self._assertions.get(cite)
        if one is None:
            shared = self._shared
            decided = [_check_decided(shared, entry, checks, event) for entry, checks in self._entries.get(cite, [])]
            undecided = (
                None
                if decided
                else check_undecided(
                    shared.car, shared.change, shared.reading, event, shared.files, shared.unread, shared.typed
                )
            )
            one = self._assertions[cite] = _OneAssertion(decided, undecided)
        if not one.see(index, event):
            self._not_examined.append((index, isinstance(event.provenance.evaluator, ScannerEvaluator)))

    def problems(self, *, all_seen: bool) -> Problems:
        """What differs, once the evaluations have been seen (see ``AssertionCheck.problems``)."""
        problems: Problems = []
        for cite, position in self._order:
            one = self._assertions.get(cite)
            if one is not None:
                problems += one.decided[position].problems(all_seen=all_seen)
        for one in self._assertions.values():
            if one.undecided is not None:
                problems += one.undecided.problems(all_seen=all_seen)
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
    files: KeptFiles,
    applied: KeptApplied | None,
    reading: ProwlerReading,
    resolutions: Sequence[RuntimeResolution],
) -> Problems:
    """What the record lists that is not what the reading names, and each name that is no identifier of its provider."""
    try:
        named = [read_identity_named(reading.covers.provider, arn) for arn in reading.resource_arns]
    except ValidationError:
        return [("the reading", "names a resource that is no identifier of its cloud provider")]
    return reading_names_problems(car, change, files, applied, named, resolutions)


def _scanner_check(
    car: CAR,
    change: IacRuntimeCheck,
    files: KeptFiles,
    scanners: Scanners,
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
    # The applied identities documents are read again by ``runtime_resolution_problems``: the record's kept-file checks
    # run it apart from this one, each from the files alone, so neither is handed the other's read.
    applied = kept_applied(change, files)
    problems += reading_problems(change, reading)
    if resolved.files_read == "complete":
        problems += reading_resource_problems(car, change, files, applied, reading, resolved.resolutions)
    shared = _SharedFacts(
        car,
        change,
        reading,
        files,
        by_digest,
        observed,
        unit_unread(car, change, applied, reading_names(reading)),
        typed_resolutions(resolved.resolutions),
    )
    return ScannerEvaluationsCheck(shared, mappings, report)


def runtime_scanner_problems(car: CAR, change: IacRuntimeCheck, files: KeptFiles) -> Problems:
    """Every way a runtime check's record does not follow from the report it kept, as (where, what) pairs (see the
    module docstring). Call only on a record whose structure holds (``check_structure``). The resolution files are read
    first and the evaluation files after them, each once, one file at a time (``read_resolutions``,
    ``check_evaluations``), and each evaluation is compared as it is read. What needs every resolution is checked only
    when they are all given and hold."""
    stage = car.stages[Stage.RUNTIME]
    scanners = stage.scanners
    resolved = read_resolutions(car, change, files)
    complete = resolved.files_read == "complete"
    if scanners is None:
        # Only an empty reading keeps no scanner report: it has no observation to follow from, and no mapping.
        if stage.redaction.input.digest != EMPTY_READING_DIGEST:
            checked = check_evaluations(car, change, files, IgnoreEvaluations(), resolved)
            missing = (WHERE, "is missing although the reading is not empty")
            return list(dict.fromkeys([*resolved.problems, *checked.problems, missing]))
        if not complete:
            checked = check_evaluations(car, change, files, IgnoreEvaluations(), resolved)
            return list(dict.fromkeys([*resolved.problems, *checked.problems]))
        empty_check = EmptyReadingEvaluationsCheck(car, change, files, resolved.resolutions)
        checked = check_evaluations(car, change, files, empty_check, resolved)
        if checked.files_read == "refused" or (checked.files_read == "complete" and checked.problems):
            return checked.problems
        return [*checked.problems, *empty_check.problems(all_seen=checked.files_read == "complete")]
    # The problems of the evaluation files come first; what does not need the evaluations is checked all the same.
    others: Problems = []
    check = _scanner_check(car, change, files, scanners, resolved, others)
    if not complete:
        # What needs every resolution cannot be compared: the evaluations are only counted.
        checked = check_evaluations(car, change, files, IgnoreEvaluations(), resolved)
        return list(dict.fromkeys([*resolved.problems, *checked.problems, *others]))
    checked = check_evaluations(car, change, files, check or IgnoreEvaluations(), resolved)
    if check is None or checked.files_read == "refused" or (checked.files_read == "complete" and checked.problems):
        return [*checked.problems, *others]
    return [*checked.problems, *others, *check.problems(all_seen=checked.files_read == "complete")]
