"""The reader's check that a runtime check's record follows from the report of the deployed resources it kept.

A runtime stage keeps the one report the pipeline supplied, as the stage kept it (the reading), the observations read
from it and the scanner check mappings it applied. ``runtime_scanner_problems`` reads those files and checks that:

* the mapped checks are the ones the kept mappings name for the report's scanner at the runtime stage, and the kept
  report holds exactly what the contract keeps of a report read against them;
* the observations are the ones that report gives;
* the record's time and the accounts and regions it says the reading covered are the ones the report gives;
* the resources the record lists, and those the unresolved resources document lists, are the ones the report names;
* each assertion a mapping decides is evaluated once for each resource of the unit its target selects, with the verdict
  the observations give it (``models.iac.scanner_verdicts.deployed_resource_verdicts``); every other assertion, and
  an assertion that selects none, is evaluated as ``models.iac.runtime_evaluations`` says, whatever evaluator the
  record names.

A run the tool opened resolves no resource to a unit, so it decides no assertion about a resource. Each resource the
reading names of a kind a required assertion selects is then listed not evaluated for want of a subject
(``subject_unresolved``), about its cloud identity alone, and the stage is incomplete, rather than the assertion
applying to nothing.

A runtime stage whose reading is empty keeps no report, so there is nothing for these checks to follow from: its
evaluations are checked against the unit's applied identities document alone
(``runtime_evaluations.empty_reading_problems``), and a stage with no report and a reading that is not empty is listed.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING

from pydantic import ValidationError

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.common.kept_assertions import ASSERTION_NOT_GIVEN, kept_assertion
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.models.common.subjects import CLOUD_IDENTITY_SCHEMES
from iltero_schemas.models.iac.identity_resolution import (
    ReadIdentity,
    identity_key,
    read_identity_named,
)
from iltero_schemas.models.iac.runtime_evaluation_reading import EVALUATION_PLACE, read_evaluations
from iltero_schemas.models.iac.runtime_evaluations import (
    WHERE,
    empty_reading_problems,
    evaluations_by_assertion,
    problems_without_a_subject,
    reading_names,
    undecided_problems,
    unit_unread,
)
from iltero_schemas.models.iac.runtime_resolutions import (
    KeptApplied,
    TypedResolution,
    kept_applied,
    reading_names_problems,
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
from iltero_schemas.models.iac.scanner_verdicts import deployed_resource_verdicts
from iltero_schemas.models.iac.unread_resources import UnreadEntry
from iltero_schemas.models.iac.unresolved_resources import EMPTY_READING_DIGEST

if TYPE_CHECKING:
    from iltero_schemas.change_types.iac.runtime_check import IacRuntimeCheck
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.iac.stage_scanners import ScannerReport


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


def _subject_events(
    events: Sequence[tuple[int, AssuranceEvent]],
) -> dict[tuple[str, str], tuple[int, AssuranceEvent, ScannerEvaluator]]:
    """The evaluations about a resource that stand on a scanner's results, by the scheme and value of the cloud
    identity each names."""
    found: dict[tuple[str, str], tuple[int, AssuranceEvent, ScannerEvaluator]] = {}
    for index, event in events:
        scanner = event.provenance.evaluator
        cloud = [identity for identity in event.subject.identities if identity.scheme in CLOUD_IDENTITY_SCHEMES]
        if event.subject.key is not None and isinstance(scanner, ScannerEvaluator) and len(cloud) == 1:
            found[(cloud[0].scheme, cloud[0].value)] = (index, event, scanner)
    return found


def _assertion_problems(
    car: CAR,
    change: IacRuntimeCheck,
    reading: ProwlerReading,
    entry: AssertionMapping,
    checks: ScannerChecks,
    events: list[tuple[int, AssuranceEvent]],
    context: tuple[KeptFiles, Mapping[str, tuple[AssertionMapping, ScannerChecks]], ScannerObservations],
    checked: set[int],
    unread: Sequence[UnreadEntry] | None,
    typed: Sequence[TypedResolution],
) -> Problems:
    """The evaluations of one assertion a runtime entry decides: one for each resource of the unit its target selects,
    the one the observations give it, and otherwise as ``problems_without_a_subject`` says."""
    files, by_digest, observed = context
    assertion = kept_assertion(events[0][1], files)
    if assertion is None:
        return [(f"{EVALUATION_PLACE}.{index}.assertion", ASSERTION_NOT_GIVEN) for index, _ in events]
    if checks.stage not in assertion.spec.stages:
        return [(WHERE, "maps an assertion at a stage it is not evaluated at")]
    subjects = selected_resolutions(assertion.spec.target, typed)
    without = [(index, event) for index, event in events if event.subject.key is None]
    if not subjects:
        return problems_without_a_subject(car, change, assertion.spec.target, reading, events, unread, checked)
    problems: Problems = []
    if without:
        problems.append(
            (f"{EVALUATION_PLACE}.{without[0][0]}.subject", "names no resource although the target selects some")
        )
    verdicts = deployed_resource_verdicts(checks, observed, [resolution.identity for resolution in subjects])
    given = _subject_events(events)
    for resolution in subjects:
        identity: ReadIdentity = resolution.identity
        found = given.get((identity.scheme, identity.value))
        verdict = verdicts[identity_key(identity)]
        if found is None:
            missing = (WHERE, f"keeps a {checks.tool} report that gives an evaluation the record lacks")
            problems.append(missing)
            continue
        checked.add(found[0])
        issue = subject_problem(by_digest, entry, checks, found, verdict, EVALUATION_PLACE)
        if issue is not None:
            problems.append(issue)
    return problems


def _event_problems(
    car: CAR,
    change: IacRuntimeCheck,
    reading: ProwlerReading,
    mappings: Sequence[ScannerCheckMapping],
    report: ScannerReport,
    applied: KeptApplied | None,
    context: tuple[KeptFiles, Mapping[str, tuple[AssertionMapping, ScannerChecks]], ScannerObservations],
    evaluations: Sequence[AssuranceEvent],
) -> Problems:
    """Every way the stage's evaluations (``evaluations``, in the order of the files) are not what the kept files give:
    see the module docstring."""
    by_assertion = evaluations_by_assertion(evaluations)
    events = sorted((pair for of_assertion in by_assertion.values() for pair in of_assertion), key=lambda pair: pair[0])
    files = context[0]
    unread = unit_unread(car, change, applied, reading_names(reading))
    typed = typed_resolutions(change.resolutions)
    problems: Problems = []
    checked: set[int] = set()
    decided: set[tuple[str, str, str]] = set()
    for mapping in mappings:
        for entry in mapping.spec.assertion_mappings:
            cite = (entry.assertion.id, entry.assertion.version, entry.assertion.digest)
            of_assertion = by_assertion.get(cite)
            for checks in entry.scanner_checks:
                if of_assertion and checks.stage is Stage.RUNTIME and checks.tool == report.tool:
                    decided.add(cite)
                    problems += _assertion_problems(
                        car, change, reading, entry, checks, of_assertion, context, checked, unread, typed
                    )
    for cite, of_assertion in by_assertion.items():
        if cite not in decided:
            problems += undecided_problems(car, change, reading, of_assertion, files, unread, typed, checked)
    for index, event in events:
        if index in checked:
            continue
        if isinstance(event.provenance.evaluator, ScannerEvaluator):
            problems.append(
                (
                    f"{EVALUATION_PLACE}.{index}.provenance.scanner_checks",
                    "names no scanner checks entry of its stage's scanner check mappings, or a resource of the unit "
                    "the report does not name",
                )
            )
        else:
            problems.append((f"{EVALUATION_PLACE}.{index}.evaluation", "is not an evaluation the kept files give"))
    return list(dict.fromkeys(problems))


def reading_resource_problems(
    car: CAR, change: IacRuntimeCheck, files: KeptFiles, applied: KeptApplied | None, reading: ProwlerReading
) -> Problems:
    """What the record lists that is not what the reading names, and each name that is no identifier of its provider."""
    try:
        named = [read_identity_named(reading.covers.provider, arn) for arn in reading.resource_arns]
    except ValidationError:
        return [("the reading", "names a resource that is no identifier of its cloud provider")]
    return reading_names_problems(car, change, files, applied, named)


def runtime_scanner_problems(car: CAR, change: IacRuntimeCheck, files: KeptFiles) -> Problems:
    """Every way a runtime check's record does not follow from the report it kept, as (where, what) pairs (see the
    module docstring). Call only on a record whose structure holds (``check_structure``)."""
    stage = car.stages[Stage.RUNTIME]
    scanners = stage.scanners
    read = read_evaluations(car, change, files)
    # The problems of the evaluation files come first; what does not need the evaluations is checked all the same.
    problems: Problems = list(read.problems)
    if scanners is None:
        # Only an empty reading keeps no scanner report: it has no observation to follow from, and no mapping.
        if read.problems:
            return problems
        if stage.redaction.input.digest == EMPTY_READING_DIGEST:
            return empty_reading_problems(car, change, files, read.events)
        return [(WHERE, "is missing although the reading is not empty")]
    mappings = kept_mappings(scanners, files, WHERE, problems)
    if len(mappings) != len(scanners.scanner_check_mappings):
        return problems
    try:
        by_digest = scanner_checks_by_digest(mappings)
    except ValueError as refused:
        return [*problems, (f"{WHERE}.scanner_check_mappings", str(refused))]
    report = scanners.reports[0]
    try:
        mapped = checks_to_run(mappings, report.tool, Stage.RUNTIME)
    except ValueError:
        return [
            *problems,
            (WHERE, f"keeps scanner check mappings that name no check of {report.tool} for the runtime stage"),
        ]
    observed, document, problem = runtime_observations_problem(report, files, mapped)
    if observed is None:
        return [*problems, (f"{WHERE}.reports.0", problem or "")]
    # The reading refuses exactly the reports the observations' reader refuses, which it has just read.
    reading = TOOL_READINGS[report.tool](document, mapped)
    # The applied identities documents are read again by ``runtime_resolution_problems``: the record's kept-file checks
    # run it apart from this one, each from the files alone, so neither is handed the other's read.
    applied = kept_applied(change, files)
    problems += [
        *reading_problems(change, reading),
        *reading_resource_problems(car, change, files, applied, reading),
    ]
    if read.problems:
        return problems
    return [
        *problems,
        *_event_problems(car, change, reading, mappings, report, applied, (files, by_digest, observed), read.events),
    ]
