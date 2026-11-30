"""The reader's check that every evaluation from a scanner's results follows from the files its stage kept.

``scanner_evidence_problems`` reads each stage's kept files: the scanner check mappings, each report's observations,
the redacted plan and the assertion documents. For every evaluation from a scanner's results, it checks that the
scanner checks entry it names maps that tool's checks to that assertion at that stage, that the assertion's document
allows it, that the observations are the ones the kept report and plan give, and that the verdict is the one those
observations give the subject (``models.iac.scanner_verdicts``). A reader calls it through
``kept_file_problems.kept_file_problems`` and refuses to trust the record while it returns any problem. The rules that
need only the record are ``models.iac.scanner_results.check_scanner_results``.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING, Any

from pydantic import ValidationError

from iltero_schemas.models.common.assertion import Stage, TechnicalAssertion, ToolSelector
from iltero_schemas.models.common.checked_content import CheckedPlan
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.models.common.subjects import local_identity
from iltero_schemas.models.iac.plan_coverage import plan_coverage_problems
from iltero_schemas.models.iac.plan_exclusions import named_resource_types_of_targets
from iltero_schemas.models.iac.scanner_check_mapping import (
    AssertionMapping,
    ScannerCheckMapping,
    ScannerChecks,
    check_project_mapping,
)
from iltero_schemas.models.iac.scanner_evaluator import NO_SCANNER_REPORT, SCANNER_NOT_RUN, ScannerEvaluator
from iltero_schemas.models.iac.scanner_observations import ScannerObservations
from iltero_schemas.models.iac.scanner_report_evidence import UNREADABLE, digest_or_none, observations_problem
from iltero_schemas.models.iac.scanner_scope import PlanScope, exclusion_holds, left_out_of_scope, plan_scope
from iltero_schemas.models.iac.scanner_verdicts import ScannerVerdict, scanner_verdicts
from iltero_schemas.models.iac.stage_assertions import ASSERTION_NOT_GIVEN, kept_assertion, stage_targets
from iltero_schemas.models.iac.stage_files import redacted_plan_entry
from iltero_schemas.models.iac.tools.variants import PLAN_NAMING
from iltero_schemas.scanner_check_mappings.iac.descriptor import descriptor_digest, kept_descriptor

if TYPE_CHECKING:
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.iac.stage_scanners import ScannerCheckMappingUsed, Scanners

Problems = list[tuple[str, str]]
# The events of a stage that evaluated one assertion, each with its index in the record.
IndexedEvents = list[tuple[int, AssuranceEvent]]


@dataclass(frozen=True)
class _StageReading:
    """What a stage's kept files gave, which every event of the stage is checked against."""

    stage: Stage
    where: str
    by_digest: Mapping[str, tuple[AssertionMapping, ScannerChecks]]
    observations: Mapping[str, ScannerObservations]
    # The scanners the stage requires that gave no report.
    not_run: frozenset[str]
    kept: PlanScope | None
    # The events whose assertion document the stage was not given.
    not_given: frozenset[int]


def _descriptor_digest(used: ScannerCheckMappingUsed, document: Any) -> str | None:
    """The digest of the descriptor a served mapping's kept copy, key id and signature rebuild, or None when they make
    none."""
    if used.key_id is None or used.signature is None:
        return None
    try:
        rebuilt = kept_descriptor(document, key_id=used.key_id, signature=used.signature)
    except (ValidationError, ValueError):
        return None
    return descriptor_digest(rebuilt)


def _scanner_check_mapping(
    used: ScannerCheckMappingUsed, files: KeptFiles
) -> tuple[ScannerCheckMapping | None, str | None]:
    """A scanner check mapping the stage kept, or None and what is wrong with it."""
    if used.copy_path not in files.scanner_check_mappings:
        return None, "is not given"
    document = files.scanner_check_mappings[used.copy_path]
    try:
        copy = ScannerCheckMapping.model_validate(document)
    except ValidationError:
        return None, "is not a scanner check mapping"
    if digest_or_none(document) != used.digest:
        return None, "does not name its copy's digest"
    if (copy.metadata.id, copy.metadata.version, len(copy.spec.assertion_mappings)) != (
        used.id,
        used.version,
        used.assertions_mapped,
    ):
        return None, "does not name the copy's id, version and number of assertions mapped"
    if used.origin == "served" and _descriptor_digest(used, document) != used.descriptor_digest:
        return None, "does not name the digest of the descriptor its copy, key id and signature rebuild"
    if used.origin == "file":
        try:
            check_project_mapping(copy)
        except ValueError:
            return None, "is a project's mapping in Iltero's namespace, or one that decides an assertion of it"
    return copy, None


def scanner_checks_by_digest(
    scanner_check_mappings: Sequence[ScannerCheckMapping],
) -> Mapping[str, tuple[AssertionMapping, ScannerChecks]]:
    """Every scanner checks entry of a stage's scanner check mappings, keyed by the digest a scanner verdict names it
    with. Raises ``ValueError`` when two mappings hold the same scanner checks entry, since a verdict would then point
    to both."""
    found: dict[str, tuple[AssertionMapping, ScannerChecks]] = {}
    for scanner_check_mapping in scanner_check_mappings:
        for digest, entry in scanner_check_mapping.by_digest.items():
            if digest in found:
                raise ValueError("two scanner check mappings of one stage hold the same scanner checks entry")
            found[digest] = entry
    return MappingProxyType(found)


def _subject(event: AssuranceEvent) -> str | None:
    return local_identity(event.subject.kind, event.subject.identities).value if event.subject.key else None


def _not_run(checks: ScannerChecks) -> ScannerVerdict:
    """The verdict a member of a scanner requirement that gave no report gives every subject its checks are mapped
    to."""
    return ScannerVerdict("not_evaluated", SCANNER_NOT_RUN, (), (), (), tuple(checks.rule_ids))


def _event_problem(
    event: AssuranceEvent, evaluator: ScannerEvaluator, verdict: ScannerVerdict
) -> tuple[str, str] | None:
    """How ``event`` differs from the verdict its scanner's results give, as (field, what); None when it does not."""
    if (event.evaluation.status, event.evaluation.status_reason) != (verdict.status, verdict.status_reason):
        return "evaluation", "is not the verdict its scanner's results give"
    named = (
        evaluator.result_addresses,
        evaluator.unknown_paths,
        evaluator.failed_rule_ids,
        evaluator.undecided_rule_ids,
    )
    rests_on = (verdict.result_addresses, verdict.unknown_paths, verdict.failed_rule_ids, verdict.undecided_rule_ids)
    if tuple(tuple(names) for names in named) != rests_on:
        return "provenance.evaluator", "does not name the checks, resources and unknown paths its verdict rests on"
    return None


def _scanner_checks_problem(
    event: AssuranceEvent, evaluator: ScannerEvaluator, found: tuple[AssertionMapping, ScannerChecks] | None
) -> tuple[str, str] | None:
    entry = "provenance.scanner_checks"
    if found is None:
        return entry, "names no scanner checks entry of its stage's scanner check mappings"
    cited, mapped = found
    if (cited.assertion.id, cited.assertion.version, cited.assertion.digest) != (
        event.assertion.id,
        event.assertion.version,
        event.assertion.digest,
    ):
        return entry, "names a scanner checks entry of another assertion"
    if (mapped.tool, mapped.stage) != (evaluator.engine, event.evaluation.stage):
        return entry, "names a scanner checks entry of another tool or stage"
    if (mapped.rule_ids, mapped.subject_match) != (evaluator.rule_ids, evaluator.subject_match):
        return "provenance.evaluator", "names other checks, or another match, than its scanner checks entry"
    return None


def _kept_mappings(scanners: Scanners, files: KeptFiles, where: str, problems: Problems) -> list[ScannerCheckMapping]:
    """The scanner check mappings the stage kept, each read from its copy; a copy that does not hold is a problem."""
    kept: list[ScannerCheckMapping] = []
    for number, used in enumerate(scanners.scanner_check_mappings):
        copy, problem = _scanner_check_mapping(used, files)
        if copy is None:
            problems.append((f"{where}.scanner_check_mappings.{number}", problem or ""))
        else:
            kept.append(copy)
    return kept


def _read_reports(
    scanners: Scanners, files: KeptFiles, kept_plan_digest: str, where: str, problems: Problems
) -> tuple[dict[str, ScannerObservations], dict[str, dict[str, Any]]] | None:
    """The observations of each report the stage kept, by tool, and the plans they were read against, by digest; a
    report whose observations do not hold is a problem. None when the reports were read against more than one plan, or
    a scanner the stage requires gave no report and the plan it kept is not given."""
    observations: dict[str, ScannerObservations] = {}
    plans: dict[str, dict[str, Any]] = {}
    for number, report in enumerate(scanners.reports):
        observed, plan, problem = observations_problem(report, files, frozenset({kept_plan_digest}))
        if observed is None or plan is None:
            problems.append((f"{where}.reports.{number}", problem or ""))
            continue
        observations[report.tool], plans[observed.kept_plan_digest] = observed, plan
    if len(plans) > 1:
        problems.append((where, "keeps reports of more than one plan"))
        return None
    not_run = set(scanners.required_members) - {report.tool for report in scanners.reports}
    if not plans and not_run:
        given_plan = files.plans.get(kept_plan_digest)
        if not isinstance(given_plan, dict) or digest_or_none(given_plan) != kept_plan_digest:
            problems.append(
                (
                    where,
                    "names in a scanner requirement a scanner that gave no report, but the plan it kept is not given",
                )
            )
            return None
        plans[kept_plan_digest] = given_plan
    return observations, plans


def _scope(
    car: CAR, stage: Stage, plans: Mapping[str, dict[str, Any]], files: KeptFiles, where: str, problems: Problems
) -> tuple[PlanScope | None, frozenset[int]] | None:
    """What the kept plan keeps in scope, and the events whose assertion document is not given, after checking the
    stage's exclusions and plan coverage against the plan. None when the plan cannot be read."""
    content = next((e.provenance.checked_content for e in car.events if e.evaluation.stage is stage), None)
    excluded = car.stages[stage].coverage.subjects_in_scope.excluded
    try:
        plan = next(iter(plans.values())) if plans else None
        kept = plan_scope(plan, left_out_of_scope(excluded)) if plan is not None else None
        tool = content.tool if isinstance(content, CheckedPlan) else None
        if tool is None:
            problems.append((where, "keeps no one plan its scanner reports can be read against"))
            return None
        targets, not_given = stage_targets(car, stage, files)
        problems.extend((f"events.{index}.assertion", ASSERTION_NOT_GIVEN) for index in not_given)
        # The assertions name the types a stage keeps in scope, so no exclusion is checked without all of them.
        exclusions_checked = plan is not None and not not_given
        provisioners = PLAN_NAMING[tool].configured_provisioners(plan) if exclusions_checked else {}
        named_types = named_resource_types_of_targets(tool, targets)
        holds = (
            [exclusion_holds(tool, plan, entry, provisioners, named_types) for entry in excluded]
            if plan is not None and exclusions_checked
            else []
        )
    except UNREADABLE:
        problems.append((where, "names a plan its reader cannot read"))
        return None
    problems.extend(
        (
            f"stages.{stage.value}.coverage.subjects_in_scope.excluded.{number}",
            "leaves out a resource for a reason the plan the stage kept does not give",
        )
        for number, held in enumerate(holds)
        if not held
    )
    counted_plan = car.stages[stage].coverage.subjects_in_scope.counted_from == "plan_resource_enumeration"
    if plan is not None and exclusions_checked and counted_plan and all(holds):
        try:
            problems.extend(plan_coverage_problems(car, stage, tool, plan, named_types))
        except UNREADABLE:
            problems.append((where, "names a plan its reader cannot read"))
            return None
    return kept, frozenset(not_given)


def _subject_problem(
    reading: _StageReading,
    entry: AssertionMapping,
    checks: ScannerChecks,
    given: tuple[int, AssuranceEvent, ScannerEvaluator],
    verdict: ScannerVerdict,
) -> tuple[str, str] | None:
    """How one subject's evaluation from ``checks.tool``'s results differs from what the kept files give it."""
    index, event, scanner = given
    named = event.provenance.scanner_checks
    issue: tuple[str, str] | None
    if named is None or named.digest != entry.scanner_checks_digest(checks):
        elsewhere = reading.by_digest.get(named.digest) if named is not None else None
        issue = _scanner_checks_problem(event, scanner, elsewhere) or (
            "provenance.scanner_checks",
            "names another scanner checks entry than its scanner check mappings give it",
        )
    else:
        issue = _scanner_checks_problem(event, scanner, (entry, checks)) or _event_problem(event, scanner, verdict)
    return None if issue is None else (f"events.{index}.{issue[0]}", issue[1])


def _checks_problems(
    reading: _StageReading,
    entry: AssertionMapping,
    checks: ScannerChecks,
    required: IndexedEvents,
    subjects: set[str],
    kept: PlanScope,
    checked: set[int],
    problems: Problems,
) -> None:
    """Every subject in scope has ``checks.tool``'s evaluation, the one its kept results give it, or
    ``scanner_not_run`` for a required tool that gave no report."""
    observed = reading.observations.get(checks.tool)
    missing = checks.tool in reading.not_run
    verdicts: Mapping[str, ScannerVerdict]
    if observed is None:
        verdicts = {subject: _not_run(checks) for subject in subjects}
    else:
        verdicts = scanner_verdicts(checks, observed, sorted(subjects), kept.configures, kept.unknown_paths)
    given = {
        _subject(e): (i, e, scanner)
        for i, e in required
        if isinstance(scanner := e.provenance.evaluator, ScannerEvaluator) and scanner.engine == checks.tool
    }
    for i, e in required:
        if e.evaluation.status_reason == NO_SCANNER_REPORT:
            problems.append(
                (
                    f"events.{i}.evaluation",
                    f"is {NO_SCANNER_REPORT} although its stage names {checks.tool} in a scanner requirement"
                    if missing
                    else "is not evaluated although a kept report decides it",
                )
            )
    for subject in sorted(subjects):
        if subject not in given:
            lacking = (
                f"names {checks.tool} in a scanner requirement, and {checks.tool}'s missing report gives an "
                "evaluation the record lacks"
                if missing
                else f"keeps a {checks.tool} report that gives an evaluation the record lacks"
            )
            problems.append((reading.where, lacking))
            continue
        checked.add(given[subject][0])
        issue = _subject_problem(reading, entry, checks, given[subject], verdicts[subject])
        if issue is not None:
            problems.append(issue)


def _subjects(kept: PlanScope, assertion: TechnicalAssertion, required: IndexedEvents) -> set[str]:
    """The subjects of an assertion's evaluations, and for one observed by scanners every resource in scope of a type
    it names."""
    subjects = {s for _, e in required if (s := _subject(e)) is not None}
    if assertion.spec.observed_by_scanners:
        types = [
            kind
            for selector in assertion.spec.target.resources or []
            if isinstance(selector, ToolSelector)
            for kind in selector.resource_types
        ]
        subjects |= {address for kind in types for address in kept.in_scope.get(kind, [])}
    return subjects


def _assertion_problems(
    reading: _StageReading,
    entry: AssertionMapping,
    required: IndexedEvents,
    files: KeptFiles,
    checked: set[int],
    problems: Problems,
) -> None:
    """The evaluations of one assertion a scanner check mapping maps, checked against each of its scanner checks
    entries whose tool's report the stage kept or whose tool it requires."""
    kept = reading.kept
    if not required or kept is None:
        return
    assertion = kept_assertion(required[0][1], files)
    if assertion is None:
        # An event whose document is not given is listed already; one the stage kept is a rule written by hand.
        problems.extend(
            (f"events.{index}.assertion", "is a rule written by hand, which no scanner check mapping maps")
            for index, _ in required
            if index not in reading.not_given
        )
        return
    subjects = _subjects(kept, assertion, required)
    for checks in entry.scanner_checks:
        observed = reading.observations.get(checks.tool)
        if checks.stage is not reading.stage or (observed is None and checks.tool not in reading.not_run):
            continue
        if checks.stage not in assertion.spec.stages:
            problems.append((reading.where, "maps an assertion at a stage it is not evaluated at"))
            continue
        _checks_problems(reading, entry, checks, required, subjects, kept, checked, problems)


def _unchecked_event_problems(
    reading: _StageReading, events: IndexedEvents, checked: set[int], problems: Problems
) -> None:
    """Every evaluation from a scanner's results that no scanner checks entry of the stage's mappings accounted for."""
    for index, event in events:
        ran = event.provenance.evaluator
        if not isinstance(ran, ScannerEvaluator) or index in checked:
            continue
        if ran.engine not in reading.observations and ran.engine not in reading.not_run:
            problems.append(
                (f"events.{index}.provenance.input_digest", "names a report whose observations do not hold")
            )
        else:
            problems.append(
                (
                    f"events.{index}.provenance.scanner_checks",
                    "names no scanner checks entry of its stage's scanner check mappings",
                )
            )


def _stage_problems(car: CAR, stage: Stage, scanners: Scanners, files: KeptFiles, problems: Problems) -> None:
    where = f"stages.{stage.value}.scanners"
    scanner_check_mappings = _kept_mappings(scanners, files, where, problems)
    if len(scanner_check_mappings) != len(scanners.scanner_check_mappings):
        return
    try:
        by_digest = scanner_checks_by_digest(scanner_check_mappings)
    except ValueError as refused:
        problems.append((f"{where}.scanner_check_mappings", str(refused)))
        return
    kept_plan = redacted_plan_entry(car, stage)
    if kept_plan is None:
        problems.append((where, "keeps no one plan its scanner reports can be read against"))
        return
    read = _read_reports(scanners, files, kept_plan.digest, where, problems)
    if read is None:
        return
    observations, plans = read
    scope = _scope(car, stage, plans, files, where, problems)
    if scope is None:
        return
    kept, not_given = scope
    not_run = frozenset(scanners.required_members - {report.tool for report in scanners.reports})
    reading = _StageReading(stage, where, by_digest, observations, not_run, kept, not_given)
    events = [(i, e) for i, e in enumerate(car.events) if e.evaluation.stage is stage]
    by_assertion: dict[tuple[str, str, str], IndexedEvents] = {}
    for index, event in events:
        by_assertion.setdefault((event.assertion.id, event.assertion.version, event.assertion.digest), []).append(
            (index, event)
        )
    checked: set[int] = set()
    for scanner_check_mapping in scanner_check_mappings:
        for entry in scanner_check_mapping.spec.assertion_mappings:
            cite = (entry.assertion.id, entry.assertion.version, entry.assertion.digest)
            _assertion_problems(reading, entry, by_assertion.get(cite, []), files, checked, problems)
    _unchecked_event_problems(reading, events, checked, problems)


def scanner_evidence_problems(car: CAR, files: KeptFiles, only: Stage | None = None) -> list[tuple[str, str]]:
    """Every way a stage's scanner evaluations do not follow from what it kept, as (where, what) pairs (see the
    module docstring).

    Call only on a record whose structure holds (``check_structure``). For each stage with scanners, the kept scanner
    check mappings, observations, report and plan are read; then, for each assertion a mapping decides that the stage
    evaluated, and each scanner checks entry whose tool's report the stage kept or whose tool it requires, every subject
    in scope must have that tool's evaluation: the one the kept results give it, or ``scanner_not_run`` for a required
    tool that gave no report. A stage with a scanner check mapping copy that does not hold lists each such copy and no
    other problem; a report whose observations do not hold is listed, and its evaluations are not checked further.
    Whether each suppressed result names the exception the stage's kept exceptions file gives it is a check of its own,
    ``exception_evidence.local_exception_problems``. With ``only``, the problems of that stage alone.
    """
    problems: list[tuple[str, str]] = []
    for stage, record in car.stages.items():
        if record.scanners is not None and only in (None, stage):
            _stage_problems(car, stage, record.scanners, files, problems)
    for index, event in enumerate(car.events):
        if only not in (None, event.evaluation.stage):
            continue
        scanners = car.stages[event.evaluation.stage].scanners
        if isinstance(event.provenance.evaluator, ScannerEvaluator) and scanners is None:
            problems.append((f"events.{index}.provenance.evaluator", "names a scanner its stage kept no report of"))
    return problems
