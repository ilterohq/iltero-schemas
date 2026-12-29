"""Which checks of a plan stage no scanner decided and the run did not need a scanner to decide.

An assertion with no condition of its own (``assert: null``) is decided only by a scanner's results. When the run
requires no scanner that is sure to decide it, a check of it that no scanner decided does not make the stage
incomplete. The check stays required and ``not_evaluated``, the stage counts it in a gap of its own
(``coverage_gaps.SCANNER_RESULT_NOT_REQUIRED``) and its evidence has gaps for it, so it never reads as passed. A
scanner that does decide the check counts as always, required or not: its failure still counts as a failed check.

``scanner_result_not_required`` is the one rule for one assertion and subject, used by the program that writes a record,
by the server and by a reader. All of these hold:

* only scanners decide the assertion: it has no condition of its own, and is not a rule written by hand. A record alone
  shows this for the assertions this package ships; the kept assertion documents show it for the others
  (``change_types.common.kept_assertion_applicability``);
* the check has an evaluation, and each one is ``not_evaluated`` for a reason in ``NO_SCANNER_DECIDED_REASONS``. A
  suppressed result the report shows, a report of a version the mapping does not allow and a report that holds no result
  at all are not among them: a report was given and was silenced or could not be used;
* every scanner mapped to the assertion that gave a report evaluated the check. One that did not is named by a mapping
  that no longer fits the assertion, such as one left behind when it was edited, so its report may hold a failure;
* no required group of scanners is sure to decide the check. A group is sure to when every member is mapped to the
  check and names the resources that pass: a pipeline may give the report of any one member;
* each required group with a member mapped to the check was given the report of one of its members, mapped or not, and
  none of its members' reports holds no result of the mapped checks. A run that requires "Checkov or Trivy" and was
  given neither stays incomplete; one given Trivy's report did what was required. A report that holds no result, or
  some of whose results could not be read, does not count as given. The version of a scanner no
  mapping names is not checked: only a mapping says which versions are allowed.

A record cannot show that a report was left out on purpose. Only a run that requires a scanner sure to decide the check
stays incomplete without its report.

Only the plan stage of an infrastructure change applies the rule. A runtime check exists to read a scanner's report.
"""

from __future__ import annotations

from collections.abc import Collection, Iterable, Mapping, Sequence
from typing import TYPE_CHECKING

from iltero_schemas.assertions.built_in import SHIPPED_ASSERTIONS
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.change_type import IAC_CHANGE_ACTIVITY
from iltero_schemas.models.common.coverage_gaps import SCANNER_RESULT_NOT_REQUIRED, count_of
from iltero_schemas.models.common.verdicts import Evaluated, stage_scanner_requirements
from iltero_schemas.models.iac.scanner_evaluator import (
    NO_RESULT_OF_THE_MAPPED_CHECKS,
    NO_SCANNER_REPORT,
    SCANNER_NOT_RUN,
    TOOL_REPORTS_ONLY_FAILURES,
    ScannerEvaluator,
)
from iltero_schemas.models.iac.scanner_verdicts import REPORTS_ONLY_FAILURES

if TYPE_CHECKING:
    from iltero_schemas.models.common.assertion import TechnicalAssertion
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.event import AssuranceEvent
    from iltero_schemas.models.common.fields import AssertionRef
    from iltero_schemas.models.common.scanners import ScannerRequirements
    from iltero_schemas.models.iac.scanner_check_mapping import ScannerCheckMapping
    from iltero_schemas.models.iac.stage_scanners import ScannerReport, Scanners

__all__ = [
    "NO_SCANNER_DECIDED_REASONS",
    "check_scanner_results_not_required",
    "checks_with_no_scanner_result_required",
    "count_scanner_results_not_required",
    "events_of_checks_without_their_own_result",
    "miscounted_from_the_kept_mappings",
    "miscounted_from_the_record",
    "scanner_result_not_required",
    "usable_reports",
]

# Why an evaluation says that no scanner decided a check, with no report silenced or unusable: no scanner report was
# given, a member of a required group gave none, or the scanner names resources only when they fail and named this one
# in no result, or none at all of the mapped checks.
NO_SCANNER_DECIDED_REASONS = frozenset(
    {NO_SCANNER_REPORT, SCANNER_NOT_RUN, TOOL_REPORTS_ONLY_FAILURES, NO_RESULT_OF_THE_MAPPED_CHECKS}
)
_MISCOUNTED = (
    f"counts the wrong number of checks as {SCANNER_RESULT_NOT_REQUIRED}: it counts each check that only a scanner can "
    "decide, no scanner decided, and the run did not require a scanner result for"
)


# One check: the assertion's id, version and document digest, and the subject's key.
_CheckKey = tuple[str, str, str, str | None]


def _no_scanner_decided(given: Sequence[Evaluated]) -> bool:
    """Whether a check has an evaluation and each one says only that no scanner decided it."""
    return bool(given) and all(
        each.status == "not_evaluated" and each.status_reason in NO_SCANNER_DECIDED_REASONS for each in given
    )


def _holds_usable_results(report: ScannerReport) -> bool:
    unread = (
        report.malformed_results,
        report.redacted_results,
        report.tool_parsing_errors or 0,
        report.results_not_listed or 0,
    )
    return report.results_read > 0 and not any(unread)


def usable_reports(scanners: Scanners | None) -> frozenset[str]:
    """The scanners of a stage whose report holds a result and was read in full."""
    return (
        frozenset(report.tool for report in scanners.reports if _holds_usable_results(report))
        if scanners
        else frozenset()
    )


def scanner_result_not_required(
    evaluations: Iterable[Evaluated],
    *,
    only_scanners_decide: bool,
    scanner_requirements: ScannerRequirements,
    mapped_scanners: Collection[str],
    scanners_that_reported: Collection[str],
    scanners_with_a_usable_report: Collection[str],
) -> bool:
    """Whether the check of one assertion about one subject was left without a decision by scanners the run did not need
    (see the module docstring). ``evaluations`` are every evaluation the stage holds of the check,
    ``only_scanners_decide`` whether the assertion has no condition of its own (``assert: null``),
    ``scanner_requirements`` the groups of scanners the run requires, ``mapped_scanners`` the scanners with a check
    mapped to the assertion at the stage, ``scanners_that_reported`` those that gave the stage a
    report, and ``scanners_with_a_usable_report`` those of them whose report the stage could use
    (``usable_reports``)."""
    given = list(evaluations)
    if not only_scanners_decide or not _no_scanner_decided(given):
        return False
    able_to_pass = frozenset(mapped_scanners) - REPORTS_ONLY_FAILURES
    usable = frozenset(scanners_with_a_usable_report)
    if frozenset(mapped_scanners) & frozenset(scanners_that_reported) - {each.engine for each in given}:
        return False
    without_a_mapped_result = {each.engine for each in given if each.status_reason == NO_RESULT_OF_THE_MAPPED_CHECKS}
    return not any(
        group <= able_to_pass or not group & usable or group & without_a_mapped_result
        for group in scanner_requirements
        if group & frozenset(mapped_scanners)
    )


def _only_scanners_decide(event: AssuranceEvent, documents: Mapping[str, TechnicalAssertion]) -> bool:
    """Whether only scanners decide the event's assertion: never for a rule written by hand, or for one whose document,
    shipped by this package or given in ``documents``, has a condition. One with no document is taken as one only
    scanners decide."""
    if event.provenance.assertion_source == "custom_rego":
        return False
    shipped = SHIPPED_ASSERTIONS.get(event.assertion.id)
    if shipped is not None and shipped.digest == event.assertion.digest:
        return shipped.assertion.observed_by_scanners
    document = documents.get(event.assertion.digest)
    return document is None or document.spec.observed_by_scanners


def _by_check(events: Iterable[AssuranceEvent]) -> dict[_CheckKey, list[AssuranceEvent]]:
    checks: dict[_CheckKey, list[AssuranceEvent]] = {}
    for event in events:
        cited = event.assertion
        checks.setdefault((cited.id, cited.version, cited.digest, event.subject.key), []).append(event)
    return checks


def _evaluated(events: Iterable[AssuranceEvent]) -> list[Evaluated]:
    return [Evaluated(event.engine, event.evaluation.status, event.evaluation.status_reason) for event in events]


def checks_with_no_scanner_result_required(
    events: Iterable[AssuranceEvent],
    *,
    documents: Mapping[str, TechnicalAssertion],
    scanner_requirements: ScannerRequirements,
    mappings: Sequence[ScannerCheckMapping],
    scanners: Scanners | None,
) -> list[tuple[AssertionRef, str | None]]:
    """The checks of a plan stage's ``events`` that ``scanner_result_not_required`` holds for, each as its assertion and
    its subject's key, in the order of the events. ``documents`` are the assertion documents the caller holds, by
    digest: an assertion of a project or a server whose document is not among them is taken as one only scanners decide.
    ``mappings`` are the scanner check mappings the stage applied, and ``scanners`` what its record says of its scanner
    reports, null when it was given none and requires none.

    A scanner is mapped to an assertion when a mapping names the assertion's id at the plan stage, whatever version or
    document it names, or when it evaluated the check: a mapping left behind by an edited assertion never takes away a
    scanner the run requires."""
    reported = frozenset(report.tool for report in scanners.reports) if scanners else frozenset()
    mapped: dict[str, set[str]] = {}
    for mapping in mappings:
        for entry in mapping.spec.assertion_mappings:
            tools = {checks.tool for checks in entry.scanner_checks if checks.stage is Stage.PLAN}
            mapped.setdefault(entry.assertion.id, set()).update(tools)
    return [
        (check[0].assertion, check[0].subject.key)
        for check in _by_check(events).values()
        if scanner_result_not_required(
            _evaluated(check),
            only_scanners_decide=_only_scanners_decide(check[0], documents),
            scanner_requirements=scanner_requirements,
            mapped_scanners=mapped.get(check[0].assertion.id, set()) | {event.engine for event in check},
            scanners_that_reported=reported,
            scanners_with_a_usable_report=usable_reports(scanners),
        )
    ]


def count_scanner_results_not_required(
    events: Iterable[AssuranceEvent],
    *,
    documents: Mapping[str, TechnicalAssertion],
    scanner_requirements: ScannerRequirements,
    mappings: Sequence[ScannerCheckMapping],
    scanners: Scanners | None,
) -> int:
    """How many checks ``checks_with_no_scanner_result_required`` gives: what a plan stage counts in its gap."""
    return len(
        checks_with_no_scanner_result_required(
            events,
            documents=documents,
            scanner_requirements=scanner_requirements,
            mappings=mappings,
            scanners=scanners,
        )
    )


def _applies(car: CAR) -> bool:
    return car.change.activity == IAC_CHANGE_ACTIVITY and Stage.PLAN in car.stages


def _from_a_scanner_or_for_want_of_one(event: AssuranceEvent) -> bool:
    return isinstance(event.provenance.evaluator, ScannerEvaluator) or _no_scanner_decided(_evaluated([event]))


def events_of_checks_without_their_own_result(car: CAR) -> frozenset[int]:
    """The positions of the plan stage's events whose check has only evaluations by scanners, or ones that say no
    scanner decided it: only an assertion with no condition of its own may have such a check. None for a record the
    rule does not apply to."""
    if not _applies(car):
        return frozenset()
    positions = {id(event): index for index, event in enumerate(car.listed_events)}
    checks = _by_check(event for event in car.listed_events if event.evaluation.stage is Stage.PLAN).values()
    return frozenset(
        positions[id(event)]
        for check in checks
        if all(_from_a_scanner_or_for_want_of_one(event) for event in check)
        for event in check
    )


def check_scanner_results_not_required(car: CAR) -> None:
    """Raise ``ValueError`` when a stage other than the plan stage of an infrastructure change counts checks the run
    did not need a scanner to decide."""
    for stage, record in car.stages.items():
        applies = _applies(car) and stage is Stage.PLAN
        if not applies and count_of(record.coverage.gaps, SCANNER_RESULT_NOT_REQUIRED):
            raise ValueError(
                f"only the plan stage of an infrastructure change counts checks as {SCANNER_RESULT_NOT_REQUIRED}"
            )


def _expected(car: CAR, mappings: Sequence[ScannerCheckMapping]) -> int:
    record = car.stages[Stage.PLAN]
    return count_scanner_results_not_required(
        (event for event in car.listed_events if event.evaluation.stage is Stage.PLAN),
        # A reader lists a check whose kept document has a condition on its own (``kept_assertion_applicability``).
        documents={},
        scanner_requirements=stage_scanner_requirements(record),
        mappings=mappings,
        scanners=record.scanners,
    )


def miscounted_from_the_record(car: CAR) -> list[tuple[str, str]]:
    """The plan stage's count of these checks when the record alone shows it is wrong, as (where, what) pairs. The
    scanners that evaluated a check are mapped to it, so a stage that applied no scanner check mapping counts exactly
    the checks they give. One that applied some counts at most those: a mapping may name an assertion in another
    version, which only the kept mappings show (``miscounted_from_the_kept_mappings``)."""
    if not _applies(car):
        return []
    record = car.stages[Stage.PLAN]
    counted = count_of(record.coverage.gaps, SCANNER_RESULT_NOT_REQUIRED)
    most = _expected(car, ())
    wrong = counted > most if record.scanners is not None else counted != most
    return [("stages.plan.coverage", _MISCOUNTED)] if wrong else []


def miscounted_from_the_kept_mappings(car: CAR, mappings: Sequence[ScannerCheckMapping]) -> list[tuple[str, str]]:
    """The plan stage's count of these checks when it is not the one the scanner check ``mappings`` the stage kept
    give and the record alone does not show it, as (where, what) pairs."""
    if not _applies(car) or miscounted_from_the_record(car):
        return []
    counted = count_of(car.stages[Stage.PLAN].coverage.gaps, SCANNER_RESULT_NOT_REQUIRED)
    return [("stages.plan.coverage", _MISCOUNTED)] if counted != _expected(car, mappings) else []
