"""The checks a runtime check's record holds a row for, and what the record's own counts say they must be.

A runtime check's record lists no event, so every check a reader makes of a stage from its events is made, for a
runtime stage, from its rows (``runtime_check_rows``) and, with the files given, from the evaluations in its files.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.change_type import IAC_RUNTIME_CHECK_ACTIVITY
from iltero_schemas.models.common.coverage import Coverage
from iltero_schemas.models.common.coverage_gaps import (
    NO_DECISION_REASON_GAP_KINDS,
    CountGap,
    EvaluatorDidNotDecideGap,
)
from iltero_schemas.models.common.event import AssuranceEvent, Evaluation, Provenance
from iltero_schemas.models.common.verdicts import NO_DECISION_STATUSES
from iltero_schemas.models.iac.runtime_check_rows import RuntimeCheckEvaluations, RuntimeCheckRow, row_counts
from iltero_schemas.models.iac.runtime_resolution_files import RuntimeCheckResolutions
from iltero_schemas.models.iac.scanner_evaluator import ScannerEvaluator

if TYPE_CHECKING:
    from iltero_schemas.models.common.car import CAR

__all__ = [
    "NO_EXCEPTED_FAILURES",
    "record_rows",
    "row_count_problems",
    "row_events",
    "runtime_evaluations",
    "runtime_resolutions",
]

# What a stage that applies no served exceptions counts as excepted failures.
NO_EXCEPTED_FAILURES = 0


def runtime_evaluations(car: CAR) -> RuntimeCheckEvaluations | None:
    """What ``car`` says of the evaluations kept in files beside it, or None for a record of another activity."""
    if car.change.activity != IAC_RUNTIME_CHECK_ACTIVITY:
        return None
    return car.change.evaluations


def runtime_resolutions(car: CAR) -> RuntimeCheckResolutions | None:
    """What ``car`` says of the resolutions kept in files beside it, or None for a record of another activity."""
    if car.change.activity != IAC_RUNTIME_CHECK_ACTIVITY:
        return None
    return car.change.resolutions


def record_rows(car: CAR) -> list[RuntimeCheckRow] | None:
    """The row of each check ``car``'s runtime stage had to evaluate, or None for a record that lists its events."""
    evaluations = runtime_evaluations(car)
    return None if evaluations is None else evaluations.checks


def row_events(car: CAR) -> list[AssuranceEvent]:
    """Each check row of ``car`` as one event, in the order of the rows, that carries only what the row says of the
    check: its assertion, where it came from, the stage, and, for a check a scanner decided, the scanner, its checks
    entry and the reading as its input. It is built without the checks of an event's own fields, for the checks of a
    record that read an event for what it says of its check alone; none stands for a particular evaluation.

    A reader of these events may read only: ``assertion``, ``evaluation.stage`` and ``evaluation.activity``,
    ``provenance.assertion_source``, ``assertion_source_digest``, ``compiled_digest``, ``compiler``, ``scanner_checks``,
    ``input_digest`` and, for a check a scanner decided, ``provenance.evaluator`` with its ``engine``, ``version`` and
    ``rule_ids``. Every other field is None: ``subject``, ``observed_at``, the status fields, ``provenance.run``,
    ``source_commit``, ``checked_content``, ``executor``, ``served_by`` and ``bundle``."""
    rows = record_rows(car)
    if not rows:
        return []
    reading = car.stages[Stage.RUNTIME].redaction.input.digest
    return [
        AssuranceEvent.model_construct(
            assertion=row.assertion,
            subject=None,
            observed_at=None,
            evaluation=Evaluation.model_construct(
                activity="iac_runtime_check",
                stage=Stage.RUNTIME,
                status=None,
                status_reason=None,
                status_detail=None,
                policy_reason=None,
                observations=None,
            ),
            provenance=Provenance.model_construct(
                run=None,
                source_commit=None,
                checked_content=None,
                executor=None,
                served_by=None,
                compiler=row.compiler,
                assertion_source=row.assertion_source,
                assertion_source_digest=row.assertion_source_digest,
                bundle=None,
                compiled_digest=row.compiled_digest,
                evaluator=None
                if row.scanner is None
                else ScannerEvaluator.model_construct(
                    engine=row.scanner.engine, version=row.scanner.version, rule_ids=row.scanner.rule_ids
                ),
                scanner_checks=row.scanner_checks,
                input_digest=None if row.scanner is None else reading,
            ),
        )
        for row in rows
    ]


def row_count_problems(where: str, coverage: Coverage, rows: list[RuntimeCheckRow]) -> list[tuple[str, str]]:
    """Every count of the runtime stage at ``where`` that is not what its ``rows`` give. The number of distinct
    resources that reached a result is not worked out from rows: a resource may be evaluated by several checks. The
    rows give its least and its most, and the files give the count (``runtime_evaluation_problems``)."""
    counts = row_counts(rows)
    problems: list[tuple[str, str]] = []
    if (coverage.assertions_evaluated, coverage.subjects_per_assertion) != (
        counts.assertions_evaluated,
        counts.subjects_per_assertion,
    ):
        problems.append(
            (
                f"{where}.coverage",
                "does not count the assertions the stage's evaluations reached a result for, or the subjects each "
                "required assertion was evaluated about",
            )
        )
    reached = [
        sum(
            outcome.count
            for outcome in row.outcomes
            if outcome.about_a_resource and outcome.status not in NO_DECISION_STATUSES
        )
        for row in rows
    ]
    if not max(reached, default=0) <= coverage.subjects_evaluated <= sum(reached):
        problems.append(
            (f"{where}.coverage", "does not count the subjects the stage's evaluations reached a result for")
        )
    if coverage.evaluations != counts.evaluations:
        problems.append((f"{where}.coverage", "does not count one evaluation per assertion and subject of the stage"))
    if coverage.status_counts != counts.status_counts:
        problems.append((f"{where}.coverage", "does not count the combined statuses of the stage's evaluations"))
    if coverage.failed_checks_excepted != NO_EXCEPTED_FAILURES:
        problems.append(
            (f"{where}.coverage", "does not count the failed checks the exceptions the stage names cover in full")
        )
    if coverage.evaluator_status_counts != counts.evaluator_status_counts:
        problems.append(
            (
                f"{where}.coverage",
                "does not count, for each evaluator, the statuses of the evaluations it gave",
            )
        )
    listed = {
        gap.kind: gap.count
        for gap in coverage.gaps
        if isinstance(gap, CountGap) and gap.kind in NO_DECISION_REASON_GAP_KINDS
    }
    if listed != counts.no_decision_reasons:
        problems.append(
            (
                f"{where}.coverage",
                "does not count, for each reason, the verdicts of the stage that the reason left without a decision",
            )
        )
    if any(isinstance(gap, EvaluatorDidNotDecideGap) for gap in coverage.gaps):
        problems.append(
            (
                f"{where}.coverage",
                "does not count, for each evaluator and reason, the evaluations that could not decide where the "
                "stage's verdict about the same assertion and subject reached a decision or decided nothing for "
                "another reason",
            )
        )
    return problems
