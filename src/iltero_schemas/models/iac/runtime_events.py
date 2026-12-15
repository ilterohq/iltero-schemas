"""A runtime check's evaluations as events, and its rows from events.

The record keeps no event of a runtime check: each evaluation is a short evaluation in a file, and what is the same for
many of them is said once, in the check's row or the record's body (``FIELD_PLACES`` of ``runtime_evaluation_files``
places every field). ``event_of`` puts an evaluation back together with its row and the record's own facts, so the
checks that compare evaluations with the reading read one form of an evaluation whether it came from a file or was
just made. ``rows_of`` is the other way round, for a writer that has the events.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from typing import TYPE_CHECKING

from iltero_schemas.canonical import canonical_bytes
from iltero_schemas.models.common.assertion import Stage, TargetKind
from iltero_schemas.models.common.checked_content import CheckedDeployedResources
from iltero_schemas.models.common.event import (
    NO_EVALUATOR_REASONS,
    AssuranceEvent,
    Evaluation,
    EventSubject,
    Provenance,
    Run,
)
from iltero_schemas.models.common.fields import AssertionRef
from iltero_schemas.models.iac.runtime_check_rows import (
    AssertionSource,
    RuntimeCheckRow,
    RuntimeScanner,
    outcomes_of,
)
from iltero_schemas.models.iac.runtime_evaluation_files import (
    RuntimeEvaluation,
    input_digest_of,
    short_evaluation_of,
)
from iltero_schemas.models.iac.scanner_evaluator import ScannerEvaluator

if TYPE_CHECKING:
    from iltero_schemas.change_types.iac.runtime_check import IacRuntimeCheck
    from iltero_schemas.models.common.car import CAR

# The fields of a scanner's evaluation that differ from one evaluation to the next.
_PER_EVALUATION = {"result_addresses", "failed_rule_ids", "undecided_rule_ids", "unknown_paths", "local_exception"}


def event_of(evaluation: RuntimeEvaluation, row: RuntimeCheckRow, car: CAR, change: IacRuntimeCheck) -> AssuranceEvent:
    """The event of ``evaluation``, a short evaluation of the check ``row`` in the record ``car`` of ``change``: what
    the evaluation says, with what its row, its stage and the record say once. ``ValueError`` (a pydantic one) when
    what they say together is no event."""
    stage = car.stages[Stage.RUNTIME]
    reading_digest = stage.redaction.input.digest
    ran = evaluation.status_reason not in NO_EVALUATOR_REASONS
    evaluator = None
    scanner = row.scanner
    if ran and scanner is not None:
        evaluator = ScannerEvaluator(
            engine=scanner.engine,
            version=scanner.version,
            rule_ids=scanner.rule_ids,
            subject_match=scanner.subject_match,
            result_addresses=evaluation.result_addresses,
            unknown_paths=[],
            failed_rule_ids=evaluation.failed_rule_ids,
            undecided_rule_ids=evaluation.undecided_rule_ids,
            local_exception=None,
        )
    return AssuranceEvent(
        assertion=row.assertion,
        subject=EventSubject(
            kind=TargetKind.RESOURCE, key=evaluation.subject.key, identities=evaluation.subject.identities
        ),
        evaluation=Evaluation(
            activity="iac_runtime_check",
            stage=Stage.RUNTIME,
            status=evaluation.status,
            status_reason=evaluation.status_reason,
            status_detail=None,
            policy_reason=None,
            observations=None,
        ),
        provenance=Provenance(
            run=Run(id=car.run.id, unit=car.unit),
            source_commit=car.subject.source.commit.sha,
            checked_content=CheckedDeployedResources(
                kind="deployed_resources",
                reading_digest=reading_digest,
                identities_digests=sorted(entry.digest for entry in change.applied_identities),
            ),
            input_digest=input_digest_of(evaluation, reading_digest),
            evaluator=evaluator,
            bundle=None,
            scanner_checks=row.scanner_checks if ran else None,
            assertion_source=row.assertion_source,
            assertion_source_digest=row.assertion_source_digest,
            compiled_digest=row.compiled_digest,
            compiler=row.compiler,
            executor=change.evaluations.executor,
            served_by=None,
        ),
        observed_at=stage.observed_at,
    )


def rows_of(events: Iterable[AssuranceEvent]) -> list[RuntimeCheckRow]:
    """The rows of the checks ``events`` evaluate, sorted by assertion id. ``ValueError`` when an event is no runtime
    check's evaluation (``short_evaluation_of``) or two evaluations of one check say differently what its row says
    once."""
    grouped: dict[str, list[AssuranceEvent]] = {}
    for event in events:
        grouped.setdefault(event.assertion.id, []).append(event)
    rows: list[RuntimeCheckRow] = []
    for assertion_id, group in sorted(grouped.items()):
        rows.append(_row_of(assertion_id, group))
    return rows


def _source_of(event: AssuranceEvent) -> AssertionSource:
    """Where the assertion of ``event`` came from: a runtime check evaluates no rule written by hand."""
    source = event.provenance.assertion_source
    if source == "custom_rego":
        raise ValueError("a runtime check evaluates no rule written by hand in Rego")
    return source


def _row_of(assertion_id: str, events: Sequence[AssuranceEvent]) -> RuntimeCheckRow:
    for event in events:
        short_evaluation_of(event)
    first = events[0]
    ran = [event for event in events if isinstance(event.provenance.evaluator, ScannerEvaluator)]
    scanner: RuntimeScanner | None = None
    checks = None
    if ran:
        evaluator = ran[0].provenance.evaluator
        if not isinstance(evaluator, ScannerEvaluator) or evaluator.version is None:
            raise ValueError("the scanner that decided a check names its version")
        scanner = RuntimeScanner(
            engine=evaluator.engine,
            version=evaluator.version,
            rule_ids=evaluator.rule_ids,
            subject_match=evaluator.subject_match,
        )
        checks = ran[0].provenance.scanner_checks
    said_once = {
        (
            event.assertion.version,
            event.assertion.digest,
            event.provenance.assertion_source,
            event.provenance.assertion_source_digest,
            event.provenance.compiled_digest,
            event.provenance.compiler,
        )
        for event in events
    }
    # Every evaluation a scanner decided names the scanner and its checks entry as the row does.
    scanners = {
        canonical_bytes(
            {
                "scanner": event.provenance.evaluator.model_dump(mode="json", exclude=_PER_EVALUATION),
                "scanner_checks": event.provenance.scanner_checks.model_dump(mode="json")
                if event.provenance.scanner_checks is not None
                else None,
            }
        )
        for event in ran
        if isinstance(event.provenance.evaluator, ScannerEvaluator)
    }
    if ran and any(
        event.provenance.compiled_digest is not None or event.provenance.compiler is not None for event in events
    ):
        raise ValueError("an evaluation of a check a scanner decided names the module it was compiled into")
    if len(said_once) != 1 or len(scanners) > 1:
        raise ValueError("the evaluations of a check say differently what the check's row says once")
    return RuntimeCheckRow(
        assertion=AssertionRef(id=assertion_id, version=first.assertion.version, digest=first.assertion.digest),
        assertion_source=_source_of(first),
        assertion_source_digest=first.provenance.assertion_source_digest,
        scanner=scanner,
        scanner_checks=checks,
        compiled_digest=first.provenance.compiled_digest,
        compiler=first.provenance.compiler,
        outcomes=outcomes_of(
            (event.evaluation.status, event.evaluation.status_reason, event.subject.key is not None) for event in events
        ),
    )
