"""A runtime check's evaluations as events, and its rows from events.

The record keeps no event of a runtime check: each evaluation is a short evaluation in a file, and what is the same for
many of them is said once, in the check's row or the record's body (``FIELD_PLACES`` of ``runtime_evaluation_files``
places every field). ``event_of`` puts an evaluation back together with its row and the record's own facts, so the
checks that compare evaluations with the reading read one form of an evaluation whether it came from a file or was
just made. ``RowsOfEvaluations`` is the other way round, for a writer that has the events.
"""

from __future__ import annotations

from collections import Counter
from typing import TYPE_CHECKING, Final, NamedTuple

from pydantic import ValidationError

from iltero_schemas.canonical import canonical_bytes
from iltero_schemas.models.common.assertion import Stage, TargetKind
from iltero_schemas.models.common.checked_content import CheckedDeployedResources
from iltero_schemas.models.common.event import AssuranceEvent, Evaluation, EventSubject, Provenance, Run
from iltero_schemas.models.common.event_reasons import NO_EVALUATOR_REASONS
from iltero_schemas.models.common.fields import AssertionRef, Status
from iltero_schemas.models.iac.runtime_check_rows import (
    AssertionSource,
    RuntimeCheckRow,
    RuntimeScanner,
    outcomes_counted,
)
from iltero_schemas.models.iac.runtime_evaluation_files import (
    RuntimeEvaluation,
    input_digest_of,
)
from iltero_schemas.models.iac.scanner_evaluator import ScannerEvaluator

if TYPE_CHECKING:
    from iltero_schemas.change_types.iac.runtime_check import IacRuntimeCheck
    from iltero_schemas.models.common.car import CAR

__all__ = ["EventsOfEvaluations", "MOST_SHAPES_REMEMBERED", "RowsOfEvaluations", "event_of"]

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


# How many different shapes of evaluation ``EventsOfEvaluations`` remembers the answer for. A record's evaluations take
# a handful of shapes (a check's outcomes and the checks of its scanner that failed); a record built to have more is
# checked a shape at a time all the same.
MOST_SHAPES_REMEMBERED: Final = 4096


class _Shape(NamedTuple):
    """Everything about a short evaluation that decides whether it and its row make an event: the key and identities
    themselves were checked when the evaluation was read, so only their presence and number matter.

    This holds only while every content rule of the event model already runs when a file of evaluations is read
    (``RuntimeEvaluation``'s own consistency check and ``check_evaluation_subject``): a rule that looked at a value
    this shape leaves out would have to be added to the shape. The row given is the record's row for the evaluation's
    assertion, and the record is the unit's own; both are the caller's to give right, so the answer of one shape is
    the answer of every evaluation of it."""

    assertion_id: str
    status: str
    status_reason: str | None
    has_a_key: bool
    identity_count: int
    result_address_count: int
    failed_rule_ids: tuple[str, ...]
    undecided_rule_ids: tuple[str, ...]


class EventsOfEvaluations:
    """Puts the short evaluations of one record back together as events, as ``event_of`` does, without checking every
    one of them again.

    Whether a row and a short evaluation make an event depends only on the evaluation's shape (``_Shape``): the rest was
    checked when the evaluation was read. The first evaluation of each shape is put together by ``event_of`` and so
    checked in full; every other evaluation of that shape is given the answer, and its event is put together without
    checking (``AssuranceEvent.model_construct``), on request. An event given is an ``AssuranceEvent`` equal to the one
    ``event_of`` gives."""

    def __init__(self, car: CAR, change: IacRuntimeCheck, most_shapes_remembered: int = MOST_SHAPES_REMEMBERED) -> None:
        self._car = car
        self._change = change
        self._most_shapes_remembered = most_shapes_remembered
        self._shapes: dict[_Shape, bool] = {}
        stage = car.stages[Stage.RUNTIME]
        self._observed_at = stage.observed_at
        self._reading_digest = stage.redaction.input.digest
        self._run = Run(id=car.run.id, unit=car.unit)
        self._source_commit = car.subject.source.commit.sha
        self._checked = CheckedDeployedResources(
            kind="deployed_resources",
            reading_digest=self._reading_digest,
            identities_digests=sorted(entry.digest for entry in change.applied_identities),
        )

    def is_an_event(self, evaluation: RuntimeEvaluation, row: RuntimeCheckRow) -> bool:
        """Whether ``evaluation`` and its check's ``row`` make an event: what ``event_of`` refuses, this refuses."""
        shape = _Shape(
            evaluation.assertion_id,
            evaluation.status,
            evaluation.status_reason,
            evaluation.subject.key is not None,
            len(evaluation.subject.identities),
            len(evaluation.result_addresses),
            tuple(evaluation.failed_rule_ids),
            tuple(evaluation.undecided_rule_ids),
        )
        known = self._shapes.get(shape)
        if known is not None:
            return known
        try:
            event_of(evaluation, row, self._car, self._change)
            answer = True
        except ValidationError:
            answer = False
        if len(self._shapes) < self._most_shapes_remembered:
            self._shapes[shape] = answer
        return answer

    def event_of(self, evaluation: RuntimeEvaluation, row: RuntimeCheckRow) -> AssuranceEvent:
        """The event of ``evaluation``, which ``is_an_event`` says it makes with ``row``."""
        ran = evaluation.status_reason not in NO_EVALUATOR_REASONS
        scanner = row.scanner
        evaluator = None
        if ran and scanner is not None:
            evaluator = ScannerEvaluator.model_construct(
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
        return AssuranceEvent.model_construct(
            assertion=row.assertion,
            subject=EventSubject.model_construct(
                kind=TargetKind.RESOURCE, key=evaluation.subject.key, identities=evaluation.subject.identities
            ),
            evaluation=Evaluation.model_construct(
                activity="iac_runtime_check",
                stage=Stage.RUNTIME,
                status=evaluation.status,
                status_reason=evaluation.status_reason,
                status_detail=None,
                policy_reason=None,
                observations=None,
            ),
            provenance=Provenance.model_construct(
                run=self._run,
                source_commit=self._source_commit,
                checked_content=self._checked,
                input_digest=input_digest_of(evaluation, self._reading_digest),
                evaluator=evaluator,
                bundle=None,
                scanner_checks=row.scanner_checks if ran else None,
                assertion_source=row.assertion_source,
                assertion_source_digest=row.assertion_source_digest,
                compiled_digest=row.compiled_digest,
                compiler=row.compiler,
                executor=self._change.evaluations.executor,
                served_by=None,
            ),
            observed_at=self._observed_at,
        )


def _source_of(event: AssuranceEvent) -> AssertionSource:
    """Where the assertion of ``event`` came from: a runtime check evaluates no rule written by hand."""
    source = event.provenance.assertion_source
    if source == "custom_rego":
        raise ValueError("a runtime check evaluates no rule written by hand in Rego")
    return source


class _OneCheck:
    """What the evaluations of one check say, kept as they are given: what the row says once (from the first, and every
    other must say the same), the scanner and its checks entry, and the count of each outcome."""

    def __init__(self, first: AssuranceEvent) -> None:
        self.first = first
        self.said_once: set[tuple[object, ...]] = set()
        self.scanners: set[bytes] = set()
        self.ran: AssuranceEvent | None = None
        self.names_a_compiled_module = False
        self.outcomes: Counter[tuple[Status, str | None, bool]] = Counter()

    def see(self, event: AssuranceEvent) -> None:
        """Take ``event``, an evaluation of the check, into account. The caller has checked that it is a runtime check's
        (``short_evaluation_of``)."""
        self.said_once.add(
            (
                event.assertion.version,
                event.assertion.digest,
                event.provenance.assertion_source,
                event.provenance.assertion_source_digest,
                event.provenance.compiled_digest,
                event.provenance.compiler,
            )
        )
        evaluator = event.provenance.evaluator
        if isinstance(evaluator, ScannerEvaluator):
            if self.ran is None:
                self.ran = event
            # Every evaluation a scanner decided names the scanner and its checks entry as the row does.
            self.scanners.add(
                canonical_bytes(
                    {
                        "scanner": evaluator.model_dump(mode="json", exclude=_PER_EVALUATION),
                        "scanner_checks": event.provenance.scanner_checks.model_dump(mode="json")
                        if event.provenance.scanner_checks is not None
                        else None,
                    }
                )
            )
        if event.provenance.compiled_digest is not None or event.provenance.compiler is not None:
            self.names_a_compiled_module = True
        self.outcomes[(event.evaluation.status, event.evaluation.status_reason, event.subject.key is not None)] += 1

    def row(self, assertion_id: str) -> RuntimeCheckRow:
        """The row of the check, ``ValueError`` when its evaluations do not say the same of it."""
        first = self.first
        scanner: RuntimeScanner | None = None
        checks = None
        if self.ran is not None:
            evaluator = self.ran.provenance.evaluator
            if not isinstance(evaluator, ScannerEvaluator) or evaluator.version is None:
                raise ValueError("the scanner that decided a check names its version")
            scanner = RuntimeScanner(
                engine=evaluator.engine,
                version=evaluator.version,
                rule_ids=evaluator.rule_ids,
                subject_match=evaluator.subject_match,
            )
            checks = self.ran.provenance.scanner_checks
        if self.ran is not None and self.names_a_compiled_module:
            raise ValueError("an evaluation of a check a scanner decided names the module it was compiled into")
        if len(self.said_once) != 1 or len(self.scanners) > 1:
            raise ValueError("the evaluations of a check say differently what the check's row says once")
        return RuntimeCheckRow(
            assertion=AssertionRef(id=assertion_id, version=first.assertion.version, digest=first.assertion.digest),
            assertion_source=_source_of(first),
            assertion_source_digest=first.provenance.assertion_source_digest,
            scanner=scanner,
            scanner_checks=checks,
            compiled_digest=first.provenance.compiled_digest,
            compiler=first.provenance.compiler,
            outcomes=outcomes_counted(self.outcomes),
        )


class RowsOfEvaluations:
    """The rows of the checks evaluations evaluate, worked out from evaluations given one at a time: it keeps what each
    check's row says and the count of each outcome, never an evaluation, so what it holds is the size of the checks."""

    def __init__(self) -> None:
        self._checks: dict[str, _OneCheck] = {}

    def see(self, event: AssuranceEvent, short: RuntimeEvaluation) -> None:
        """Take ``event`` into account, given ``short``, the short form the caller made of it (``short_evaluation_of``),
        which refuses an event that is no runtime check's evaluation. ``ValueError`` when ``short`` names another
        assertion or another status than ``event``; the rest of the short form is the caller's to make right."""
        if (short.assertion_id, short.status) != (event.assertion.id, event.evaluation.status):
            raise ValueError("the short evaluation given is not that of the event")
        check = self._checks.get(event.assertion.id)
        if check is None:
            check = self._checks[event.assertion.id] = _OneCheck(event)
        check.see(event)

    def rows(self) -> list[RuntimeCheckRow]:
        """The rows of the checks, sorted by assertion id. ``ValueError`` when two evaluations of one check say
        differently what its row says once."""
        return [check.row(assertion_id) for assertion_id, check in sorted(self._checks.items())]
