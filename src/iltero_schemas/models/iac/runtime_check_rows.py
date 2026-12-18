"""What a runtime check's record says once for each check, and the counts it works out from it.

A runtime check keeps its evaluations in numbered files beside the record (``runtime_evaluation_files``). Each file
holds the short form of an evaluation, which says only what differs from one evaluation to the next. What the checks
share is said once for each check, in its row: the assertion, where it came from, the scanner that decides it and the
scanner checks entry it reads, the module it was compiled into when no scanner decided, and how many evaluations of
the check gave each status and reason. The record's counts, coverage and verdict follow from the rows alone, so a reader
of the record has them without opening a file.

A row names a scanner (and its scanner checks entry) exactly when a scanner's results decided every evaluation of the
check, and a module and compiler exactly when none did: a check no scanner decided was not run by anything, so the
module it was compiled into is what the record can say of it.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Annotated, Literal

from pydantic import Field, model_validator

from iltero_schemas.canonical.common.encoding import digest_of
from iltero_schemas.models.common.base import StrictModel, sorted_unique
from iltero_schemas.models.common.coverage import STATUSES
from iltero_schemas.models.common.event import Compiler, Executor
from iltero_schemas.models.common.event_reasons import NO_ENGINE, NO_EVALUATOR_REASONS, NO_SUBJECT_IN_SCOPE_REASON
from iltero_schemas.models.common.fields import AssertionRef, Digest, Identifier, Status
from iltero_schemas.models.common.verdicts import NO_DECISION_STATUSES
from iltero_schemas.models.iac.runtime_evaluation_files import (
    EVALUATIONS_PER_FILE,
    LISTED_EVALUATIONS_MAX_COUNT,
    MAX_CHECKS,
    MAX_EVALUATION_FILES,
    MAX_EVALUATIONS,
    RUNTIME_OUTCOMES,
    RuntimeEvaluation,
)
from iltero_schemas.models.iac.scanner_check_mapping import MAX_RULE_IDS, RuleId, SubjectMatch
from iltero_schemas.models.iac.scanner_evaluator import ScannerChecksRef
from iltero_schemas.models.iac.scanner_tools import IacScannerTool

__all__ = [
    "AssertionSource",
    "ListedEvaluationFile",
    "RowCounts",
    "RuntimeCheckEvaluations",
    "RuntimeCheckRow",
    "RuntimeOutcome",
    "RuntimeScanner",
    "checks_digest_of",
    "outcomes_counted",
    "row_counts",
]

# Where a runtime check's assertion came from; a runtime check evaluates no rule written by hand in Rego.
AssertionSource = Literal["server_bundle", "local", "contract_starter"]


class RuntimeOutcome(StrictModel):
    """How many evaluations of one check gave a status and reason, and whether they were about a resource: an
    evaluation names no resource only when none was in scope, or the unit's resources could not be resolved."""

    status: Status
    """The status the evaluations gave, such as ``pass``, ``fail`` or ``not_evaluated``; one a runtime check can
    give."""
    status_reason: Identifier | None
    """A short code saying why the status was given, such as ``no_subject_in_scope``; null for a pass or a fail."""
    about_a_resource: bool
    """Whether these evaluations were about a resource; false only when no resource was in scope or the unit's
    resources could not be resolved, and always true for a pass or a fail."""
    count: Annotated[int, Field(ge=1)]
    """How many evaluations of the check gave this status, reason and ``about_a_resource`` answer; at least 1."""

    @property
    def order(self) -> tuple[str, str, bool]:
        return (self.status, self.status_reason or "", self.about_a_resource)

    @model_validator(mode="after")
    def _is_an_outcome_of_a_runtime_check(self) -> RuntimeOutcome:
        if (self.status, self.status_reason) not in RUNTIME_OUTCOMES:
            raise ValueError("an outcome of a runtime check is one of the outcomes a runtime check gives")
        if self.status_reason == NO_SUBJECT_IN_SCOPE_REASON and self.about_a_resource:
            raise ValueError("an outcome of an evaluation for which no subject was in scope is about no resource")
        if self.status in ("pass", "fail") and not self.about_a_resource:
            raise ValueError("a pass or a fail is about a resource")
        return self


class RuntimeScanner(StrictModel):
    """The scanner whose results decided a check, as every one of the check's evaluations names it."""

    engine: IacScannerTool
    """The scanner whose results decided the check: ``checkov``, ``prowler`` or ``trivy``."""
    version: Identifier
    """The scanner's version, as the scanner wrote it in its own report."""
    rule_ids: Annotated[list[RuleId], Field(min_length=1, max_length=MAX_RULE_IDS)]
    """The scanner's own ids of the checks that together decide the assertion; sorted, each once."""
    subject_match: SubjectMatch
    """How a result of the scanner is matched to the resource it decides: ``exact_address``, by exact address;
    ``plan_configures``, by what the plan configures; ``cloud_identity``, by cloud identifier."""

    @model_validator(mode="after")
    def _sorted(self) -> RuntimeScanner:
        if not sorted_unique(self.rule_ids):
            raise ValueError("rule_ids is sorted, each once")
        return self


class RuntimeCheckRow(StrictModel):
    """One check the stage had to evaluate: its assertion, where it came from, what decided it, and how its
    evaluations came out. Every check has at least one evaluation: with no resource to evaluate it has the one without a
    subject.

    A check is decided wholly by a scanner or wholly by no evaluator: a row that names a scanner has no outcome whose
    reason says no evaluator ran, and a row that names none has no outcome that rests on a scanner's results. The row
    names the scanner, or the module the check was compiled into, once for all of them."""

    assertion: AssertionRef
    """The assertion the check evaluates, by its id, version and document digest."""
    assertion_source: AssertionSource
    """Where the assertion came from: ``server_bundle``, the server's bundle; ``local``, the project's own files;
    ``contract_starter``, the starter assertions the contract package ships."""
    assertion_source_digest: Digest
    """The digest of the assertion's logic: the canonical JSON of its parsed conditions, which stays the same however
    the YAML is laid out."""
    scanner: RuntimeScanner | None
    """The scanner whose results decided every evaluation of the check; null when no scanner decided it."""
    scanner_checks: ScannerChecksRef | None
    """The scanner checks entry, by its digest, that maps the scanner's checks to the assertion; null exactly when no
    scanner decided the check."""
    compiled_digest: Digest | None
    """The digest of the policy module the assertion was compiled into; null exactly when a scanner decided the
    check."""
    compiler: Compiler | None
    """The compiler that compiled the assertion into its policy module; null exactly when a scanner decided the
    check."""
    outcomes: Annotated[list[RuntimeOutcome], Field(min_length=1, max_length=len(RUNTIME_OUTCOMES) * 2)]
    """How the check's evaluations came out: a count for each status, reason and ``about_a_resource`` answer; sorted
    by status, reason, then ``about_a_resource``, each once."""

    @property
    def evaluations(self) -> int:
        return sum(outcome.count for outcome in self.outcomes)

    @property
    def resources(self) -> int:
        """The evaluations of the check about a resource."""
        return sum(outcome.count for outcome in self.outcomes if outcome.about_a_resource)

    @property
    def decided_by_a_scanner(self) -> bool:
        return any(outcome.status_reason not in NO_EVALUATOR_REASONS for outcome in self.outcomes)

    @model_validator(mode="after")
    def _consistent(self) -> RuntimeCheckRow:
        orders = [outcome.order for outcome in self.outcomes]
        if any(earlier >= later for earlier, later in zip(orders, orders[1:], strict=False)):
            raise ValueError("the outcomes of a check are sorted by status, reason and whether about a resource")
        if (self.scanner is None) != (self.scanner_checks is None):
            raise ValueError("a check names its scanner and its scanner checks entry together")
        if (self.scanner is not None) != self.decided_by_a_scanner:
            raise ValueError("a check names a scanner exactly when a scanner's results decided one of its evaluations")
        if self.scanner is not None and any(outcome.status_reason in NO_EVALUATOR_REASONS for outcome in self.outcomes):
            raise ValueError("a check a scanner decided has no evaluation that no evaluator ran for")
        if (self.compiled_digest is None) != (self.compiler is None) or (self.compiler is None) != (
            self.scanner is not None
        ):
            raise ValueError(
                "a check names the module it was compiled into and its compiler exactly when no scanner decided it"
            )
        return self


def _check_rows(rows: Sequence[RuntimeCheckRow]) -> None:
    """Raise ``ValueError`` unless ``rows`` are sorted by assertion id, one row for each assertion."""
    ids = [row.assertion.id for row in rows]
    if not sorted_unique(ids):
        raise ValueError("the checks of a runtime stage are sorted by assertion id, one row for each assertion")


def checks_digest_of(rows: Iterable[RuntimeCheckRow]) -> str:
    """The digest of the set of checks the evaluation files were decided under: for each row in order, the assertion's
    id, version and digest and the digest of its scanner checks entry (none when no scanner decided it)."""
    return digest_of(
        [
            {
                "assertion": row.assertion.model_dump(mode="json"),
                "scanner_checks": None if row.scanner_checks is None else row.scanner_checks.digest,
            }
            for row in rows
        ]
    )


@dataclass(frozen=True)
class RowCounts:
    """What a stage's counts are, worked out from its rows: how its coverage and verdict follow from them."""

    evaluations: int
    status_counts: dict[Status, int]
    evaluator_status_counts: dict[str, dict[Status, int]]
    assertions_evaluated: int
    subjects_per_assertion: dict[str, int]
    no_decision_reasons: dict[str, int]


def row_counts(rows: Sequence[RuntimeCheckRow]) -> RowCounts:
    """The counts of a runtime stage worked out from ``rows``, whose evaluations each stand alone: a runtime stage
    holds one evaluation for each assertion and subject, so an evaluation's verdict is its own status. The number of
    distinct resources that reached a result (``Coverage.subjects_evaluated``) is not among them: a resource may be
    evaluated by several checks, which only the files say."""
    statuses: Counter[Status] = Counter()
    by_engine: dict[str, Counter[Status]] = {}
    reasons: Counter[str] = Counter()
    evaluated = 0
    per_assertion: dict[str, int] = {}
    for row in rows:
        per_assertion[f"{row.assertion.id}@{row.assertion.version}"] = row.resources
        evaluated += any(outcome.status not in NO_DECISION_STATUSES for outcome in row.outcomes)
        for outcome in row.outcomes:
            statuses[outcome.status] += outcome.count
            engine = NO_ENGINE if row.scanner is None else row.scanner.engine
            by_engine.setdefault(engine, Counter())[outcome.status] += outcome.count
            if outcome.status in NO_DECISION_STATUSES and outcome.status_reason is not None:
                reasons[outcome.status_reason] += outcome.count
    return RowCounts(
        evaluations=sum(statuses.values()),
        status_counts={status: statuses[status] for status in STATUSES},
        evaluator_status_counts={
            engine: {status: counts[status] for status in STATUSES} for engine, counts in sorted(by_engine.items())
        },
        assertions_evaluated=evaluated,
        subjects_per_assertion=per_assertion,
        no_decision_reasons=dict(reasons),
    )


def outcomes_counted(counted: Mapping[tuple[Status, str | None, bool], int]) -> list[RuntimeOutcome]:
    """The outcomes of ``counted``, the number of evaluations of each (status, reason, about a resource), sorted."""
    return [
        RuntimeOutcome(status=status, status_reason=reason, about_a_resource=about, count=number)
        for (status, reason, about), number in sorted(
            counted.items(), key=lambda pair: (pair[0][0], pair[0][1] or "", pair[0][2])
        )
    ]


class ListedEvaluationFile(StrictModel):
    """One of the files of evaluations the record lists: its digest and how many evaluations it holds. The record's
    evidence register gives its path and size."""

    digest: Digest
    """The digest of the file of evaluations."""
    count: Annotated[int, Field(ge=1, le=EVALUATIONS_PER_FILE)]
    """How many evaluations the file holds: at least 1, at most 5,000."""


class RuntimeCheckEvaluations(StrictModel):
    """What a runtime check's record says of its evaluations, which are kept in numbered files beside it: who ran them,
    a row for each check the stage had to evaluate (sorted by assertion id), how many evaluations there are in all, and
    the files, in order. Every evaluation is in a file, passes and failures alike; the evaluations that did not pass are
    listed here too, as many as ``failed_or_undecided`` may hold."""

    executor: Executor
    """Who ran the evaluations: a person on a machine, or a pipeline workload."""
    checks: Annotated[list[RuntimeCheckRow], Field(max_length=MAX_CHECKS)]
    """One row for each check the stage had to evaluate, one for each assertion; sorted by assertion id."""
    count: Annotated[int, Field(ge=0, le=MAX_EVALUATIONS)]
    """The total number of evaluations, which equals the sum of the counts of the check rows and of the files."""
    files: Annotated[list[ListedEvaluationFile], Field(max_length=MAX_EVALUATION_FILES)]
    """The numbered files that hold the evaluations, in the order of their numbers, each with its digest and count;
    each file once."""
    failed_or_undecided: Annotated[list[RuntimeEvaluation], Field(max_length=LISTED_EVALUATIONS_MAX_COUNT)]
    """The evaluations that failed or could not be decided, listed here as well as in the files: failures first, then
    those that gave ``error``, ``unknown`` or ``not_evaluated``; the longest start of that order within 2,000
    evaluations and 1 MiB of canonical JSON."""

    @model_validator(mode="after")
    def _consistent(self) -> RuntimeCheckEvaluations:
        _check_rows(self.checks)
        if sum(row.evaluations for row in self.checks) != self.count:
            raise ValueError("the evaluations of a runtime check's rows add up to the count the record gives")
        if sum(each.count for each in self.files) != self.count:
            raise ValueError("the evaluations of a runtime check's files add up to the count the record gives")
        if len({each.digest for each in self.files}) != len(self.files):
            raise ValueError("a runtime check lists each file of evaluations once")
        return self
