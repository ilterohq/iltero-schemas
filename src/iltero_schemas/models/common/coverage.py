"""What a record's verdict is read against, per stage and for the whole record.

Each stage of a record counts its own checks against its own denominator and
reaches its own verdict. The record's top level is never counted again: it is
the stages combined by one rule, so a reader can recompute it and a gap one
stage found can never be cured by another stage's checks.
"""

from __future__ import annotations

from typing import Annotated, Final, Literal

from pydantic import Field, model_validator

from iltero_schemas.models.common.base import StageValue, StrictModel
from iltero_schemas.models.common.coverage_gaps import (
    CHECKED_AFTER_DEPLOYMENT,
    IDENTITY_REASONS,
    MAX_GAPS,
    NOT_IN_THE_READING,
    NOT_IN_THE_READING_OF_A_SELECTED_TYPE,
    PROVIDER_SOURCE_GAP_REASONS,
    READ_BEFORE_THE_APPLIED_IDENTITIES,
    READ_BEFORE_THE_APPLIED_IDENTITIES_OF_A_SELECTED_TYPE,
    SCANNER_RESULT_NOT_REQUIRED,
    UNIT_DOCUMENT_CLAUSES,
    VALUE_ONLY_A_SERVER_SUPPLIES,
    WITHHELD_BY_THE_SERVER_OF_A_SELECTED_TYPE,
    WITHOUT_A_CLOUD_IDENTIFIER_OF_A_SELECTED_TYPE,
    EvaluatorDidNotDecideGap,
    Gap,
    PlanFlagGap,
    PlanIndexGap,
    ProviderSourceGap,
    StateNotReadGap,
    UnitDocumentGap,
    count_of,
    coverage_gap_order,
    postponed_count,
)
from iltero_schemas.models.common.coverage_parts import (
    AssertionsRequired,
    SubjectsInScope,
    SubstitutedInput,
    Truncated,
)
from iltero_schemas.models.common.event_reasons import NO_ENGINE, STATUS_REASONS
from iltero_schemas.models.common.evidence_status import (
    EVALUATOR_ERROR_REASON,
    EXCLUDED_IDENTITY_REASON,
    NO_ASSERTION_DETAIL,
    NO_ASSERTION_REASON,
    NO_RESOURCE_DETAIL,
    NO_RESOURCE_REASON,
    NOT_IN_THE_READING_REASON,
    OWN_CONDITION_REASON,
    PLAN_REASON,
    READ_BEFORE_THE_APPLIED_IDENTITIES_REASON,
    REQUIRED_CHECKS_REASON,
    SCANNER_RESULTS_REASON,
    STATE_DETAIL,
    STATE_REASON,
    SUBSTITUTED_REASON,
    VALUE_ONLY_A_SERVER_SUPPLIES_REASON,
    EvidenceStatus,
    GapReason,
    GapReasonValue,
    evidence_status,
    value_only_a_server_supplies_detail,
)
from iltero_schemas.models.common.fields import Count, Status
from iltero_schemas.models.common.server_held_parts import Engine
from iltero_schemas.models.iac.scanner_evaluator import NO_SCANNER_REPORT

__all__ = [
    "Coverage",
    "EVERY_FAILURE_EXCEPTED",
    "ExceptedReason",
    "IncompleteReason",
    "MAX_SUBSTITUTED_INPUTS",
    "STATUSES",
    "StageOutcome",
    "VERDICT_RANKING",
    "Verdict",
    "VerdictReason",
    "VerdictValue",
    "every_required_check_made",
    "stage_outcome",
    "state_not_read_reason_problem",
    "undecided_count",
]

STATUSES: tuple[Status, ...] = ("pass", "fail", "unknown", "not_applicable", "not_evaluated", "error")
# A verdict: every required check passed, did not apply, was postponed until after the deployment, or is one only a
# scanner can decide that the run did not require a scanner result for, or needs a value only a server supplies in a run
# no server opened where another check passed (``met``); a required check failed
# (``not_met``); a required check could not be decided (``undecided``); or the stage could not make every required
# check (``incomplete``). A required check is an assertion the stage was required to evaluate, about a subject in scope.
VerdictValue = Literal["met", "not_met", "undecided", "incomplete"]
# Why a verdict is incomplete: a required check was not evaluated (a required assertion with no evaluation, a check
# not evaluated, a truncated list, a state not read, a resource of a type an assertion of the stage selects that its
# checks could not see: ``every_required_check_made``), or an evaluator ended in an error.
IncompleteReason = Literal["not_evaluated", "evaluator_failed"]
# Why a verdict is ``not_met`` although nothing else is open: every failed check is one an exception the server served
# covers in full (``Coverage.failed_checks_excepted``). The checks did not pass: their results stay ``fail``.
ExceptedReason = Literal["every_failure_excepted"]
EVERY_FAILURE_EXCEPTED: Final[ExceptedReason] = "every_failure_excepted"
VerdictReason = IncompleteReason | ExceptedReason
# Every verdict a stage or a record may give, with its reason, from the one that wins to the one that loses when
# several stages fold into one: a failure no exception covers is never hidden by a gap, a gap or an undecided check is
# never hidden by failures exceptions cover, and the evidence status still says when a required check was not made
# (``REQUIRED_CHECKS_REASON``).
VERDICT_RANKING: tuple[tuple[VerdictValue, VerdictReason | None], ...] = (
    ("not_met", None),
    ("incomplete", "not_evaluated"),
    ("incomplete", "evaluator_failed"),
    ("undecided", None),
    ("not_met", EVERY_FAILURE_EXCEPTED),
    ("met", None),
)


# More inputs than a configuration reads from other units, and few enough that a record stays small.
MAX_SUBSTITUTED_INPUTS = 256


class Verdict(StrictModel):
    """A verdict, why it is incomplete when it is, and where it came from.

    A stage's verdict follows from that stage's own status counts (``status_counts``). A record's is the verdict of the
    stage that wins when the record combines its stages (``stage_precedence``), and names that stage. From the verdict
    that wins to the one that loses: ``not_met``; ``incomplete`` with the reason ``not_evaluated``; ``incomplete`` with
    the reason ``evaluator_failed``; ``undecided``; ``not_met`` with the reason ``every_failure_excepted``; ``met``.
    """

    value: VerdictValue
    """The verdict: ``met``, every required check passed, did not apply, was postponed until after the deployment,
    is one that only a scanner can decide, no scanner decided, and the run did not require a scanner result for (the
    evidence then has gaps: ``checks_no_scanner_decided``), or is one Iltero ships that needs a value only a server
    supplies, in a run no server opened where at least one check passed (the evidence then has gaps:
    ``value_only_a_server_supplies``). A check whose own condition was not evaluated can have
    passed on a scanner's result alone (the evidence then has gaps: ``own_condition_not_evaluated``);
    ``not_met``, a required check failed; ``undecided``, a required check could not be decided; ``incomplete``, not
    every required check was made, or an evaluator ended in an error."""
    reason: VerdictReason | None
    """Why the verdict is ``incomplete`` (``not_evaluated`` or ``evaluator_failed``), or ``every_failure_excepted``
    for a ``not_met`` verdict whose every failed check an exception the server served covers in full; null
    otherwise."""
    computed_from: Literal["status_counts", "stage_precedence"]
    """How the verdict was reached: ``status_counts``, from a stage's own status counts; ``stage_precedence``, from
    the stage that wins when a record combines its stages."""
    stage: StageValue | None
    """The stage a record's combined verdict was taken from; null for a verdict a stage reached from its own
    counts."""

    @model_validator(mode="after")
    def _one_meaning(self) -> Verdict:
        if (self.value, self.reason) not in VERDICT_RANKING:
            raise ValueError(
                "a verdict names its reason exactly when it is incomplete, or not_met with every failure excepted"
            )
        if (self.stage is None) != (self.computed_from == "status_counts"):
            raise ValueError("a verdict names its stage exactly when it was taken from a stage")
        return self

    @property
    def rank(self) -> int:
        """Where the verdict, with its reason, comes in ``VERDICT_RANKING``."""
        return VERDICT_RANKING.index((self.value, self.reason))


class Coverage(StrictModel):
    """The denominator every verdict is read against."""

    subjects_in_scope: SubjectsInScope
    """The subjects the stage's checks are counted against, and how they were counted."""
    subjects_evaluated: Count
    """How many different subjects at least one required assertion reached a result about; a result is any status
    except ``not_evaluated`` and ``error``. A record's combined coverage gives its first stage's count."""
    assertions_required: AssertionsRequired
    """The assertions the stage was required to evaluate."""
    assertions_evaluated: Count
    """How many required assertions reached a result, including one that found no subject in scope; a result is any
    status except ``not_evaluated`` and ``error``."""
    subjects_per_assertion: dict[str, Count]
    """For each required assertion with an evaluation, under the key ``<id>@<version>``, how many different subjects it
    was evaluated about; 0 for one that found no subject in scope."""
    status_counts: dict[Status, Count]
    """How many evaluations ended in each status, naming every status: ``pass``, ``fail``, ``unknown``,
    ``not_applicable``, ``not_evaluated`` and ``error``. An evaluation is the combined result of every evaluator for
    one assertion and one subject."""
    failed_checks_excepted: Count
    """How many of the stage's failed checks an exception the server served covers in full; they still count as
    ``fail``. 0 at a stage that applies no served exceptions."""
    evaluator_status_counts: dict[Engine, dict[Status, Count]]
    """Each evaluator's own results before they are combined, by engine (``none`` for evaluations no evaluator ran),
    each naming every status: one for each event the evaluator gave, so they add up to the stage's events, not to its
    evaluations. Only an evaluator that gave an event is listed. The verdict does not read these counts."""
    evaluations: Count
    """How many evaluations the stage made, one for each assertion and subject, which equals the sum of the status
    counts."""
    gaps: Annotated[list[Gap], Field(max_length=MAX_GAPS)]
    """What the stage could not check, each gap once, in a fixed order of their kinds, then by plan index or by name.
    A record's combined coverage lists each stage's gaps, stage by stage, each naming its stage."""
    truncated: Truncated
    """Whether the stage's list of evaluations was cut short, and why."""
    sampled: bool
    """Whether the stage evaluated only a sample of the subjects in scope instead of every one; a record's combined
    coverage is sampled when any of its stages is."""
    substituted_inputs: Annotated[list[SubstitutedInput], Field(max_length=MAX_SUBSTITUTED_INPUTS)]
    """The inputs the stage could not read, which its tool replaced with placeholders. A stage that lists any gives
    evidence with gaps; its verdict still follows its checks."""

    @model_validator(mode="after")
    def _counts_are_complete(self) -> Coverage:
        replaced = [(entry.kind, entry.source, entry.stage) for entry in self.substituted_inputs]
        if len(set(replaced)) != len(replaced):
            raise ValueError("a substituted input is listed once")
        if any(entry.stage is None for entry in self.substituted_inputs):
            sources = [entry.source for entry in self.substituted_inputs]
            if sources != sorted(sources):
                raise ValueError("a stage's substituted inputs are sorted by source")
        if set(self.status_counts) != set(STATUSES):
            raise ValueError(f"status_counts names every status: {', '.join(STATUSES)}")
        if sum(self.status_counts.values()) != self.evaluations:
            raise ValueError("the status counts add up to the number of evaluations")
        if self.failed_checks_excepted > self.status_counts["fail"]:
            raise ValueError("a stage counts no more failed checks as excepted than it has failed checks")
        self._check_evaluator_status_counts()
        # The next check covers this one too, and this one names the postponed checks alone.
        if postponed_count(self.gaps) > self.status_counts["unknown"]:
            raise ValueError(f"a stage counts no more checks as {CHECKED_AFTER_DEPLOYMENT} than it left unknown")
        if (
            postponed_count(self.gaps) + count_of(self.gaps, VALUE_ONLY_A_SERVER_SUPPLIES)
            > self.status_counts["unknown"]
        ):
            raise ValueError(
                f"a stage counts no more checks as {CHECKED_AFTER_DEPLOYMENT} and {VALUE_ONLY_A_SERVER_SUPPLIES} "
                "together than it left unknown"
            )
        if count_of(self.gaps, SCANNER_RESULT_NOT_REQUIRED) > self.status_counts["not_evaluated"]:
            raise ValueError(
                f"a stage counts no more checks as {SCANNER_RESULT_NOT_REQUIRED} than it left not evaluated"
            )
        self._check_gap_order()
        self._check_provider_source_gaps()
        gaps = {(gap.kind, gap.plan_index) for gap in self.gaps if isinstance(gap, PlanIndexGap)}
        excluded = {(e.reason, e.plan_index) for e in self.subjects_in_scope.excluded if e.reason in IDENTITY_REASONS}
        if gaps != excluded:
            raise ValueError(
                "the identity gaps name, once each, the resources the scope excludes for their identity, by the same "
                "reason"
            )
        return self

    def _check_gap_order(self) -> None:
        """Each stage's gaps are listed once each, in the order ``sorted_coverage_gaps`` gives."""
        places: dict[str | None, list[tuple[int, int, str, str, str]]] = {}
        for gap in self.gaps:
            places.setdefault(gap.stage, []).append(coverage_gap_order(gap))
        if any(listed != sorted(set(listed)) for listed in places.values()):
            raise ValueError(
                "a stage lists each gap once, in the fixed order of their kinds, then by plan index or by name"
            )

    def _check_provider_source_gaps(self) -> None:
        """A stage lists provider source gaps only when it counted the plan's resources, and they count at most the
        resources in scope; a record's combined coverage lists each stage's."""
        own = [gap for gap in self.gaps if isinstance(gap, ProviderSourceGap) and gap.stage is None]
        if own and self.subjects_in_scope.counted_from != "plan_resource_enumeration":
            raise ValueError("only a stage that counted the plan's resources lists a provider source gap")
        if sum(gap.count for gap in own) > self.subjects_in_scope.value:
            raise ValueError("a stage's provider source gaps count no more resources than it has in scope")

    def _check_evaluator_status_counts(self) -> None:
        """Each evaluator listed names every status and gave at least one evaluation; how many it gave is checked
        against the stage's events (``stage_counts.evaluator_status_counts``)."""
        counts = self.evaluator_status_counts
        if any(set(statuses) != set(STATUSES) for statuses in counts.values()):
            raise ValueError(f"each evaluator's status counts name every status: {', '.join(STATUSES)}")
        if any(sum(statuses.values()) == 0 for statuses in counts.values()):
            raise ValueError("an evaluator's status counts are listed only for an evaluator that gave an evaluation")


class StageOutcome(StrictModel):
    """One stage's own count and verdict, as the stage reached them."""

    coverage: Coverage
    """What the stage's verdict is read against: its counts of subjects, assertions and results."""
    verdict: Verdict
    """The verdict the stage reached from its own counts."""
    evidence_status: EvidenceStatus
    """Whether the evidence the stage gives is complete, with the reasons when it is not."""


def state_not_read_reason_problem(index: int) -> tuple[str, str]:
    """The integrity problem of event ``index`` giving a state not read as its reason where the record shows none."""
    return (
        f"events.{index}.evaluation.status_reason",
        "says the state after the apply was not read, but the record does not say so",
    )


def _unseen_resources_detail(coverage: Coverage) -> str | None:
    """The clause for the resources of a type an assertion of the stage selects that its checks could not see, or None
    when there are none."""
    gaps = coverage.gaps
    not_named = count_of(gaps, NOT_IN_THE_READING_OF_A_SELECTED_TYPE)
    read_before = count_of(gaps, READ_BEFORE_THE_APPLIED_IDENTITIES_OF_A_SELECTED_TYPE)
    without = count_of(gaps, WITHOUT_A_CLOUD_IDENTIFIER_OF_A_SELECTED_TYPE)
    withheld = count_of(gaps, WITHHELD_BY_THE_SERVER_OF_A_SELECTED_TYPE)
    total = not_named + read_before + without + withheld
    if not total:
        return None
    return (
        f"{total} {'resource' if total == 1 else 'resources'} of a type an assertion of the stage selects "
        f"{'was' if total == 1 else 'were'} not checked: {not_named} not named by the reading, {read_before} bound "
        f"after the reading was made, {without} without a cloud identifier, {withheld} withheld by the server "
        "because another stack, environment or unit claims them"
    )


def _required_checks_missing(coverage: Coverage) -> str | None:
    """Why the stage did not make every required check, or None when it made them all.

    A required check is one required assertion about one subject in scope. One that no scanner decided, and that the run
    did not need a scanner to decide (``SCANNER_RESULT_NOT_REQUIRED``), is not missing. An assertion that ran and found
    no subject in scope made all of its checks: it had none to make. A resource of a type an assertion of the stage
    selects that the stage's checks could not see (``_unseen_resources_detail``) is a check not made, whatever else is
    missing; its clause follows an earlier reason, joined with "; ".
    """
    counts = coverage.status_counts
    required = coverage.assertions_required.value
    with_evaluations = len(coverage.subjects_per_assertion)
    not_required = count_of(coverage.gaps, SCANNER_RESULT_NOT_REQUIRED)
    not_evaluated = counts["not_evaluated"] - not_required
    detail: str | None = None
    if with_evaluations < required:
        detail = f"{required - with_evaluations} of {required} required assertions have no evaluation"
    elif not_evaluated:
        detail = f"{not_evaluated} of {coverage.evaluations} required checks were not evaluated"
        if not_required:
            detail += f", besides {not_required} that the run did not require a scanner result for"
    elif coverage.truncated.value:
        detail = "the list of evaluations was cut short"
    document_gaps = [gap.kind for gap in coverage.gaps if isinstance(gap, UnitDocumentGap)]
    clauses = [UNIT_DOCUMENT_CLAUSES[kind] for kind in UNIT_DOCUMENT_CLAUSES if kind in document_gaps]
    return "; ".join(part for part in (detail, _unseen_resources_detail(coverage), *clauses) if part) or None


def every_required_check_made(coverage: Coverage) -> bool:
    """Whether the stage made every required check and read the state after the apply wherever it should have: the
    condition that keeps its verdict from being ``incomplete`` with ``not_evaluated``."""
    return _required_checks_missing(coverage) is None and not any(
        isinstance(gap, StateNotReadGap) for gap in coverage.gaps
    )


def undecided_count(coverage: Coverage) -> int:
    """How many of a stage's checks are open and keep it from being met. An unknown check is not one of them when it is
    postponed until after the deployment, which decides it later, or when it needs a value only a server supplies and at
    least one check of the stage passed: a stage where no check passed has decided nothing. ``coverage`` is one stage's,
    never a record's combined one, whose passed checks may be another stage's."""
    counts = coverage.status_counts
    needs_a_server = count_of(coverage.gaps, VALUE_ONLY_A_SERVER_SUPPLIES) if counts["pass"] else 0
    return counts["unknown"] - postponed_count(coverage.gaps) - needs_a_server


def _stage_verdict(coverage: Coverage) -> tuple[VerdictValue, VerdictReason | None]:
    """The verdict the stage's counts call for."""
    counts = coverage.status_counts
    if counts["fail"] > coverage.failed_checks_excepted:
        return "not_met", None
    if not every_required_check_made(coverage):
        return "incomplete", "not_evaluated"
    if counts["error"]:
        return "incomplete", "evaluator_failed"
    if undecided_count(coverage):
        return "undecided", None
    return ("not_met", EVERY_FAILURE_EXCEPTED) if counts["fail"] else ("met", None)


# The evaluators a check's own condition names when it was not evaluated: the policy evaluator, or none when none ran.
_OWN_CONDITION_ENGINES = frozenset({"opa", NO_ENGINE})
# Why a check's own condition was not evaluated. A check with no scanner report has no condition of its own.
_OWN_CONDITION_REASONS = STATUS_REASONS["not_evaluated"] - {NO_SCANNER_REPORT}


def stage_outcome(coverage: Coverage) -> StageOutcome:
    """A stage's verdict and evidence status, from its own counts by the one rule every reader can recompute.

    The verdict: ``not_met`` whenever a required check failed that no exception the server served covers in full;
    otherwise ``incomplete`` when it could not make every required check (``not_evaluated``, which a state after the
    apply that was not read also gives) or an evaluator ended in an error (``evaluator_failed``); then ``undecided``
    for a check it could not decide; then ``not_met`` with ``every_failure_excepted`` when checks failed and served
    exceptions cover every one; otherwise ``met``.

    The evidence has gaps for every reason that holds, listed in the order of ``GAP_REASON_PRECEDENCE``: an evaluator
    ended in an error, even one another evaluator's verdict on the same assertion and subject outweighed; the state
    after the apply was not read; a required check was not made, whatever the verdict, so a failure never hides a
    missing check; no scanner decided checks only scanners decide, and the run required none that was sure to; a check's
    own condition was not evaluated and another evaluator gave the check its result; the plan does not say it is
    complete; inputs were replaced with placeholders; plan resources were left out of scope for their identity;
    resources in scope come from a provider with no resource categories, or from a source its provider's category table
    was not reviewed against; checks need a value only a server supplies, and no server opened the run; no required
    assertion found a subject in scope and every evaluation without a subject says it applied to nothing; or the stage
    was required to evaluate no assertion. Only the first three change the verdict. Deferred changes, related copies
    left out, settings matched by inference and unresolved references are listed in the coverage only: they give no
    reason.
    """
    value, incomplete = _stage_verdict(coverage)
    errors = coverage.status_counts["error"]
    plan = next((gap for gap in coverage.gaps if isinstance(gap, PlanFlagGap) and gap.kind == "plan_incomplete"), None)
    substituted = len(coverage.substituted_inputs)
    # Each reason that holds for the stage, with its detail.
    holding: dict[GapReasonValue, str] = {}
    outweighed = sum(
        gap.count
        for gap in coverage.gaps
        if isinstance(gap, EvaluatorDidNotDecideGap) and gap.reason in STATUS_REASONS["error"]
    )
    if errors:
        holding[EVALUATOR_ERROR_REASON] = f"{errors} of {coverage.evaluations} evaluations ended in an evaluator error"
    elif outweighed:
        holding[EVALUATOR_ERROR_REASON] = (
            f"evaluator errors outweighed by another evaluator's verdict on the same assertion: {outweighed}"
        )
    if any(isinstance(gap, StateNotReadGap) for gap in coverage.gaps):
        holding[STATE_REASON] = STATE_DETAIL
    if (missing := _required_checks_missing(coverage)) is not None:
        holding[REQUIRED_CHECKS_REASON] = missing
    not_required = count_of(coverage.gaps, SCANNER_RESULT_NOT_REQUIRED)
    if not_required:
        holding[SCANNER_RESULTS_REASON] = (
            f"no scanner decided {not_required} {'check' if not_required == 1 else 'checks'} that only a scanner can "
            f"decide, and the run did not require a scanner result for {'it' if not_required == 1 else 'them'}"
        )
    needs_a_server = count_of(coverage.gaps, VALUE_ONLY_A_SERVER_SUPPLIES)
    if needs_a_server:
        holding[VALUE_ONLY_A_SERVER_SUPPLIES_REASON] = value_only_a_server_supplies_detail(needs_a_server)
    own = sum(
        gap.count
        for gap in coverage.gaps
        if isinstance(gap, EvaluatorDidNotDecideGap)
        and gap.engine in _OWN_CONDITION_ENGINES
        and gap.reason in _OWN_CONDITION_REASONS
    )
    if own:
        holding[OWN_CONDITION_REASON] = (
            "1 check's own condition was not evaluated, so its result comes only from a scanner"
            if own == 1
            else f"{own} checks' own conditions were not evaluated, so their results come only from scanners"
        )
    if plan is not None:
        holding[PLAN_REASON] = (
            "the plan says it is incomplete" if plan.value is False else "the plan does not say it is complete"
        )
    if substituted:
        holding[SUBSTITUTED_REASON] = f"upstream inputs replaced with placeholders: {substituted}"
    excluded = sum(isinstance(gap, PlanIndexGap) for gap in coverage.gaps)
    if excluded:
        holding[EXCLUDED_IDENTITY_REASON] = (
            f"{excluded} plan {'resource was' if excluded == 1 else 'resources were'} left out of scope for "
            f"{'its' if excluded == 1 else 'their'} identity"
        )
    for gap_kind, (gap_reason, detail) in PROVIDER_SOURCE_GAP_REASONS.items():
        gaps = [gap for gap in coverage.gaps if isinstance(gap, ProviderSourceGap) and gap.kind == gap_kind]
        if gaps:
            count = sum(gap.count for gap in gaps)
            holding[gap_reason] = detail.format(
                count=count,
                resources="resource" if count == 1 else "resources",
                sources=len(gaps),
                source_word="source" if len(gaps) == 1 else "sources",
            )
    missed = count_of(coverage.gaps, NOT_IN_THE_READING, NOT_IN_THE_READING_OF_A_SELECTED_TYPE)
    if missed:
        holding[NOT_IN_THE_READING_REASON] = (
            f"{missed} {'resource' if missed == 1 else 'resources'} a tracked change bound in the unit "
            f"{'is' if missed == 1 else 'are'} not among those the reading named"
        )
    uncompared = count_of(
        coverage.gaps, READ_BEFORE_THE_APPLIED_IDENTITIES, READ_BEFORE_THE_APPLIED_IDENTITIES_OF_A_SELECTED_TYPE
    )
    if uncompared:
        holding[READ_BEFORE_THE_APPLIED_IDENTITIES_REASON] = (
            f"the reading was made before the applied identities document of the unit was recorded, so "
            f"{uncompared} {'resource' if uncompared == 1 else 'resources'} it binds could not be compared with it"
        )
    per_assertion = coverage.subjects_per_assertion.values()
    # Every evaluation without a subject is one that applied to nothing: one that could not be made says otherwise.
    if per_assertion and not any(per_assertion) and coverage.status_counts["not_applicable"] == coverage.evaluations:
        holding[NO_RESOURCE_REASON] = NO_RESOURCE_DETAIL
    if coverage.assertions_required.value == 0:
        holding[NO_ASSERTION_REASON] = NO_ASSERTION_DETAIL
    status = evidence_status(GapReason(reason=reason, stage=None, detail=detail) for reason, detail in holding.items())
    verdict = Verdict(value=value, reason=incomplete, computed_from="status_counts", stage=None)
    return StageOutcome(coverage=coverage, verdict=verdict, evidence_status=status)
