"""Whether the evidence behind a verdict is whole, and every reason it has gaps.

A stage's evidence has gaps when a reason below holds for it; a record's has gaps when any stage's has, or when a
reason only a record can hold holds for it. The status lists every reason that holds, in the order of
``GAP_REASON_PRECEDENCE``: the first is the leading one, and none is hidden behind it.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Annotated, Final, Literal

from pydantic import AfterValidator, Field, model_validator

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.base import StageValue, StrictModel
from iltero_schemas.models.common.fields import plain_text

__all__ = [
    "DETAIL_MAX_LENGTH",
    "EVALUATOR_ERROR_REASON",
    "EXCLUDED_IDENTITY_REASON",
    "EvidenceStatus",
    "GAP_REASON_PRECEDENCE",
    "GapReason",
    "GapReasonValue",
    "MAX_GAP_REASONS",
    "NOT_IN_THE_READING_REASON",
    "NO_ASSERTION_DETAIL",
    "NO_ASSERTION_REASON",
    "NO_RESOURCE_CATEGORIES_DETAIL",
    "NO_RESOURCE_CATEGORIES_REASON",
    "NO_RESOURCE_DETAIL",
    "NO_RESOURCE_REASON",
    "OPEN_CHECKS_REASON",
    "OWN_CONDITION_REASON",
    "PLAN_REASON",
    "READ_BEFORE_THE_APPLIED_IDENTITIES_REASON",
    "REQUIRED_CHECKS_REASON",
    "SCANNER_RESULTS_REASON",
    "STAGE_NOT_REPORTED_REASON",
    "STATE_DETAIL",
    "STATE_REASON",
    "SUBSTITUTED_REASON",
    "UNREVIEWED_DETAIL",
    "UNREVIEWED_SOURCE_REASON",
    "VALUE_ONLY_A_SERVER_SUPPLIES_REASON",
    "evidence_status",
    "value_only_a_server_supplies_detail",
]

# Long enough for a stage name and a sentence about what stopped it.
DETAIL_MAX_LENGTH = 1024

# Why the evidence of a stage whose checks ended in an evaluator error has gaps.
EVALUATOR_ERROR_REASON: Final = "required_policy_evaluation_failed"
# Why the evidence of a stage that did not read the state after the apply has gaps.
STATE_REASON: Final = "state_not_read"
STATE_DETAIL: Final = "the state after the apply was not read, so no outcome of the apply was held to it"
# Why a record's evidence has gaps when a stage it expects did not report while a later stage did, such as an approval
# gate that never ran before the deployment. Only a record holds it, never a stage.
STAGE_NOT_REPORTED_REASON: Final = "expected_stage_not_reported"
# Why the evidence of a stage that did not make every required check has gaps, whatever its verdict: a failed check
# no served exception covers makes the verdict ``not_met``, and this reason still says checks are missing.
REQUIRED_CHECKS_REASON: Final = "required_checks_not_evaluated"
# Why the evidence of a plan stage has gaps when no scanner decided checks only scanners decide, and the run required no
# scanner that was sure to (``coverage_gaps.SCANNER_RESULT_NOT_REQUIRED``). It does not make the stage incomplete.
SCANNER_RESULTS_REASON: Final = "checks_no_scanner_decided"
# Why the evidence of a local run's plan stage has gaps when checks of assertions this package ships stayed unknown
# because they need a value only a server supplies (``coverage_gaps.VALUE_ONLY_A_SERVER_SUPPLIES``). It comes after
# every reason a person can act on in the run, since most local runs that check such an assertion give it.
VALUE_ONLY_A_SERVER_SUPPLIES_REASON: Final = "value_only_a_server_supplies"
# Why the evidence of a stage has gaps when the own condition of a check was not evaluated, such as when Iltero had no
# policy evaluator to run, and a scanner gave the check its result
# (``coverage_gaps.EvaluatorDidNotDecideGap``). It does not change the verdict.
OWN_CONDITION_REASON: Final = "own_condition_not_evaluated"
# Why a record's evidence has gaps while a check its plan stage postponed has not been settled: it stopped before
# post-verify (``models.iac.postponed_checks``). Only a record holds it, never a stage.
OPEN_CHECKS_REASON: Final = "checks_postponed_until_after_the_deployment"
# Why the evidence of a stage whose plan does not say it is complete has gaps.
PLAN_REASON: Final = "plan_not_complete"
# Why the evidence of a stage that read placeholders for upstream state has gaps.
SUBSTITUTED_REASON: Final = "upstream_state_unavailable"
# Why the evidence of a stage that left plan resources out of scope for their identity has gaps: their identity was
# redacted or cannot be named, so no assertion could check them (``coverage.PlanIndexGap``).
EXCLUDED_IDENTITY_REASON: Final = "plan_resources_excluded_for_their_identity"
# Why the evidence of a stage has gaps when resources in scope come from a provider with no list of resource categories
# a selector can name, so no check that selects by category can reach them (``coverage.ProviderSourceGap``).
NO_RESOURCE_CATEGORIES_REASON: Final = "provider_has_no_resource_categories"
# Why the evidence of a stage has gaps when resources in scope come from a source other than those a provider's category
# table was reviewed against, such as a fork of the same name: checks reach them, but the table may not describe them.
UNREVIEWED_SOURCE_REASON: Final = "provider_source_not_reviewed"
# What each of those two reasons says, from the gaps' counts.
NO_RESOURCE_CATEGORIES_DETAIL: Final = (
    "{count} plan {resources} in scope from {sources} provider {source_word} "
    "with no resource categories a check can name"
)
UNREVIEWED_DETAIL: Final = (
    "{count} plan {resources} in scope from {sources} provider {source_word} no reviewed category table describes"
)
# Why the evidence of a stage none of whose required assertions found a subject in scope has gaps: every check ran and
# found nothing to check, so the verdict says nothing about any resource.
NO_RESOURCE_REASON: Final = "no_resource_in_scope_for_any_check"
NO_RESOURCE_DETAIL: Final = "no required assertion had a subject in scope"
# Why the evidence of a stage that was required to evaluate no assertion has gaps.
NO_ASSERTION_REASON: Final = "no_assertion_required"
NO_ASSERTION_DETAIL: Final = "the stage was required to evaluate no assertion"
# Why the evidence of a runtime stage has gaps when resources a tracked change bound in its unit are not among those its
# reading named: a check cannot fail a resource the reading never named (``coverage_gaps.NOT_IN_THE_READING``).
NOT_IN_THE_READING_REASON: Final = "resources_not_in_the_reading"
# Why the evidence of a runtime stage has gaps when its reading was made before the applied identities document of its
# unit was recorded, so the reading could not be compared with what the document binds
# (``coverage_gaps.READ_BEFORE_THE_APPLIED_IDENTITIES``).
READ_BEFORE_THE_APPLIED_IDENTITIES_REASON: Final = "read_before_the_applied_identities"
# Every reason a stage's or a record's evidence has gaps, the leading one first.
GapReasonValue = Literal[
    "required_policy_evaluation_failed",
    "state_not_read",
    "expected_stage_not_reported",
    "required_checks_not_evaluated",
    "checks_no_scanner_decided",
    "checks_postponed_until_after_the_deployment",
    "own_condition_not_evaluated",
    "plan_not_complete",
    "upstream_state_unavailable",
    "plan_resources_excluded_for_their_identity",
    "provider_has_no_resource_categories",
    "provider_source_not_reviewed",
    "resources_not_in_the_reading",
    "read_before_the_applied_identities",
    "value_only_a_server_supplies",
    "no_resource_in_scope_for_any_check",
    "no_assertion_required",
]
GAP_REASON_PRECEDENCE: tuple[GapReasonValue, ...] = (
    EVALUATOR_ERROR_REASON,
    STATE_REASON,
    STAGE_NOT_REPORTED_REASON,
    REQUIRED_CHECKS_REASON,
    SCANNER_RESULTS_REASON,
    OPEN_CHECKS_REASON,
    OWN_CONDITION_REASON,
    PLAN_REASON,
    SUBSTITUTED_REASON,
    EXCLUDED_IDENTITY_REASON,
    NO_RESOURCE_CATEGORIES_REASON,
    UNREVIEWED_SOURCE_REASON,
    NOT_IN_THE_READING_REASON,
    READ_BEFORE_THE_APPLIED_IDENTITIES_REASON,
    VALUE_ONLY_A_SERVER_SUPPLIES_REASON,
    NO_RESOURCE_REASON,
    NO_ASSERTION_REASON,
)
# Every reason for every stage of the lifecycle, and the record's own: more than any record can list.
MAX_GAP_REASONS = len(GAP_REASON_PRECEDENCE) * (len(Stage) + 1)


class GapReason(StrictModel):
    """One reason the evidence has gaps: which, the stage it holds for, and what it found.

    ``stage`` is null in a stage's own status, which names no stage, and in a reason that holds for the record as a
    whole (``checks_postponed_until_after_the_deployment``). A record's status names the stage of every other reason:
    the stage the reason came from, or the stage that did not report.
    """

    reason: GapReasonValue
    """Why the evidence has a gap, as one of a fixed list of reason codes, such as ``state_not_read`` or
    ``plan_not_complete``."""
    stage: StageValue | None
    """The stage the reason holds for: the stage it came from, or the stage that did not report. Null in a stage's own
    status, and for a reason that holds for the record as a whole."""
    detail: Annotated[str, Field(min_length=1, max_length=DETAIL_MAX_LENGTH), AfterValidator(plain_text)]
    """A short plain sentence saying what was found for the reason, such as how many checks were not evaluated."""


def _gap_order(gap: GapReason) -> int:
    """Where ``gap`` comes among the reasons of one status: by its reason's place in ``GAP_REASON_PRECEDENCE``."""
    return GAP_REASON_PRECEDENCE.index(gap.reason)


def _sorted_gaps(gaps: Iterable[GapReason]) -> list[GapReason]:
    """``gaps`` in the order a status lists them: by reason, and in the order given for one reason (stage order)."""
    return sorted(gaps, key=_gap_order)


class EvidenceStatus(StrictModel):
    """Whether the evidence behind the verdict is whole (``whole``) or has gaps (``has_gaps``), and every reason it has
    gaps, the leading one first. Every cause also stays listed in the coverage: its gaps, its substituted inputs and
    its error count."""

    value: Literal["whole", "has_gaps"]
    """Whether the evidence behind the verdict is ``whole`` or ``has_gaps``; it has gaps exactly when at least one
    reason is listed."""
    reasons: Annotated[list[GapReason], Field(max_length=MAX_GAP_REASONS)]
    """Every reason the evidence has gaps, in a fixed order of reasons with the leading one first, each once for each
    stage it holds for; empty when the evidence is whole."""

    @model_validator(mode="after")
    def _one_meaning(self) -> EvidenceStatus:
        if (self.value == "has_gaps") != bool(self.reasons):
            raise ValueError("the evidence has gaps exactly when the status lists a reason")
        if [_gap_order(gap) for gap in self.reasons] != sorted(_gap_order(gap) for gap in self.reasons):
            raise ValueError("the reasons are in the order of GAP_REASON_PRECEDENCE")
        keys = [(gap.reason, gap.stage) for gap in self.reasons]
        if len(set(keys)) != len(keys):
            raise ValueError("each reason is listed once for each stage it holds for")
        return self

    @property
    def leading_reason(self) -> GapReasonValue | None:
        """The reason listed first, the leading one, or None when the evidence is whole."""
        return self.reasons[0].reason if self.reasons else None


def evidence_status(gaps: Iterable[GapReason]) -> EvidenceStatus:
    """The status that lists ``gaps``, sorted: whole when there is none."""
    ordered = _sorted_gaps(gaps)
    return EvidenceStatus(value="has_gaps" if ordered else "whole", reasons=ordered)


def value_only_a_server_supplies_detail(count: int) -> str:
    """What the reason ``value_only_a_server_supplies`` says of the ``count`` checks it stands for."""
    if count == 1:
        return "1 check needs a value only a server supplies, and no server opened this run, so it was not decided"
    return (
        f"{count} checks need a value only a server supplies, and no server opened this run, so they were not decided"
    )
