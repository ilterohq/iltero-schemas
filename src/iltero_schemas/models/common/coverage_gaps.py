"""The gaps a stage's coverage lists: what the stage could not check, each in its own shape.

A gap names what is missing from what a stage evaluated: a plan flag that is not true, a plan resource whose identity
was redacted or cannot be named, a count of one kind of thing missing, an applied identities document a runtime stage
did not have or had only an older one of, the state after the apply that was not read, an evaluator that did not
decide, or resources from a provider source no check reaches as reviewed.

A stage lists each gap once and in one order (``sorted_coverage_gaps``), so two writers list one stage's
gaps the same way.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from types import MappingProxyType
from typing import Annotated, Final, Literal, get_args

from pydantic import AfterValidator, Field

from iltero_schemas.models.common.base import StageValue, StrictModel
from iltero_schemas.models.common.event_reasons import STATUS_REASONS
from iltero_schemas.models.common.evidence_status import (
    NO_RESOURCE_CATEGORIES_DETAIL,
    NO_RESOURCE_CATEGORIES_REASON,
    UNREVIEWED_DETAIL,
    UNREVIEWED_SOURCE_REASON,
    GapReasonValue,
)
from iltero_schemas.models.common.fields import MOST_STAGES_OF_AN_ACTIVITY, Count, Identifier
from iltero_schemas.models.common.server_held_parts import ENGINES, Engine
from iltero_schemas.models.common.size_limits import MAX_RESOURCES
from iltero_schemas.models.common.unknown_markers import NotReported

__all__ = [
    "APPLIED_IDENTITIES_OLDER_THAN_THE_LATEST_APPLY",
    "CHECKED_AFTER_DEPLOYMENT",
    "COUNT_GAP_KINDS",
    "COVERAGE_GAP_KIND_GROUPS",
    "CountGap",
    "EvaluatorDidNotDecideGap",
    "Gap",
    "IDENTITY_REASONS",
    "IdentityReason",
    "MAX_GAPS",
    "NOT_IN_THE_READING",
    "NOT_IN_THE_READING_OF_A_SELECTED_TYPE",
    "NO_APPLIED_IDENTITIES_FOR_THE_UNIT",
    "NO_DECISION_REASON_GAP_KINDS",
    "PROVIDER_SOURCE_GAP_KINDS",
    "PROVIDER_SOURCE_GAP_REASONS",
    "PlanFlagGap",
    "PlanIndexGap",
    "ProviderSourceGap",
    "ProviderSourceGapKind",
    "READ_BEFORE_THE_APPLIED_IDENTITIES",
    "READ_BEFORE_THE_APPLIED_IDENTITIES_OF_A_SELECTED_TYPE",
    "SCANNER_RESULT_NOT_REQUIRED",
    "SELECTED_TYPE_GAP_KINDS",
    "SETTINGS_MATCHED_BY_INFERENCE",
    "StateNotReadGap",
    "UNIT_DOCUMENT_CLAUSES",
    "UNIT_DOCUMENT_GAP_KINDS",
    "UnitDocumentGap",
    "VALUE_ONLY_A_SERVER_SUPPLIES",
    "WITHHELD_BY_THE_SERVER_OF_A_SELECTED_TYPE",
    "WITHOUT_A_CLOUD_IDENTIFIER_OF_A_SELECTED_TYPE",
    "count_of",
    "coverage_gap_order",
    "postponed_count",
    "sorted_coverage_gaps",
]

# The reasons that are also gaps: a resource left out for its identity is a gap in what the stage could check.
IdentityReason = Literal["identity_redacted", "identity_unnameable"]
IDENTITY_REASONS: frozenset[str] = frozenset(get_args(IdentityReason))


class _Gap(StrictModel):
    stage: StageValue | None = None
    """The stage the gap came from, in a record's combined coverage; null or left out in a stage's own coverage."""


class PlanFlagGap(_Gap):
    """A plan flag that is not true; ``value`` is the plan's flag: false, or the not-reported marker."""

    kind: Literal["plan_incomplete", "plan_not_applyable"]
    """Which plan flag is not true: ``plan_incomplete``, the flag that says the plan is complete;
    ``plan_not_applyable``, the flag that says the plan can be applied."""
    value: Literal[False] | NotReported
    """The plan's value for the flag: false, or the not-reported marker when the plan does not say."""


class PlanIndexGap(_Gap):
    """A plan resource whose identity was redacted or cannot be named, by its index in the plan's resource list."""

    kind: IdentityReason
    """Why the plan resource has no usable identity: ``identity_redacted``, its identity was redacted;
    ``identity_unnameable``, its identity cannot be named."""
    plan_index: Count
    """The position of the resource in the plan's resource list, counted from 0."""


# The count gap a plan stage counts its checks postponed until after the deployment under
# (``models.iac.postponed_checks``).
CHECKED_AFTER_DEPLOYMENT = "checked_after_deployment"


def postponed_count(gaps: Iterable[object]) -> int:
    """How many checks a stage's coverage counts as postponed until after the deployment."""
    return count_of(gaps, CHECKED_AFTER_DEPLOYMENT)


# The count gap a plan stage lists for the checks only scanners decide that no scanner decided, where the run did not
# require a scanner result for them (``models.iac.scanner_results_not_required``). They stay not evaluated, and
# do not make the stage incomplete.
SCANNER_RESULT_NOT_REQUIRED = "scanner_result_not_required"

# The count gap a local run's plan stage lists for the checks of assertions this package ships that stayed unknown
# because they need a value only a server supplies (``models.common.checks_only_a_server_decides``).
VALUE_ONLY_A_SERVER_SUPPLIES = "value_only_a_server_supplies"

# The count gap a plan stage lists for the settings, such as a bucket's encryption configuration, that were paired with
# a resource by inference: the plan does not show that they refer to it. It counts pairs, not settings: each entry of
# ``related``, in every resource of the reading of the plan the stage keeps (the file ``change.plan.context_digest``
# names), whose relation is ``configures``, whose ``via`` lists an attribute, and whose match is inferred
# (``inferred_instance`` in ``models.iac.tools.terraform.TerraformRelatedData``), whether or not a check read it. It
# gives no evidence status reason, since it says nothing is missing. A reader that holds the reading counts them again
# (``models.iac.plan_stage_recount``). A pair read as ``instance`` from an expression that only mentions the resource is
# not counted: the plan does not tell it from a plain reference.
SETTINGS_MATCHED_BY_INFERENCE = "settings_matched_by_inference"

# The count gap a runtime stage lists for the resources a tracked change bound in its unit that the reading did not name
# (``models.iac.unread_resources``).
NOT_IN_THE_READING = "not_in_the_reading"
# The count gap of a runtime stage whose reading was made before the applied identities document of its unit was
# recorded: how many resources the document binds that the reading could not be compared with.
READ_BEFORE_THE_APPLIED_IDENTITIES = "read_before_the_applied_identities"

# The count gaps of a runtime stage for the resources of a type an assertion of the stage selects that its checks could
# not see (``models.iac.unread_resources``): bound resources the reading did not name, resources a reading made
# before the applied identities document was recorded could not be compared with, entries of the unit's document
# listed without a cloud identifier, and resources the server withheld. The first two have a twin above that counts only
# the types no assertion selects.
NOT_IN_THE_READING_OF_A_SELECTED_TYPE = "not_in_the_reading_of_a_selected_type"
READ_BEFORE_THE_APPLIED_IDENTITIES_OF_A_SELECTED_TYPE = "read_before_the_applied_identities_of_a_selected_type"
WITHOUT_A_CLOUD_IDENTIFIER_OF_A_SELECTED_TYPE = "without_a_cloud_identifier_of_a_selected_type"
# Resources of a selected type the server withheld from the unit's applied identities document because another stack,
# environment or unit claims them: the check could not see them either.
WITHHELD_BY_THE_SERVER_OF_A_SELECTED_TYPE = "withheld_by_the_server_of_a_selected_type"
SELECTED_TYPE_GAP_KINDS: frozenset[str] = frozenset(
    {
        NOT_IN_THE_READING_OF_A_SELECTED_TYPE,
        READ_BEFORE_THE_APPLIED_IDENTITIES_OF_A_SELECTED_TYPE,
        WITHOUT_A_CLOUD_IDENTIFIER_OF_A_SELECTED_TYPE,
        WITHHELD_BY_THE_SERVER_OF_A_SELECTED_TYPE,
    }
)
# The gaps of a runtime stage that count nothing: the unit was served no applied identities document, or the one it was
# served is older than the latest apply of the unit.
NO_APPLIED_IDENTITIES_FOR_THE_UNIT = "no_applied_identities_for_the_unit"
APPLIED_IDENTITIES_OLDER_THAN_THE_LATEST_APPLY = "applied_identities_older_than_the_latest_apply"
UNIT_DOCUMENT_GAP_KINDS: tuple[str, ...] = (
    NO_APPLIED_IDENTITIES_FOR_THE_UNIT,
    APPLIED_IDENTITIES_OLDER_THAN_THE_LATEST_APPLY,
)
# What each gap about the unit's applied identities document says of the checks it left unmade.
UNIT_DOCUMENT_CLAUSES: Final[dict[str, str]] = {
    NO_APPLIED_IDENTITIES_FOR_THE_UNIT: (
        "the server served no applied identities document for the unit, so no resource could be matched to the unit"
    ),
    APPLIED_IDENTITIES_OLDER_THAN_THE_LATEST_APPLY: (
        "the server accepted a later deployment record of the unit but no applied identities document from that "
        "run, so a resource that run added or replaced could not be matched to the unit"
    ),
}


def count_of(gaps: Iterable[object], *kinds: str) -> int:
    """How many resources the count gaps of the given ``kinds`` among ``gaps`` count."""
    return sum(gap.count for gap in gaps if isinstance(gap, CountGap) and gap.kind in kinds)


# The reasons an evaluation is not evaluated or in error. Each is a gap a stage lists with the number of its combined
# verdicts the reason left without a decision, recomputed from its events
# (``models.common.verdicts.no_decision_reason_counts``).
NO_DECISION_REASON_GAP_KINDS: frozenset[str] = STATUS_REASONS["not_evaluated"] | STATUS_REASONS["error"]
# What a count gap may name: what the plan left out or does not show, checks postponed until after the deployment,
# checks no scanner decided that the run did not need a scanner to decide, checks that need a value only a server
# supplies, resources the reading of a runtime check did
# not name or could not be compared with (each also counted for the types an assertion of the stage selects:
# ``SELECTED_TYPE_GAP_KINDS``), and why evaluations did not run or ended in error.
COUNT_GAP_KINDS: frozenset[str] = (
    frozenset(
        {
            "deferred_changes",
            "related_copies_omitted",
            SETTINGS_MATCHED_BY_INFERENCE,
            "unresolved_references",
            CHECKED_AFTER_DEPLOYMENT,
            SCANNER_RESULT_NOT_REQUIRED,
            VALUE_ONLY_A_SERVER_SUPPLIES,
            NOT_IN_THE_READING,
            READ_BEFORE_THE_APPLIED_IDENTITIES,
        }
    )
    | SELECTED_TYPE_GAP_KINDS
    | NO_DECISION_REASON_GAP_KINDS
)


def _count_gap_kind(value: str) -> str:
    if value not in COUNT_GAP_KINDS:
        raise ValueError(f"kind must be a gap a count can describe: {', '.join(sorted(COUNT_GAP_KINDS))}")
    return value


class CountGap(_Gap):
    """How many of one thing are missing from what the stage evaluated."""

    kind: Annotated[str, AfterValidator(_count_gap_kind)]
    """What the gap counts, such as ``deferred_changes``, ``unresolved_references``, ``settings_matched_by_inference``
    (settings, such as a bucket's encryption configuration, paired with a resource by a ``count`` or ``for_each`` key,
    or by an index written on a module's input or output, because the plan does not show which one they refer to),
    ``checked_after_deployment`` (checks postponed until after the deployment), ``scanner_result_not_required`` (checks
    that only a scanner can decide and no scanner decided, where the run did not require a scanner result for them; each
    is also counted under the reason it was not evaluated), ``value_only_a_server_supplies`` (checks of assertions
    Iltero ships that stayed unknown because they need a value only a server supplies) or ``not_in_the_reading``, or the
    reason a group of evaluations gave ``not_evaluated`` or ``error``, such as ``timeout``."""
    count: Annotated[int, Field(ge=1)]
    """How many the gap counts of what its kind names, such as changes, references, resources or checks; at least
    1."""


class UnitDocumentGap(_Gap):
    """What a runtime stage could not check of its unit's applied identities document, with nothing to count: the unit
    was served none (``no_applied_identities_for_the_unit``), or the one it was served is older than the latest apply of
    the unit, whose own document the server did not accept (``applied_identities_older_than_the_latest_apply``)."""

    kind: Literal["no_applied_identities_for_the_unit", "applied_identities_older_than_the_latest_apply"]
    """What the runtime stage could not check: ``no_applied_identities_for_the_unit``, the server served no applied
    identities document for the unit; ``applied_identities_older_than_the_latest_apply``, the document it served is
    older than the latest apply of the unit."""


class StateNotReadGap(_Gap):
    """The state after the apply, which was not read: no outcome of the apply was held to it.

    The pipeline said the infrastructure-as-code (IaC) tool could not read it;
    nothing corroborates that. A stage that lists it is a coverage gap, whatever
    its checks found.
    """

    kind: Literal["state_not_read"]
    """Always ``state_not_read``, which tells this gap apart from the other gaps: the state after the apply was not
    read."""


def _no_decision_reason(value: str) -> str:
    if value not in NO_DECISION_REASON_GAP_KINDS:
        raise ValueError("reason is a reason an evaluation is not evaluated or in error")
    return value


class EvaluatorDidNotDecideGap(_Gap):
    """How many times one evaluator could not decide an assertion about a subject, and why, where the subject's
    verdict does not already say so: another evaluator decided it, or another evaluator's result or another status
    left it without a decision. The verdict stands; this gap shows that a check did not run or failed, so a reader
    never takes a verdict for one every evaluator reached."""

    kind: Literal["evaluator_did_not_decide"]
    """Always ``evaluator_did_not_decide``, which tells this gap apart from the other gaps: an evaluator could not
    decide an assertion about a subject."""
    engine: Engine
    """The evaluator that did not decide: ``opa``, the Open Policy Agent (OPA) evaluator, or a scanner, such as
    ``checkov``; ``none`` for an evaluation no evaluator ran."""
    reason: Annotated[str, AfterValidator(_no_decision_reason)]
    """Why the evaluator did not decide: a reason an evaluation is not evaluated or ends in an error, such as
    ``timeout`` or ``evaluator_crash``."""
    count: Annotated[int, Field(ge=1)]
    """How many times the evaluator did not decide for the reason the gap names; at least 1."""


# Why no check reaches the resources of a provider as its category table describes them: the provider has no list of
# resource categories a selector can name, or it has one but its resources come from a source the table was not reviewed
# against, such as a fork of the same name.
ProviderSourceGapKind = Literal["provider_has_no_resource_categories", "provider_source_not_reviewed"]
PROVIDER_SOURCE_GAP_KINDS: tuple[ProviderSourceGapKind, ...] = get_args(ProviderSourceGapKind)


# The evidence status reason each kind of provider source gap gives, with what the reason says.
PROVIDER_SOURCE_GAP_REASONS: Mapping[ProviderSourceGapKind, tuple[GapReasonValue, str]] = MappingProxyType(
    {
        "provider_has_no_resource_categories": (NO_RESOURCE_CATEGORIES_REASON, NO_RESOURCE_CATEGORIES_DETAIL),
        "provider_source_not_reviewed": (UNREVIEWED_SOURCE_REASON, UNREVIEWED_DETAIL),
    }
)


class ProviderSourceGap(_Gap):
    """How many of the plan's resources in scope come from one provider source no check reaches as reviewed, by the
    source address the plan wrote, such as ``registry.terraform.io/hashicorp/awscc``."""

    kind: ProviderSourceGapKind
    """Why no check reaches the resources from the source: ``provider_has_no_resource_categories``, the provider has no
    list of resource categories a selector can name; ``provider_source_not_reviewed``, the provider's table of resource
    categories was not reviewed against this source, such as a fork of the same name."""
    provider_source: Identifier
    """The address of the provider source as the plan wrote it, such as ``registry.terraform.io/hashicorp/awscc``."""
    count: Annotated[int, Field(ge=1)]
    """How many of the plan's resources in scope come from the provider source; at least 1."""


# One gap in a stage's coverage; each shape has its own fields, so a gap reads as exactly one of them.
Gap = (
    PlanFlagGap
    | PlanIndexGap
    | CountGap
    | UnitDocumentGap
    | StateNotReadGap
    | EvaluatorDidNotDecideGap
    | ProviderSourceGap
)
# The order a stage lists its gaps in: by group, then as ``coverage_gap_order`` says within a group. First what the plan
# leaves out, then what a runtime reading missed, the evaluations that decided nothing, the checks among them the run
# did not need a scanner to decide, the checks that need a value only a server supplies, the state not read, and the
# checks postponed until after the deployment. It ranks nothing: ``evidence_status.GAP_REASON_PRECEDENCE`` does.
COVERAGE_GAP_KIND_GROUPS: tuple[frozenset[str], ...] = (
    frozenset({"plan_incomplete"}),
    frozenset({"plan_not_applyable"}),
    frozenset({"deferred_changes"}),
    frozenset({"related_copies_omitted"}),
    frozenset({SETTINGS_MATCHED_BY_INFERENCE}),
    frozenset({"unresolved_references"}),
    IDENTITY_REASONS,
    frozenset(PROVIDER_SOURCE_GAP_KINDS),
    frozenset({NOT_IN_THE_READING}),
    frozenset({NOT_IN_THE_READING_OF_A_SELECTED_TYPE}),
    frozenset({READ_BEFORE_THE_APPLIED_IDENTITIES}),
    frozenset({READ_BEFORE_THE_APPLIED_IDENTITIES_OF_A_SELECTED_TYPE}),
    frozenset({WITHOUT_A_CLOUD_IDENTIFIER_OF_A_SELECTED_TYPE}),
    frozenset({WITHHELD_BY_THE_SERVER_OF_A_SELECTED_TYPE}),
    frozenset({NO_APPLIED_IDENTITIES_FOR_THE_UNIT}),
    frozenset({APPLIED_IDENTITIES_OLDER_THAN_THE_LATEST_APPLY}),
    NO_DECISION_REASON_GAP_KINDS,
    frozenset({"evaluator_did_not_decide"}),
    frozenset({SCANNER_RESULT_NOT_REQUIRED}),
    frozenset({VALUE_ONLY_A_SERVER_SUPPLIES}),
    frozenset({"state_not_read"}),
    frozenset({CHECKED_AFTER_DEPLOYMENT}),
)
_GROUP_OF_KIND: Mapping[str, int] = MappingProxyType(
    {kind: place for place, kinds in enumerate(COVERAGE_GAP_KIND_GROUPS) for kind in kinds}
)


def coverage_gap_order(gap: Gap) -> tuple[int, int, str, str, str]:
    """Where ``gap`` comes among the gaps of one stage: by its kind's place in ``COVERAGE_GAP_KIND_GROUPS``, then the
    identity gaps by plan index, the provider source gaps by kind and source, the reasons by name, and the evaluators
    that did not decide by evaluator and reason. A stage lists one gap at each place: two with the same place are
    refused, even when their counts differ."""
    plan_index, named, reason = 0, "", ""
    if isinstance(gap, PlanIndexGap):
        plan_index = gap.plan_index
    elif isinstance(gap, ProviderSourceGap):
        named = gap.provider_source
    elif isinstance(gap, EvaluatorDidNotDecideGap):
        named, reason = gap.engine, gap.reason
    return (_GROUP_OF_KIND[gap.kind], plan_index, gap.kind, named, reason)


def sorted_coverage_gaps(gaps: Iterable[Gap]) -> list[Gap]:
    """One stage's ``gaps`` in the order its coverage lists them, as a writer puts them there."""
    return sorted(gaps, key=coverage_gap_order)


# The most gaps a coverage lists: one per resource a plan holds, and one per resource again for its provider's source,
# each flag, count or state kind once per stage, and each evaluator and reason once per stage.
MAX_GAPS = 2 * MAX_RESOURCES + MOST_STAGES_OF_AN_ACTIVITY * (
    3 + len(UNIT_DOCUMENT_GAP_KINDS) + len(COUNT_GAP_KINDS) + len(ENGINES) * len(NO_DECISION_REASON_GAP_KINDS)
)
