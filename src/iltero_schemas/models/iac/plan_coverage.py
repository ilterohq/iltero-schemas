"""Which of a plan's resources a stage leaves out, and which in scope no check reaches as reviewed, from the plan alone.

A stage that counts the plan's resources (``counted_from: plan_resource_enumeration``) leaves some out of scope, each
for a reason (``plan_exclusions``), and lists as gaps the subjects in scope (the resources it keeps that the plan
neither deletes nor forgets) whose provider no check that selects by category can reach: a provider with no list of
resource categories, or a provider with one whose resources come from another source than those its category table was
reviewed against (``provider_source_gaps``). Both are decided from the plan, so the writer and every reader that holds
the plan decide them the same way. A reader recounts them from the redacted plan the stage kept (``plan_stage_recount``,
and ``scanner_result_problems`` for a stage that reads scanner reports). A provider's source address names a publisher's
namespace, not the program that ran: a mirror or an override can install any program under it.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, cast

from iltero_schemas.categories.common.shipped import categories_of_digest
from iltero_schemas.categories.common.table import CategoryTable
from iltero_schemas.models.common.coverage_gaps import ProviderSourceGap, ProviderSourceGapKind
from iltero_schemas.models.common.coverage_parts import Excluded, SubjectsInScope
from iltero_schemas.models.iac.plan_exclusions import NamedTypes, exclusion_reason, hides_actions, leaves_scope
from iltero_schemas.models.iac.tool_names import IacTool
from iltero_schemas.models.iac.tools.variants import PLAN_NAMING

if TYPE_CHECKING:
    from iltero_schemas.change_types.iac.change import IacChange
    from iltero_schemas.models.common.assertion import Stage
    from iltero_schemas.models.common.car import CAR

__all__ = [
    "GAP_WORDS",
    "check_provider_source_gaps",
    "plan_coverage_problems",
    "plan_exclusions",
    "provider_source_gap_kind",
    "provider_source_gaps",
]


def _changes(plan: Any) -> list[Any]:
    changes = plan.get("resource_changes") if isinstance(plan, dict) else None
    return changes if isinstance(changes, list) else []


def plan_exclusions(tool: IacTool, plan: Any, named_types: NamedTypes) -> list[Excluded]:
    """Each resource of ``plan`` a stage leaves out of scope, in the plan's order, with the address the plan wrote (none
    when it is not text) and the reason ``exclusion_reason`` gives, with the types the stage's assertions name
    (``named_resource_types_of_targets``). ``ValueError`` when an entry of the plan's resource list is not an object,
    or a naming field is neither text nor a redaction marker: no stage keeps such a plan."""
    provisioners = PLAN_NAMING[tool].configured_provisioners(plan)
    excluded = []
    for index, change in enumerate(_changes(plan)):
        if not isinstance(change, dict):
            raise ValueError("every entry of the plan's resource list is an object")
        reason = exclusion_reason(tool, change, provisioners, named_types)
        if reason is not None:
            address = change.get("address")
            excluded.append(Excluded(plan_index=index, id=address if isinstance(address, str) else None, reason=reason))
    return excluded


def provider_source_gap_kind(categories: CategoryTable, tool: IacTool, source: str) -> ProviderSourceGapKind | None:
    """Why no check reaches a resource from the provider at ``source`` as reviewed, or None when one does: its provider
    has no list of resource categories in ``categories``, or has one but ``categories`` was not reviewed against
    ``source``."""
    naming = PLAN_NAMING[tool]
    provider = naming.provider_short_name(source)
    if provider is None or provider not in categories.categories:
        return "provider_has_no_resource_categories"
    if not categories.is_reviewed_source(tool, provider, source):
        return "provider_source_not_reviewed"
    return None


def provider_source_gaps(
    categories: CategoryTable, tool: IacTool, plan: Any, excluded: list[Excluded], named_types: NamedTypes
) -> list[ProviderSourceGap]:
    """The provider source gaps of the subjects of ``plan`` in scope, the resources ``excluded`` does not name and the
    plan neither deletes nor forgets: for each kind and source, how many, sorted by kind and source. A removed resource
    is no subject, so no check misses it. A resource of a provider with no resource categories whose type an assertion
    of the stage names (``named_types``) is reached by that assertion, so it is no gap either; one from a source no
    category table was reviewed against stays a gap, since checks that select by category still read it through that
    table. ``excluded`` is what ``plan_exclusions`` gives for ``plan``, which has checked that every entry is an object
    and names its provider as text."""
    naming = PLAN_NAMING[tool]
    left_out = {entry.plan_index for entry in excluded}
    counted: Counter[tuple[ProviderSourceGapKind, str]] = Counter()
    for index, change in enumerate(_changes(plan)):
        if index in left_out or leaves_scope(change):
            continue
        source = change.get(naming.fields["provider"])
        kind = provider_source_gap_kind(categories, tool, source)
        named = (naming.provider_short_name(source), change.get(naming.fields["type"])) in named_types
        if kind == "provider_has_no_resource_categories" and named:
            continue
        if kind is not None:
            counted[(kind, source)] += 1
    return [
        ProviderSourceGap(kind=kind, provider_source=source, count=count)
        for (kind, source), count in sorted(counted.items())
    ]


# What each kind of provider source gap says of a source, in a refusal's words.
GAP_WORDS: Mapping[ProviderSourceGapKind, str] = MappingProxyType(
    {
        "provider_has_no_resource_categories": "a provider with no resource categories",
        "provider_source_not_reviewed": "a source its provider's category table was not reviewed against",
    }
)


def check_provider_source_gaps(car: CAR, categories: CategoryTable, tool: IacTool) -> None:
    """Raise ``ValueError`` unless each provider source gap a stage lists is the kind its source gives by
    ``categories``, the resource categories the record names: a provider with no list of them, or a provider with one at
    a source its table was not reviewed against."""
    for stage, record in car.stages.items():
        for gap in record.coverage.gaps:
            if not isinstance(gap, ProviderSourceGap):
                continue
            if provider_source_gap_kind(categories, tool, gap.provider_source) != gap.kind:
                raise ValueError(
                    f"the {stage.value} stage lists {gap.provider_source} as {GAP_WORDS[gap.kind]}, which its source "
                    "address does not give"
                )


def _scope_counts_hold(scope: SubjectsInScope, plan: Any, excluded: list[Excluded]) -> bool:
    """Whether ``scope`` counts, of the resources of ``plan`` that ``excluded`` does not name, each one the plan removes
    as removed and every other as in scope. One whose actions a redaction marker hides may be either."""
    left_out = {entry.plan_index for entry in excluded}
    kept = [change for index, change in enumerate(_changes(plan)) if index not in left_out]
    removed = sum(leaves_scope(change) for change in kept)
    hidden = sum(hides_actions(change) for change in kept)
    return scope.value + scope.removed_by_plan == len(kept) and removed <= scope.removed_by_plan <= removed + hidden


def plan_coverage_problems(
    car: CAR, stage: Stage, tool: IacTool, plan: Any, named_types: NamedTypes
) -> list[tuple[str, str]]:
    """How ``stage``'s exclusions, counts of resources and provider source gaps differ from those ``plan``, the plan it
    counted, gives with the types the stage's assertions name and the resource categories the record names, as (where,
    what) pairs: empty when they are the same. ``ValueError`` as ``plan_exclusions`` gives it."""
    coverage = car.stages[stage].coverage
    where = f"stages.{stage.value}.coverage"
    excluded = plan_exclusions(tool, plan, named_types)
    # Only an infrastructure change's stage counts the resources of a plan.
    categories = categories_of_digest(cast("IacChange", car.change).plan.resource_categories_digest)
    problems = []
    if coverage.subjects_in_scope.excluded != excluded:
        problems.append((f"{where}.subjects_in_scope.excluded", "is not what the plan it counted leaves out"))
    if not _scope_counts_hold(coverage.subjects_in_scope, plan, excluded):
        problems.append((f"{where}.subjects_in_scope", "does not count the resources the plan keeps and removes"))
    listed = [gap for gap in coverage.gaps if isinstance(gap, ProviderSourceGap)]
    if listed != provider_source_gaps(categories, tool, plan, excluded, named_types):
        problems.append((f"{where}.gaps", "does not list the provider source gaps the plan it counted gives"))
    return problems
