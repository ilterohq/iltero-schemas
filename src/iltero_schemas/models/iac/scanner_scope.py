"""What a stage's kept plan gives its scanner verdicts: each resource's unknown paths, the resources that configure
another, and the managed resources an assertion only scanners decide is about; and whether each resource the stage
left out of scope is one the plan shows it may leave out."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from iltero_schemas.models.common.coverage_gaps import IDENTITY_REASONS
from iltero_schemas.models.common.coverage_parts import Excluded
from iltero_schemas.models.iac.plan_exclusions import NamedTypes, exclusion_reason, leaves_scope
from iltero_schemas.models.iac.tool_names import IacTool
from iltero_schemas.models.iac.tools.variants import PLAN_READERS

__all__ = ["PlanScope", "exclusion_holds", "left_out_of_scope", "plan_scope", "plan_scope_of_tool"]


@dataclass(frozen=True)
class PlanScope:
    """What the stage's kept plan gives every scanner verdict: unknown paths, configuring resources, and the managed
    resources in scope by type."""

    unknown_paths: Mapping[str, list[str]]
    configures: Mapping[str, list[str]]
    in_scope: Mapping[str, list[str]]


def left_out_of_scope(excluded: Iterable[Excluded]) -> frozenset[int]:
    """The plan positions of the resources a stage left out of scope for their identity or because they create no
    object outside the tool. Only these leave the scope of an assertion only scanners decide: a resource left out as not
    managed or as a deposed object is never in it."""
    return frozenset(
        entry.plan_index
        for entry in excluded
        if entry.reason in IDENTITY_REASONS or entry.reason == "makes_no_outside_object"
    )


def plan_scope(plan: dict[str, Any], left_out: frozenset[int]) -> PlanScope:
    """What ``plan``, a Terraform plan, gives the stage's scanner verdicts (``plan_scope_of_tool``)."""
    return plan_scope_of_tool("terraform", plan, left_out)


def plan_scope_of_tool(tool: IacTool, plan: dict[str, Any], left_out: frozenset[int]) -> PlanScope:
    """What ``plan``, a plan of ``tool``, gives the stage's scanner verdicts. A resource at a position in ``left_out``
    (the stage excluded it for its identity, so its address may be redacted, or as one that creates no object outside
    the tool) gives nothing: it is in no assertion's scope. A deposed object, an old copy the plan sets aside while it
    replaces a resource, shares the live resource's address, so only the live resource gives its unknown paths."""
    reader = PLAN_READERS[tool]
    unknown, in_scope = reader.scope(plan, left_out, leaves_scope)
    return PlanScope(unknown, reader.configuring_resources(plan), in_scope)


def exclusion_holds(
    tool: IacTool,
    plan: dict[str, Any],
    excluded: Excluded,
    provisioners: Mapping[str, bool],
    named_types: NamedTypes,
) -> bool:
    """Whether the plan shows of the resource at ``excluded.plan_index`` what the exclusion says of it: the address
    the plan wrote, or none when that address is not text, and the reason ``exclusion_reason`` gives for it, with the
    plan's ``provisioners`` (``PlanNaming.configured_provisioners``) and the types the stage's assertions name
    (``named_resource_types_of_targets``)."""
    changes = plan.get("resource_changes")
    if not isinstance(changes, list) or excluded.plan_index >= len(changes):
        return False
    change = changes[excluded.plan_index]
    if not isinstance(change, dict):
        return False
    address = change.get("address")
    return excluded.id == (address if isinstance(address, str) else None) and excluded.reason == exclusion_reason(
        tool, change, provisioners, named_types
    )
