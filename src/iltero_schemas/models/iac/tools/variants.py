"""The tool-keyed parts the neutral models carry, one name per part, and the checks that join two of them.

Each name is the union of every tool's variant of that part, chosen by its
``tool`` value. Only Terraform exists yet, so each is Terraform's model. A new
tool adds its module and joins its variant to each union here, as
``Annotated[TerraformX | OtherX, Field(discriminator="tool")]``, with a check
that the variant names the tool the enclosing document names. No neutral model
changes.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Protocol

from iltero_schemas.models.common.fields import Action
from iltero_schemas.models.iac.planned_resources import KeptPlannedResources, PlannedResources
from iltero_schemas.models.iac.tool_names import IacTool
from iltero_schemas.models.iac.tools import (
    terraform,
    terraform_argument_references,
    terraform_arguments,
    terraform_configuration,
    terraform_plan,
    terraform_planned_resources,
    terraform_settings,
)
from iltero_schemas.models.iac.tools.terraform import (
    TerraformApplyData,
    TerraformIdentityData,
    TerraformRelatedData,
    TerraformResourceData,
    check_deposed,
)

__all__ = [
    "ApplyToolData",
    "DEPOSED_KEY_PATTERNS",
    "INFERRED_SETTING_COUNTERS",
    "IdentityToolData",
    "KEPT_PLANNED_RESOURCE_READERS",
    "PLANNED_RESOURCE_READERS",
    "PLAN_NAMING",
    "PLAN_READERS",
    "PlanNaming",
    "PlanReader",
    "RelatedToolData",
    "ResourceToolData",
    "ToolKeyed",
    "check_arguments_left_out",
    "check_arguments_that_refer_to_a_resource",
    "check_identity_against_apply",
    "check_related_names",
    "check_tool_data",
]

# What only the tool that planned a resource says about it.
ResourceToolData = TerraformResourceData
# What only that tool says about a resource that refers to it.
RelatedToolData = TerraformRelatedData
# What only the tool that wrote the apply log says about the apply, and the checks against its changes.
ApplyToolData = TerraformApplyData
# What only the tool that wrote the state says in a resource identities document.
IdentityToolData = TerraformIdentityData


@dataclass(frozen=True)
class PlanNaming:
    """How one IaC tool's plan names a resource and what its plan says of the resource's scope: the field it writes
    each naming field under (``address``, ``module``, ``type``, ``provider``), the provider's short name an assertion
    targets it by, whether each resource the plan's
    configuration declares has a provisioner, and whether a resource creates no object outside the tool."""

    fields: Mapping[str, str]
    provider_short_name: Callable[[object], str | None]
    configured_provisioners: Callable[[object], Mapping[str, bool]]
    makes_no_outside_object: Callable[..., bool]


# Each tool's way of naming a resource in its plan.
PLAN_NAMING: Mapping[IacTool, PlanNaming] = MappingProxyType(
    {
        "terraform": PlanNaming(
            terraform.PLAN_NAMING_FIELDS,
            terraform.provider_short_name,
            terraform_configuration.configured_provisioners,
            terraform.makes_no_outside_object,
        )
    }
)


@dataclass(frozen=True)
class PlanReader:
    """What the contract reads from one IaC tool's plan for a stage's scanner reports."""

    resource_addresses: Callable[[object], list[str]]
    """The address of every managed resource."""
    configuring_resources: Callable[[object], Mapping[str, list[str]]]
    """For each resource, the resources that configure it."""
    unknown_paths: Callable[[Any], list[str]]
    """The paths one resource's planned values leave unknown until the deployment."""
    scope: Callable[
        [dict[str, Any], frozenset[int], Callable[[Mapping[str, Any]], bool]],
        tuple[dict[str, list[str]], dict[str, list[str]]],
    ]
    """The unknown paths of each resource, and the addresses in scope by type. Takes the plan, the positions of the
    resources the stage left out, and the rule that says a resource leaves the scope."""


# Each tool's reader of its plan.
PLAN_READERS: Mapping[IacTool, PlanReader] = MappingProxyType(
    {
        "terraform": PlanReader(
            terraform_plan.plan_resource_addresses,
            terraform_plan.plan_configures,
            terraform_plan.plan_unknown_paths,
            terraform_plan.plan_scope_entries,
        )
    }
)


# Each tool's reader of the resource changes its plan would act on, keyed for a re-plan comparison
# (``models.iac.planned_resources``).
PLANNED_RESOURCE_READERS: Mapping[IacTool, Callable[[object], PlannedResources]] = MappingProxyType(
    {"terraform": terraform_planned_resources.planned_resources}
)
# The shape of each tool's deposed key: the name of an old copy a replacement set aside.
DEPOSED_KEY_PATTERNS: Mapping[IacTool, re.Pattern[str]] = MappingProxyType({"terraform": terraform.DEPOSED_KEY})
# Each tool's reader of the same, from a plan as a record keeps it, redacted: what a reader recounts a re-plan check by.
KEPT_PLANNED_RESOURCE_READERS: Mapping[IacTool, Callable[[object], KeptPlannedResources]] = MappingProxyType(
    {"terraform": terraform_planned_resources.kept_planned_resources}
)

# Each tool's count of the settings a reading of its plan pairs with a resource by inference, from the reading's
# resources.
INFERRED_SETTING_COUNTERS: Mapping[IacTool, Callable[[list[Any]], int]] = MappingProxyType(
    {"terraform": terraform_settings.settings_matched_by_inference}
)


class ToolKeyed(Protocol):
    """A tool-keyed part: it names the tool whose variant it is."""

    @property
    def tool(self) -> str: ...


def check_tool_data(tool: IacTool, parts: Iterable[ToolKeyed], where: str) -> None:
    """Raise ``ValueError`` unless every part is the variant of ``tool``, the tool its enclosing document names."""
    if any(part.tool != tool for part in parts):
        raise ValueError(f"{where} is keyed by the tool {tool}")


def check_identity_against_apply(identity: IdentityToolData, apply: ApplyToolData) -> None:
    """Raise ``ValueError`` unless the resource identities document's tool part agrees with the apply's."""
    check_deposed(identity, apply)


# Each tool's check that a related resource listed by an attribute that names a resource names the one it is listed for.
class _RelatedNameCheck(Protocol):
    def __call__(
        self,
        this: tuple[str, Any],
        related: tuple[str, Any],
        via: Sequence[Any],
        *,
        before: Any,
        related_is_removed: bool,
    ) -> None: ...


_RELATED_NAME_CHECKS: Mapping[IacTool, _RelatedNameCheck] = MappingProxyType(
    {"terraform": terraform.check_related_names}
)


def check_related_names(
    tool: IacTool,
    this: tuple[str, Any],
    related: tuple[str, Any],
    via: Sequence[Any],
    *,
    before: Any,
    related_is_removed: bool,
) -> None:
    """Raise ``ValueError`` when ``related`` is listed for ``this`` by an attribute whose known value names another
    resource. Each is a resource's type and its planned values, or its values before the change when the plan removes
    it, as ``related_is_removed`` says of ``related``. ``before`` is the values this resource had before the change."""
    _RELATED_NAME_CHECKS[tool](this, related, via, before=before, related_is_removed=related_is_removed)


# Each tool's check that the arguments a resource lists as left out are ones the contract lists.
_ARGUMENTS_LEFT_OUT_CHECKS: Mapping[IacTool, Callable[[ResourceToolData, str, Action, Any], None]] = MappingProxyType(
    {"terraform": terraform_arguments.check_arguments_left_out}
)


def check_arguments_left_out(data: ResourceToolData, resource_type: str, action: Action, after: Any) -> None:
    """Raise ``ValueError`` unless each argument ``data`` lists as left out is one the contract lists for this provider
    and resource type, the plan creates or replaces the resource, and the argument's whole planned value, in ``after``,
    is known only after the deployment."""
    _ARGUMENTS_LEFT_OUT_CHECKS[data.tool](data, resource_type, action, after)


# Each tool's check of the arguments a resource lists with the resource they refer to.
_ARGUMENTS_THAT_REFER_TO_A_RESOURCE_CHECKS: Mapping[IacTool, Callable[[ResourceToolData, Action, Any], None]] = (
    MappingProxyType({"terraform": terraform_argument_references.check_arguments_that_refer_to_a_resource})
)


def check_arguments_that_refer_to_a_resource(data: ResourceToolData, action: Action, after: Any) -> None:
    """Raise ``ValueError`` unless the plan creates, replaces or changes the resource and shows, in ``after``, no value
    for each argument ``data`` lists as referring to another resource."""
    _ARGUMENTS_THAT_REFER_TO_A_RESOURCE_CHECKS[data.tool](data, action, after)
