"""The arguments a Terraform configuration leaves out, so that the provider's own value stands.

A new security group whose code gives no ``ingress`` has no inbound rule, but its plan shows ``ingress`` as known only
after the deployment: a provider may fill in an argument the code leaves out. This module reads from the plan that the
code gives none.

The plan's configuration alone does not show it: Terraform leaves a ``dynamic`` block out of the arguments it lists. So
an argument of a new or replaced resource is read as left out only when its key is absent from the resource's arguments
and the plan says its whole value is known only after the deployment. For ``ingress`` of the types listed here, a
``dynamic`` block of rules that is not known yet still gives a value, with only the values inside it unknown. That was
seen with plans of Terraform 1.14.0 and the AWS provider 5.100.0 and 6.69.1. It does not hold for every argument: for
``metadata_options`` of ``aws_instance`` and ``logging`` of ``aws_s3_bucket`` the two look the same, and an argument's
type does not tell which way it is. So the arguments are a closed list, and nothing is read for any other.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import Any

from iltero_schemas.models.common.fields import Action
from iltero_schemas.models.common.redaction import is_unknown_marker
from iltero_schemas.models.iac.tools.terraform import TerraformResourceData
from iltero_schemas.models.iac.tools.terraform_configuration import configured_address, configured_resources

__all__ = ["ARGUMENTS_READ_AS_LEFT_OUT", "arguments_left_out", "check_arguments_left_out", "configured_arguments"]

# The arguments read as left out, by the exact source of the provider and the resource type. An argument, or another
# source of its provider, is added only with real plans that show how each way of writing it looks, under
# ``vectors/arguments_left_out``. The provider removes every rule of a default security group it takes over, so one
# whose code gives no ``ingress`` has no inbound rule either.
ARGUMENTS_READ_AS_LEFT_OUT: Mapping[tuple[str, str], tuple[str, ...]] = MappingProxyType(
    {
        ("registry.terraform.io/hashicorp/aws", "aws_default_security_group"): ("ingress",),
        ("registry.terraform.io/hashicorp/aws", "aws_security_group"): ("ingress",),
    }
)
# What the plan does to a resource it makes: a replaced one is made anew. An existing resource keeps the value it has.
_MAKES_A_RESOURCE: frozenset[Action] = frozenset({"create", "replace"})


def configured_arguments(plan: Any) -> Mapping[str, frozenset[str]]:
    """The names of the arguments the plan's configuration gives each resource, by its configured address. A resource
    whose arguments are of another shape, or whose module the configuration leaves out, is not listed."""
    # The tool writes no ``expressions`` for a resource whose code gives no argument.
    given = {address: resource.get("expressions", {}) for address, resource in configured_resources(plan)}
    return MappingProxyType({address: frozenset(each) for address, each in given.items() if isinstance(each, dict)})


def arguments_left_out(entry: Mapping[str, Any], configured: Mapping[str, frozenset[str]]) -> list[str]:
    """The arguments of ``ARGUMENTS_READ_AS_LEFT_OUT`` the code leaves out of the resource ``entry``, one of the plan's
    ``resource_changes``, in order. ``configured`` is what ``configured_arguments`` reads from the same plan. Empty for
    a resource the plan does not create or replace, for one the configuration does not list, since nothing then shows
    what its code gives, and for one whose address, type or provider the plan does not give as text."""
    address, resource_type, provider = (entry.get(key) for key in ("address", "type", "provider_name"))
    change = entry.get("change")
    if not (isinstance(address, str) and isinstance(resource_type, str) and isinstance(provider, str)):
        return []
    given = configured.get(configured_address(address))
    if given is None or not isinstance(change, dict) or not isinstance(change.get("actions"), list):
        return []
    unknown = change.get("after_unknown")
    if "create" not in change["actions"] or not isinstance(unknown, dict):
        return []
    listed = ARGUMENTS_READ_AS_LEFT_OUT.get((provider, resource_type), ())
    return [name for name in listed if name not in given and unknown.get(name) is True]


def check_arguments_left_out(data: TerraformResourceData, resource_type: str, action: Action, after: Any) -> None:
    """Raise ``ValueError`` unless each argument ``data`` lists as left out is one of ``ARGUMENTS_READ_AS_LEFT_OUT`` for
    this provider and resource type, the plan creates or replaces the resource, and the argument's whole planned value
    is known only after the deployment."""
    listed = ARGUMENTS_READ_AS_LEFT_OUT.get((data.provider_source, resource_type), ())
    for name in data.arguments_left_out:
        if name not in listed:
            raise ValueError(
                "a resource lists an argument its configuration leaves out, but the contract does not list that "
                "argument for this provider and resource type"
            )
        if action not in _MAKES_A_RESOURCE:
            raise ValueError(
                "a resource lists an argument its configuration leaves out, but the plan does not create or replace "
                "the resource"
            )
        if not isinstance(after, dict) or not is_unknown_marker(after.get(name)):
            raise ValueError(
                "an argument the configuration leaves out is listed only when its whole planned value is known only "
                "after the deployment"
            )
