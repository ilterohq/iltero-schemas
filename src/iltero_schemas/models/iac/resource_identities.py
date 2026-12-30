"""``ResourceIdentities`` v1: each resource of a configuration tied to the identifier the tracked change bound.

An address names a resource in the configuration of the
infrastructure-as-code (IaC) tool. It is not the resource in the cloud. A
resolved identity ties the two together, and only a resolver that has been
checked against real output for that resource type may write one. A resource
no such resolver could resolve is listed as unresolved, with the reason, and
never guessed.

The document carries identifiers only. The state file they were read from
never leaves the machine that read it, and an identifier must follow its
type's naming rule exactly, so it cannot carry anything else.

Each side names its own kind. The configuration side names its IaC tool
(``iac.tool``), and the cloud side names its provider (``cloud.provider``).
A cloud provider's shape is one variant, chosen by that key. One unit may
use several clouds, so the record lists one resolver per provider. The
current implementation binds Terraform resources to AWS resources, by the
rules in ``models.providers.aws``.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Annotated, Literal, TypeAlias

from pydantic import Field, model_validator

from iltero_schemas.canonical.iac.plan import check_plan_digest_version
from iltero_schemas.categories.iac.addresses import RESOURCE_TYPE_OF_ADDRESS
from iltero_schemas.categories.iac.tables import category_of
from iltero_schemas.models.common.base import API_VERSION as API_VERSION
from iltero_schemas.models.common.base import StrictModel, sorted_unique
from iltero_schemas.models.common.fields import Address, Identifier, PlanDigest, UnitName
from iltero_schemas.models.common.size_limits import MAX_RESOURCES
from iltero_schemas.models.iac.deployment import Removal, StateSource
from iltero_schemas.models.iac.tool_names import IacTool
from iltero_schemas.models.iac.tools.variants import IdentityToolData, check_tool_data
from iltero_schemas.models.providers.aws import AwsCloudSide, AwsResolver

__all__ = [
    "CloudSide",
    "Generator",
    "IacSide",
    "IdentitiesMetadata",
    "IdentityRecord",
    "IdentitySources",
    "KIND",
    "MAX_RESOLVERS",
    "PlanSource",
    "RemovedIdentity",
    "RemovedUnresolved",
    "ResolvedIdentities",
    "ResolvedIdentity",
    "Resolver",
    "ResourceIdentities",
    "StateReadFrom",
    "Unresolved",
    "UnresolvedList",
    "UnresolvedReason",
]

KIND = "ResourceIdentities"
# More cloud providers than one unit's configuration ever uses.
MAX_RESOLVERS = 16
# Why a resource was not resolved. A resolver checks them in this order, and says the first that holds.
UnresolvedReason = Literal[
    "no_resolver",
    "provider_untrusted",
    "resolver_unverified",
    "identifier_sensitive",
    "identifier_invalid",
    "identifier_missing",
    "identifier_ambiguous",
]
# The resource in the cloud, by the one identifier its provider guarantees is unique. One variant per provider.
CloudSide: TypeAlias = Annotated[AwsCloudSide, Field(discriminator="provider")]
# The resolver of one cloud provider: its version, and the resource types verified for it at the time.
Resolver: TypeAlias = Annotated[AwsResolver, Field(discriminator="provider")]


class IacSide(StrictModel):
    """The resource as the configuration of the infrastructure as code (IaC) tool names it, in the unit whose state it
    was read from."""

    tool: IacTool
    """The infrastructure as code (IaC) tool whose configuration names the resource, such as ``terraform``; the tool
    that wrote the state the identities were read from."""
    unit: UnitName
    """The name of the unit, the part of the project, whose state the resource was read from."""
    address: Address
    """The resource's address in the configuration of the infrastructure as code (IaC) tool, which names the resource
    there and is not its identifier in the cloud."""


class ResolvedIdentity(StrictModel):
    """One resource of the configuration and the identifier the tracked change bound to it, as its provider's resolver
    read them."""

    iac: IacSide
    """The resource as the infrastructure as code (IaC) tool's configuration names it: the tool, the unit and the
    address."""
    cloud: CloudSide
    """The same resource in the cloud, named by the one identifier its cloud provider guarantees is unique, with its
    resource type."""
    resolution: Literal["resolved"]
    """Always ``resolved``, which marks the entry as one whose cloud identifier was found."""


class Unresolved(StrictModel):
    """A resource that was not resolved, and why."""

    address: Address
    """The address, in the configuration of the infrastructure as code (IaC) tool, of a resource that could not be
    tied to a cloud identifier."""
    reason: UnresolvedReason
    """Why the resource could not be tied to a cloud identifier, such as ``no_resolver`` or ``identifier_missing``;
    when several reasons hold, the resolver gives the first in its fixed order."""


class RemovedIdentity(ResolvedIdentity):
    """A resource that left the state, by its identity before the apply, and how it left."""

    removal: Removal
    """How the resource left the state in the apply: ``deleted``, destroyed in the cloud, or ``forgotten``, still in
    the cloud but no longer managed."""


class RemovedUnresolved(Unresolved):
    """A resource that left the state and could not be resolved, and how it left."""

    removal: Removal
    """How the resource left the state in the apply: ``deleted``, destroyed in the cloud, or ``forgotten``, still in
    the cloud but no longer managed."""


ResolvedIdentities = Annotated[list[ResolvedIdentity], Field(max_length=MAX_RESOURCES)]
UnresolvedList = Annotated[list[Unresolved], Field(max_length=MAX_RESOURCES)]


def _one_list_each(resolved: Sequence[ResolvedIdentity], unresolved: Sequence[Unresolved]) -> None:
    """Raise ``ValueError`` unless both lists are sorted by address and name each resource once between them."""
    found = [entry.iac.address for entry in resolved]
    left = [entry.address for entry in unresolved]
    if not sorted_unique(found) or not sorted_unique(left):
        raise ValueError("resolved and unresolved are sorted by address and name each resource once")
    if set(found) & set(left):
        raise ValueError("a resource is resolved or unresolved, never both")


def _addresses_name_their_resources(
    tool: IacTool, entries: Sequence[ResolvedIdentity], unresolved: Sequence[Unresolved]
) -> None:
    """Raise ``ValueError`` unless the address of every entry names a managed resource of ``tool``, one whose resource
    type its tool's address rule reads, and each of ``entries``, the resolved ones, is of the cloud resource type that
    type is of. A type outside the tool's category table is accepted for a resource that was not resolved."""
    type_of = RESOURCE_TYPE_OF_ADDRESS[tool]
    types = [type_of(entry.iac.address) for entry in entries]
    if None in types or any(type_of(entry.address) is None for entry in unresolved):
        raise ValueError("every address of the document names a managed resource of its tool")
    for entry, found in zip(entries, types, strict=True):
        if found is None or category_of(tool, entry.cloud.provider, found) != entry.cloud.resource_type:
            raise ValueError("every resolved identity is of the cloud resource type its address's type is of")


def _one_entry_per_cloud_identity(entries: Sequence[ResolvedIdentity], name: str) -> None:
    """Raise ``ValueError`` when two of ``entries`` name one cloud identity: the same provider, scheme and value."""
    identities = [
        (entry.cloud.provider, entry.cloud.identifier.scheme, entry.cloud.identifier.value) for entry in entries
    ]
    if len(set(identities)) != len(identities):
        raise ValueError(f"no two entries of {name} name the same cloud identity")


class PlanSource(StrictModel):
    """The applied plan what left the state was read from, by its digest and the rule it was computed by."""

    digest: PlanDigest
    """The digest of the applied plan that what left the state was read from."""
    digest_version: Identifier
    """The version of the rule the plan's digest was computed by, a rule of the tool that wrote the state."""


# Where the state the identities were read from came from. ``state_file``: the state file the apply left.
# ``refresh_plan``: the state a refresh-only plan read back after the deployment, as the plan records it.
StateReadFrom = Literal["state_file", "refresh_plan"]


class IdentitySources(StrictModel):
    """What the identities were read from: the state, where it was read from, and the applied plan for what left it.

    ``state.digest`` names the state that was read. In a tracked run it is the digest of the bytes read, the state file
    or the refresh-only plan, made with the run's digest key. In a local run it is the digest of the state as the
    record's redaction policy leaves it: the state file, or the refresh-only plan's ``prior_state``. A refresh-only plan
    applies nothing, so identities read from one name no applied plan and list nothing as removed.
    """

    state: StateSource
    """The state the identities were read from, by its digest, the version of the rule that made the digest, and the
    tool that wrote the state."""
    read_from: StateReadFrom
    """Where the state came from: ``state_file``, the state file the apply left; ``refresh_plan``, the state a
    refresh-only plan read back after the deployment."""
    plan: PlanSource | None
    """The applied plan what left the state was read from; null when no applied plan was given, and always null for
    a state read from a refresh-only plan."""

    @model_validator(mode="after")
    def _a_refresh_applied_nothing(self) -> IdentitySources:
        if self.read_from == "refresh_plan" and self.plan is not None:
            raise ValueError("identities read from a refresh-only plan name no applied plan")
        return self


class IdentityRecord(StrictModel):
    """One unit's identities after an apply: what its state holds, and what left it.

    Every managed resource of the state is resolved or unresolved. Every object
    that left the state in the apply is listed under ``removed`` or
    ``removed_unresolved``, by its identity before the apply, with how it was removed (``removal``):
    ``deleted`` (destroyed in the cloud) or ``forgotten`` (still in the cloud,
    no longer managed). A replacement's old object appears there while its
    new one is resolved. What only the tool that wrote the state says is under
    ``tool_data``, keyed by ``tool``.
    """

    sources: IdentitySources
    """What the identities were read from: the state, where it was read from, and the applied plan when one was
    given."""
    resolvers: Annotated[list[Resolver], Field(max_length=MAX_RESOLVERS)]
    """The resolvers used, one for each cloud provider, sorted by provider, each with the resource types it could
    bind; a resource is resolved only to a type its provider's resolver supports."""
    resolved: ResolvedIdentities
    """The state's managed resources whose cloud identifiers were found; sorted by address, each once, and no two
    with the same cloud identifier."""
    unresolved: UnresolvedList
    """The state's managed resources whose cloud identifiers could not be found, each with the reason; sorted by
    address, each once, and none also resolved."""
    removed: Annotated[list[RemovedIdentity], Field(max_length=MAX_RESOURCES)] | None
    """The resources that left the state in the apply and were resolved, by their identity before the apply, each
    with how it left; sorted by address, each once; null when no applied plan was read, so what left the state was
    not checked."""
    removed_unresolved: Annotated[list[RemovedUnresolved], Field(max_length=MAX_RESOURCES)] | None
    """The resources that left the state in the apply and could not be resolved, each with how it left; sorted by
    address, each once; null when no applied plan was read, so what left the state was not checked."""
    tool_data: IdentityToolData
    """What only the tool that wrote the state says about the identities, such as Terraform's counts of deposed
    objects; its ``tool`` names that tool."""

    @model_validator(mode="after")
    def _each_half_holds_together(self) -> IdentityRecord:
        check_tool_data(self.sources.state.tool, [self.tool_data], "tool_data")
        if self.sources.plan is not None:
            # The applied plan was written by the tool that wrote the state, so its digest follows that tool's rule.
            check_plan_digest_version(
                self.sources.state.tool, self.sources.plan.digest_version, self.sources.plan.digest
            )
        _one_list_each(self.resolved, self.unresolved)
        _addresses_name_their_resources(
            self.sources.state.tool,
            [*self.resolved, *(self.removed or [])],
            [*self.unresolved, *(self.removed_unresolved or [])],
        )
        _one_entry_per_cloud_identity(self.resolved, "resolved")
        checked = (
            self.removed is not None,
            self.removed_unresolved is not None,
            self.tool_data.deposed_deleted is not None,
        )
        if set(checked) != {self.sources.plan is not None}:
            raise ValueError("what left the state is listed exactly when the applied plan was read, and null otherwise")
        _one_list_each(self.removed or [], self.removed_unresolved or [])
        # A resource destroyed and created again under the same name may sit in both lists, so they are not compared.
        _one_entry_per_cloud_identity(self.removed or [], "removed")
        if not sorted_unique([resolver.provider for resolver in self.resolvers]):
            raise ValueError("the resolvers are sorted by provider, one for each")
        supported = {
            (resolver.provider, kind) for resolver in self.resolvers for kind in resolver.supported_resource_types
        }
        entries = [*self.resolved, *(self.removed or [])]
        if any((entry.cloud.provider, entry.cloud.resource_type) not in supported for entry in entries):
            raise ValueError("only a resource type its provider's resolver supports is ever resolved")
        if any(entry.iac.tool != self.sources.state.tool for entry in entries):
            raise ValueError("every resolved identity names the tool that wrote the state it was read from")
        return self

    def check_unit(self, unit: str) -> None:
        """Raise ``ValueError`` unless every resolved identity belongs to ``unit``."""
        if any(entry.iac.unit != unit for entry in [*self.resolved, *(self.removed or [])]):
            raise ValueError("every resolved identity belongs to the unit")

    def left_the_state(self) -> dict[str, Removal]:
        """Every address listed as having left the state, with how it left."""
        return {entry.iac.address: entry.removal for entry in self.removed or []} | {
            entry.address: entry.removal for entry in self.removed_unresolved or []
        }


class Generator(StrictModel):
    """The tool that wrote a document, and its version; no time, so the same input gives the same bytes."""

    name: Literal["iltero"]
    """Always ``iltero``: the Iltero CLI wrote the document."""
    version: Identifier
    """The version of the Iltero CLI that wrote the document, as it reports it."""


class IdentitiesMetadata(StrictModel):
    """The document's fixed values: the tool that wrote it."""

    generator: Generator
    """The program that wrote the document, and its version."""


class ResourceIdentities(IdentityRecord):
    """The resource identities document of one unit, as ``identity extract`` writes it."""

    api_version: Literal["iltero.com/v1"] = Field(alias="apiVersion")
    """The version of the document format, always ``iltero.com/v1``."""
    kind: Literal["ResourceIdentities"]
    """Always ``ResourceIdentities``, which tells this document apart from other kinds."""
    metadata: IdentitiesMetadata
    """The document's fixed values: the program that wrote it and its version."""
    unit: UnitName
    """The name of the unit whose resource identities the document holds; every identity in it belongs to this unit."""

    @model_validator(mode="after")
    def _of_its_unit(self) -> ResourceIdentities:
        self.check_unit(self.unit)
        return self
