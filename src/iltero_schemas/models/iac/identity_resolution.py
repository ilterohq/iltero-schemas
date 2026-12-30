"""Resolving a cloud identity a runtime check read to the resource a tracked change bound to it, or saying why not.

A runtime check reads the resources deployed in an environment and names each by its cloud identity. A tracked change
that applied a resource bound the identifier its cloud gave it to the resource's address in the unit's configuration
(``ResourceIdentities``); the server serves such a document for every unit of the environment
(``AppliedIdentities``). ``resolve_cloud_identity`` finds the resource a read identity belongs to by the provider, the
scheme and the value exactly, never by a name or by what the resource looks like. The outcome says only that the
identifier is the one the tracked change bound: it never says the change created the resource that carries it.

An identifier that is only a name, such as an S3 bucket's or an IAM role's, cannot show that a resource was deleted and
created again under the same name outside a tracked change.

``resolve_cloud_identity`` is the one-call form. A reader that resolves many identities builds the index once
(``index_applied_documents``) and resolves each with ``resolve_in_index``, which gives the same outcomes.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from collections.abc import Set as AbstractSet
from dataclasses import dataclass
from datetime import datetime
from types import MappingProxyType
from typing import Annotated, Final, Literal, TypeAlias

from pydantic import Field

from iltero_schemas.categories.common.table import CategoryTable
from iltero_schemas.categories.iac.addresses import RESOURCE_TYPE_OF_ADDRESS, type_could_be_of_category
from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.fields import Address, Timestamp, UnitName, Uuid, nanoseconds_between, parse_timestamp
from iltero_schemas.models.iac.applied_identities import AppliedIdentities
from iltero_schemas.models.iac.resource_identities import ResolvedIdentity, ResourceIdentities
from iltero_schemas.models.iac.tool_names import IacTool
from iltero_schemas.models.providers.aws import (
    SCHEME_AWS_ARN,
    AwsReadIdentity,
    account_and_region_of_arn,
    resource_type_of_arn,
)

__all__ = [
    "ACCOUNT_AND_REGION_OF_IDENTITY",
    "AppliedDocument",
    "AppliedIndex",
    "AppliedIndexBuilder",
    "Binding",
    "CATEGORY_OF_IDENTITY",
    "MATCHED",
    "MatchedByIdentifier",
    "NotResolved",
    "READ_IDENTITY_OF_PROVIDER",
    "READ_IDENTITY_SCHEME_OF_PROVIDER",
    "ReadIdentity",
    "Resolution",
    "UNRESOLVED",
    "UnresolvedReasonAtRuntime",
    "cloud_key",
    "identity_key",
    "index_applied_documents",
    "read_identity_named",
    "read_identity_of",
    "resolve_cloud_identity",
    "resolve_in_index",
    "unresolved_types_of",
]

# The identity of a resource a reading names, whatever its category. One variant per provider.
ReadIdentity: TypeAlias = Annotated[AwsReadIdentity, Field(discriminator="provider")]
# The read identity of each provider. One entry per provider.
READ_IDENTITY_OF_PROVIDER: Mapping[str, type[AwsReadIdentity]] = MappingProxyType({"aws": AwsReadIdentity})
# The scheme each provider's read identity is written in. One entry per provider.
READ_IDENTITY_SCHEME_OF_PROVIDER: Mapping[str, str] = MappingProxyType({"aws": SCHEME_AWS_ARN})
# Why a read identity resolves to no unit.
UnresolvedReasonAtRuntime = Literal[
    "no_applied_identities_served",
    "withheld_by_the_server",
    "read_before_the_binding_was_recorded",
    "deleted_by_the_latest_tracked_apply",
    "possibly_managed_identity_unknown",
    "not_in_any_applied_identities_served",
]
# What each provider's identifier says of the category of the resource it names, as a category the contract knows (None
# for one it does not). One entry per provider.
CATEGORY_OF_IDENTITY: Mapping[str, Callable[[str], str | None]] = MappingProxyType({"aws": resource_type_of_arn})
# The account and the region each provider's identifier names, each None when it names none. One entry per provider.
ACCOUNT_AND_REGION_OF_IDENTITY: Mapping[str, Callable[[str], tuple[str | None, str | None]]] = MappingProxyType(
    {"aws": account_and_region_of_arn}
)
MATCHED: Final = "matched_by_identifier"
UNRESOLVED: Final = "unresolved"


class MatchedByIdentifier(StrictModel):
    """The read identity is the identifier a tracked change bound to the resource at ``address`` of ``unit``'s
    configuration (written by ``tool``), recorded by the run ``bound_by_run`` at ``bound_at``."""

    outcome: Literal["matched_by_identifier"]
    """Always ``matched_by_identifier``, which tells this resolution apart from an unresolved one."""
    tool: IacTool
    """The infrastructure as code (IaC) tool that manages the resource the identifier is bound to."""
    unit: UnitName
    """The name of the unit the resource belongs to."""
    address: Address
    """The address of the resource in the unit's configuration."""
    bound_by_run: Uuid
    """The id of the run that applied the change whose applied identities document binds the identifier to the
    resource."""
    bound_at: Timestamp
    """When the server recorded the applied identities document that binds the identifier to the resource."""


class NotResolved(StrictModel):
    """The read identity resolves to no unit, and why."""

    outcome: Literal["unresolved"]
    """Always ``unresolved``, which tells this resolution apart from a match."""
    reason: UnresolvedReasonAtRuntime
    """Why the read identity resolves to no unit, such as ``withheld_by_the_server`` or
    ``not_in_any_applied_identities_served``."""


Resolution: TypeAlias = Annotated[MatchedByIdentifier | NotResolved, Field(discriminator="outcome")]


@dataclass(frozen=True)
class AppliedDocument:
    """One applied identities document a runtime check was served, with the entry the server signed for it."""

    entry: AppliedIdentities
    identities: ResourceIdentities


def identity_key(identity: ReadIdentity) -> tuple[str, str, str]:
    """What tells one read identity from another: its provider, scheme and value."""
    return identity.provider, identity.scheme, identity.value


def cloud_key(entry: ResolvedIdentity) -> tuple[str, str, str]:
    """The same key for the cloud side of a resolved identity of a document."""
    return entry.cloud.provider, entry.cloud.identifier.scheme, entry.cloud.identifier.value


def read_identity_of(entry: ResolvedIdentity) -> ReadIdentity:
    """The cloud side of a resolved identity of a document, as the read identity of its provider."""
    return READ_IDENTITY_OF_PROVIDER[entry.cloud.provider](
        provider=entry.cloud.provider, scheme=entry.cloud.identifier.scheme, value=entry.cloud.identifier.value
    )


def read_identity_named(provider: str, value: str) -> ReadIdentity:
    """The read identity of ``provider`` that ``value`` names; ``ValidationError`` for a value that is no identifier of
    that provider."""
    return READ_IDENTITY_OF_PROVIDER[provider].model_validate(
        {"provider": provider, "scheme": READ_IDENTITY_SCHEME_OF_PROVIDER[provider], "value": value}
    )


@dataclass(frozen=True, slots=True)
class Binding:
    """What the index keeps of the latest binding of an identifier: the unit and address it binds, the run that bound
    it, when the server recorded the document, and where that comes in time (``order``), so the latest is found the
    same way by every reader."""

    tool: IacTool
    unit: str
    address: str
    bound_by_run: str
    bound_at: str
    order: tuple[tuple[datetime, int], str]


@dataclass
class AppliedIndex:
    """The applied identities documents of a run, indexed once for many resolutions: for each identifier, the latest
    binding the server did not withhold, the identifiers every binding of which was withheld, and the identifiers a
    document lists as deleted; each document's withheld addresses as a set; and the tool and resource type of every
    unresolved resource of every unit, which a category is looked up in once, by the table ``categories``. It holds no
    document, so what a run is served can be read one document at a time."""

    entries: Sequence[AppliedIdentities]
    bound: Mapping[tuple[str, str, str], Binding]
    only_withheld: frozenset[tuple[str, str, str]]
    deleted: frozenset[tuple[str, str, str]]
    withheld: Mapping[str, frozenset[str]]
    unresolved_types: frozenset[tuple[IacTool, str | None]]
    categories: CategoryTable
    possible: dict[tuple[str, str | None], bool]


def unresolved_types_of(identities: ResourceIdentities) -> set[tuple[IacTool, str | None]]:
    """The distinct (tool, resource type) pairs of the entries ``identities`` lists without a cloud identifier, which
    an index keeps (a type is None for an address that names none)."""
    tool = identities.sources.state.tool
    return {(tool, RESOURCE_TYPE_OF_ADDRESS[tool](unresolved.address)) for unresolved in identities.unresolved}


class AppliedIndexBuilder:
    """Builds an ``AppliedIndex`` from the applied identities documents of a run, given one at a time, so that no more
    than one is held. ``categories`` are the resource categories the run's record names: this release's for a new
    record."""

    def __init__(self, categories: CategoryTable) -> None:
        self._categories = categories
        self._entries: list[AppliedIdentities] = []
        self._withheld: dict[str, frozenset[str]] = {}
        self._bound: dict[tuple[str, str, str], Binding] = {}
        self._bound_at_all: set[tuple[str, str, str]] = set()
        self._deleted: set[tuple[str, str, str]] = set()
        self._unresolved: set[tuple[IacTool, str | None]] = set()

    def add(self, document: AppliedDocument, *, unresolved_types: AbstractSet[tuple[IacTool, str | None]]) -> None:
        """Take ``document`` into the index. ``unresolved_types`` are the types of its unresolved entries
        (``unresolved_types_of``); a caller that counts them too passes the same set, so that it and the index keep the
        same strings."""
        entry = document.entry
        withheld = frozenset(entry.withheld_addresses)
        self._entries.append(entry)
        self._withheld[entry.unit] = withheld
        order = (parse_timestamp(entry.bound_at), entry.unit)
        for resolved in document.identities.resolved:
            key = cloud_key(resolved)
            self._bound_at_all.add(key)
            held = self._bound.get(key)
            if resolved.iac.address not in withheld and (held is None or order > held.order):
                self._bound[key] = Binding(
                    resolved.iac.tool, entry.unit, resolved.iac.address, entry.bound_by_run, entry.bound_at, order
                )
        self._deleted |= {
            cloud_key(removal) for removal in document.identities.removed or [] if removal.removal == "deleted"
        }
        self._unresolved |= unresolved_types

    def index(self) -> AppliedIndex:
        """The index of the documents taken so far."""
        return AppliedIndex(
            entries=self._entries,
            bound=self._bound,
            only_withheld=frozenset(self._bound_at_all.difference(self._bound)),
            deleted=frozenset(self._deleted),
            withheld=self._withheld,
            unresolved_types=frozenset(self._unresolved),
            categories=self._categories,
            possible={},
        )


def index_applied_documents(applied: Iterable[AppliedDocument], categories: CategoryTable) -> AppliedIndex:
    """The index of ``applied``: the latest binding of each identifier that was not withheld (by ``bound_at``, then
    unit), the identifiers only withheld bindings name, the identifiers a document lists as deleted, and the withheld
    addresses of each unit. It assumes ``applied`` holds one document for each unit, as a run is served. ``categories``
    are the resource categories of the record it is for; a new record is written with this release's."""
    builder = AppliedIndexBuilder(categories)
    for document in applied:
        builder.add(document, unresolved_types=unresolved_types_of(document.identities))
    return builder.index()


def _could_be_managed(identity: ReadIdentity, index: AppliedIndex) -> bool:
    """Whether a unit lists a resource that has no cloud identity yet could be the one ``identity`` names."""
    category = index.categories.category_an_identifier_tells(
        identity.provider, CATEGORY_OF_IDENTITY[identity.provider](identity.value)
    )
    asked = (identity.provider, category)
    if asked not in index.possible:
        index.possible[asked] = any(
            type_could_be_of_category(index.categories, tool, identity.provider, resource_type, category)
            for tool, resource_type in index.unresolved_types
        )
    return index.possible[asked]


def resolve_in_index(identity: ReadIdentity, index: AppliedIndex, read_at: str) -> MatchedByIdentifier | NotResolved:
    """``resolve_cloud_identity`` over an index built once."""
    if not index.entries:
        return NotResolved(outcome=UNRESOLVED, reason="no_applied_identities_served")
    key = identity_key(identity)
    latest = index.bound.get(key)
    if latest is not None:
        if nanoseconds_between(read_at, latest.bound_at) > 0:
            return NotResolved(outcome=UNRESOLVED, reason="read_before_the_binding_was_recorded")
        return MatchedByIdentifier(
            outcome=MATCHED,
            tool=latest.tool,
            unit=latest.unit,
            address=latest.address,
            bound_by_run=latest.bound_by_run,
            bound_at=latest.bound_at,
        )
    if key in index.only_withheld:
        return NotResolved(outcome=UNRESOLVED, reason="withheld_by_the_server")
    if key in index.deleted:
        return NotResolved(outcome=UNRESOLVED, reason="deleted_by_the_latest_tracked_apply")
    if _could_be_managed(identity, index):
        return NotResolved(outcome=UNRESOLVED, reason="possibly_managed_identity_unknown")
    return NotResolved(outcome=UNRESOLVED, reason="not_in_any_applied_identities_served")


def resolve_cloud_identity(
    identity: ReadIdentity, applied: Sequence[AppliedDocument], read_at: str, categories: CategoryTable
) -> MatchedByIdentifier | NotResolved:
    """The resource of a tracked change ``identity`` is the identifier of, or why it is of none. It assumes ``applied``
    holds one document for each unit, as a run is served.

    ``applied`` is every applied identities document the run was served, ``read_at`` when the cloud was read, and
    ``categories`` the resource categories of the record it is for, this release's for a new record. The
    identifier is looked up by exact value in the resolved resources of every document; of the bindings the server did
    not withhold, the one the latest document lists is taken (later by ``bound_at``, then by unit). A binding another
    unit withheld, or a deletion another unit recorded, never displaces it. Only when every binding of the identifier
    was withheld is it ``withheld_by_the_server``, and only when no document binds it is it deleted, when a document
    lists it as deleted by its apply (a document that binds and lists it as deleted at once, as a resource deleted and
    created again in one apply, binds it). A read before the binding's document was recorded says nothing of the
    resource it names. An identifier no document lists is of a resource possibly managed whose identifier the contract
    could not read when a unit lists an unresolved resource that could be in its category.
    """
    return resolve_in_index(identity, index_applied_documents(applied, categories), read_at)
