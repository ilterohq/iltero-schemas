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

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from types import MappingProxyType
from typing import Annotated, Final, Literal, TypeAlias

from pydantic import Field

from iltero_schemas.kinds.iac.addresses import could_be_of_kind
from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.fields import Address, Timestamp, UnitName, Uuid, nanoseconds_between, parse_timestamp
from iltero_schemas.models.iac.applied_identities import AppliedIdentities
from iltero_schemas.models.iac.resource_identities import ResolvedIdentity, ResourceIdentities
from iltero_schemas.models.iac.tool_names import IacTool
from iltero_schemas.models.providers.aws import (
    ARN_SHAPES,
    SCHEME_AWS_ARN,
    AwsReadIdentity,
    account_and_region_of_arn,
    resource_type_of_arn,
)

# The identity of a resource a reading names, whatever its kind. One variant per provider.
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
# What each provider's identifier says of the kind of resource it names, as a kind the contract knows (None for one it
# does not). One entry per provider.
KIND_OF_IDENTITY: Mapping[str, Callable[[str], str | None]] = MappingProxyType({"aws": resource_type_of_arn})
# The kinds each provider's identifier can say a resource is: those it has a rule for. A resource of any other kind has
# an identifier that is told as no kind, the same as an identifier of a kind the contract does not know. One entry per
# provider.
IDENTIFIED_KINDS: Mapping[str, frozenset[str]] = MappingProxyType({"aws": frozenset(ARN_SHAPES)})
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
    tool: IacTool
    unit: UnitName
    address: Address
    bound_by_run: Uuid
    bound_at: Timestamp


class NotResolved(StrictModel):
    """The read identity resolves to no unit, and why."""

    outcome: Literal["unresolved"]
    reason: UnresolvedReasonAtRuntime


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


def _bound_at(document: AppliedDocument) -> tuple[tuple[datetime, int], str]:
    """Where a document comes in time, then by unit, so that the latest one is found the same way by every reader."""
    return parse_timestamp(document.entry.bound_at), document.entry.unit


@dataclass
class AppliedIndex:
    """The applied identities documents of a run, indexed once for many resolutions: for each identifier, the document
    and entry of the latest binding the server did not withhold, the identifiers every binding of which was withheld,
    and the identifiers a document lists as deleted; each document's withheld addresses as a set; and the unresolved
    resources of every unit, which a kind is looked up in once."""

    documents: Sequence[AppliedDocument]
    bound: Mapping[tuple[str, str, str], tuple[AppliedDocument, ResolvedIdentity]]
    only_withheld: frozenset[tuple[str, str, str]]
    deleted: frozenset[tuple[str, str, str]]
    withheld: Mapping[str, frozenset[str]]
    unresolved: Sequence[tuple[IacTool, str]]
    possible: dict[tuple[str, str | None], bool]


def index_applied_documents(applied: Sequence[AppliedDocument]) -> AppliedIndex:
    """The index of ``applied``: the latest binding of each identifier that was not withheld (by ``bound_at``, then
    unit), the identifiers only withheld bindings name, the identifiers a document lists as deleted, and the withheld
    addresses of each unit."""
    withheld = {document.entry.unit: frozenset(document.entry.withheld_addresses) for document in applied}
    bound: dict[tuple[str, str, str], tuple[AppliedDocument, ResolvedIdentity]] = {}
    bound_at_all: set[tuple[str, str, str]] = set()
    deleted: set[tuple[str, str, str]] = set()
    for document in applied:
        for entry in document.identities.resolved:
            key = cloud_key(entry)
            bound_at_all.add(key)
            held = bound.get(key)
            if entry.iac.address not in withheld[document.entry.unit] and (
                held is None or _bound_at(document) > _bound_at(held[0])
            ):
                bound[key] = (document, entry)
        deleted |= {cloud_key(removal) for removal in document.identities.removed or [] if removal.removal == "deleted"}
    return AppliedIndex(
        documents=applied,
        bound=bound,
        only_withheld=frozenset(bound_at_all.difference(bound)),
        deleted=frozenset(deleted),
        withheld=withheld,
        unresolved=[
            (document.identities.sources.state.tool, entry.address)
            for document in applied
            for entry in document.identities.unresolved
        ],
        possible={},
    )


def _could_be_managed(identity: ReadIdentity, index: AppliedIndex) -> bool:
    """Whether a unit lists a resource that has no cloud identity yet could be the one ``identity`` names."""
    kind = KIND_OF_IDENTITY[identity.provider](identity.value)
    asked = (identity.provider, kind)
    if asked not in index.possible:
        index.possible[asked] = any(
            could_be_of_kind(tool, identity.provider, address, kind) for tool, address in index.unresolved
        )
    return index.possible[asked]


def resolve_in_index(identity: ReadIdentity, index: AppliedIndex, read_at: str) -> MatchedByIdentifier | NotResolved:
    """``resolve_cloud_identity`` over an index built once."""
    if not index.documents:
        return NotResolved(outcome=UNRESOLVED, reason="no_applied_identities_served")
    key = identity_key(identity)
    latest = index.bound.get(key)
    if latest is not None:
        document, entry = latest
        if nanoseconds_between(read_at, document.entry.bound_at) > 0:
            return NotResolved(outcome=UNRESOLVED, reason="read_before_the_binding_was_recorded")
        return MatchedByIdentifier(
            outcome=MATCHED,
            tool=entry.iac.tool,
            unit=document.entry.unit,
            address=entry.iac.address,
            bound_by_run=document.entry.bound_by_run,
            bound_at=document.entry.bound_at,
        )
    if key in index.only_withheld:
        return NotResolved(outcome=UNRESOLVED, reason="withheld_by_the_server")
    if key in index.deleted:
        return NotResolved(outcome=UNRESOLVED, reason="deleted_by_the_latest_tracked_apply")
    if _could_be_managed(identity, index):
        return NotResolved(outcome=UNRESOLVED, reason="possibly_managed_identity_unknown")
    return NotResolved(outcome=UNRESOLVED, reason="not_in_any_applied_identities_served")


def resolve_cloud_identity(
    identity: ReadIdentity, applied: Sequence[AppliedDocument], read_at: str
) -> MatchedByIdentifier | NotResolved:
    """The resource of a tracked change ``identity`` is the identifier of, or why it is of none.

    ``applied`` is every applied identities document the run was served, ``read_at`` when the cloud was read. The
    identifier is looked up by exact value in the resolved resources of every document; of the bindings the server did
    not withhold, the one the latest document lists is taken (later by ``bound_at``, then by unit). A binding another
    unit withheld, or a deletion another unit recorded, never displaces it. Only when every binding of the identifier
    was withheld is it ``withheld_by_the_server``, and only when no document binds it is it deleted, when a document
    lists it as deleted by its apply (a document that binds and lists it as deleted at once, as a resource deleted and
    created again in one apply, binds it). A read before the binding's document was recorded says nothing of the
    resource it names. An identifier no document lists is of a resource possibly managed whose identifier the contract
    could not read when a unit lists an unresolved resource that could be of its kind.
    """
    return resolve_in_index(identity, index_applied_documents(applied), read_at)


def kind_an_identifier_tells(provider: str, kind: str | None) -> str | None:
    """``kind`` when the identifiers of ``provider`` can say a resource is of it, else None, as the identifier of a
    resource of a kind with no identifier rule is told as no kind."""
    return kind if kind in IDENTIFIED_KINDS.get(provider, frozenset()) else None
