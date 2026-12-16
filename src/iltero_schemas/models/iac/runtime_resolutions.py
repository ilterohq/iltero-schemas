"""What a runtime check's record keeps of resolving the cloud resources it read (``models.iac.identity_resolution``),
and the checks a reader makes of it from the files the record kept.

A record of a runtime check lists, for its own unit, the number of resources of the reading that resolve to the unit and
keeps them in numbered files beside it (``models.iac.runtime_resolution_files``); each is a ``RuntimeResolution`` once a
reader puts it back together (``models.iac.runtime_resolution_reading``). The record keeps the applied identities
documents it was resolved against, by the digests the run statement signs (``AppliedIdentities``). The resources that
resolve to no unit are in the run's one document of them (``UnresolvedResources``), which the record keeps too. A
reader works every resolution out again from those documents. It also counts the resources the unit's document binds
that the reading did not name, the entries it lists without a cloud identifier and the addresses the server withheld,
which the stage lists as gaps (``models.iac.unread_resources``).
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING, Final, Literal

from pydantic import ValidationError

from iltero_schemas.kinds.iac.addresses import RESOURCE_TYPE_OF_ADDRESS
from iltero_schemas.kinds.iac.tables import kind_of
from iltero_schemas.models.common.assertion import Stage, Target, ToolSelector
from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.coverage_gaps import count_of
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.common.fields import Identity
from iltero_schemas.models.common.sent_documents import SentDocumentError, SentDocumentLimits, read_sent_document
from iltero_schemas.models.common.subjects import CLOUD_IDENTITY_SCHEMES
from iltero_schemas.models.iac.identity_resolution import (
    ACCOUNT_AND_REGION_OF_IDENTITY,
    KIND_OF_IDENTITY,
    AppliedDocument,
    AppliedIndex,
    MatchedByIdentifier,
    ReadIdentity,
    index_applied_documents,
    kind_an_identifier_tells,
)
from iltero_schemas.models.iac.resource_identities import ResourceIdentities
from iltero_schemas.models.iac.tool_names import ADDRESS_SCHEMES
from iltero_schemas.models.iac.unread_resources import selects_type
from iltero_schemas.models.iac.unresolved_resources import UnresolvedResources

if TYPE_CHECKING:
    from iltero_schemas.change_types.iac.runtime_check import IacRuntimeCheck
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.kept_files import KeptFiles
    from iltero_schemas.models.iac.scanner_reports.prowler_reading import ProwlerReading


# The documents a reader reads to resolve a runtime check's reading again, which the stage's sent documents do not
# include, and the limits it reads each within (checked before the document is parsed). Measured: a unit's resource
# identities document that binds 100,000 resources (the most a list may hold), each to an ARN of 100 characters, is
# 31 MB and holds under 1,500,000 values; the document of the 25,000 resources a reading may name, each unresolved, is
# 6.2 MB and holds under 300,000 values.
ReadDocument = Literal["resource_identities", "unresolved_resources"]
_MEBIBYTE = 1024 * 1024
READ_DOCUMENT_LIMITS: Final[Mapping[ReadDocument, SentDocumentLimits]] = MappingProxyType(
    {
        "resource_identities": SentDocumentLimits(max_bytes=40 * _MEBIBYTE, max_values=2_000_000),
        "unresolved_resources": SentDocumentLimits(max_bytes=16 * _MEBIBYTE, max_values=400_000),
    }
)
# The status and reason of an evaluation the stage could not make for want of a subject: of a resource of a kind its
# assertion selects in a run that resolves no resource, or of one the unit's document names that its checks could not
# see.
SUBJECT_UNRESOLVED: Final = ("not_evaluated", "subject_unresolved")
# The status and reason of the one evaluation of an assertion that applies to nothing: no resource its target selects is
# among the unit's.
NOTHING_SELECTED: Final = ("not_applicable", "no_subject_in_scope")


class RuntimeResolution(StrictModel):
    """A resource of the reading that resolves to the record's unit: its cloud identity, and the resource of the unit's
    configuration it is the identifier of."""

    identity: ReadIdentity
    resolution: MatchedByIdentifier


@dataclass(frozen=True)
class TypedResolution:
    """A resolution of a record with the resource type of its address, read once."""

    resolution: RuntimeResolution
    resource_type: str | None


def typed_resolutions(resolutions: Sequence[RuntimeResolution]) -> list[TypedResolution]:
    """``resolutions``, each with the resource type of its address, which is read once for the stage."""
    return [
        TypedResolution(each, RESOURCE_TYPE_OF_ADDRESS[each.resolution.tool](each.resolution.address))
        for each in resolutions
    ]


def selected_resolutions(target: Target, typed: Sequence[TypedResolution]) -> list[RuntimeResolution]:
    """The resolutions among ``typed`` whose resource ``target`` selects (``selects_type``)."""
    return [
        each.resolution
        for each in typed
        if selects_type(target, each.resolution.resolution.tool, each.resolution.identity.provider, each.resource_type)
    ]


def resolved_subject_check(
    resolutions: Sequence[RuntimeResolution], *, resolves_nothing: bool
) -> Callable[[AssuranceEvent], None]:
    """The function that raises ``ValueError`` unless one evaluation about a resource is about one a resolution names,
    as that resolution gives it: its address in the unit, which its key is of, and its cloud identity, and no other
    identity. The resolutions are indexed once, so a reader that meets the evaluations one at a time checks each in
    constant time.

    A run that ``resolves_nothing`` (a run the tool opened, which is served no applied identities document) has no
    resolution, so an evaluation about a resource is about a resource only the cloud knows, by its cloud identity alone,
    and it could not be evaluated: ``not_evaluated`` with ``subject_unresolved``."""
    by_identity: dict[tuple[str, str], MatchedByIdentifier] = {
        (each.identity.scheme, each.identity.value): each.resolution for each in resolutions
    }

    def check(event: AssuranceEvent) -> None:
        if event.subject.key is None:
            return
        cloud = [identity for identity in event.subject.identities if identity.scheme in CLOUD_IDENTITY_SCHEMES]
        if resolves_nothing:
            if (
                len(cloud) != 1
                or len(event.subject.identities) != 1
                or (event.evaluation.status, event.evaluation.status_reason) != SUBJECT_UNRESOLVED
            ):
                raise ValueError(
                    "an evaluation of a runtime stage of a run that resolves no resource is about a resource only "
                    "the cloud knows, by its cloud identity, and is not evaluated for want of a subject"
                )
            return
        found = by_identity.get((cloud[0].scheme, cloud[0].value)) if len(cloud) == 1 else None
        expected = (
            None
            if found is None
            else Identity(scheme=ADDRESS_SCHEMES[found.tool], value=found.address, scope={"unit": found.unit})
        )
        if expected is None or expected not in event.subject.identities or len(event.subject.identities) != 2:
            raise ValueError(
                "an evaluation of a runtime stage is about a resource a resolution of the record names, with the "
                "address that resolution gives and its cloud identity"
            )

    return check


def named_of_a_selected_type(target: Target, reading: ProwlerReading) -> list[str]:
    """The identifiers the reading names of a kind ``target`` selects, whether or not they resolve. A type
    the kind table does not hold has no kind, and neither has a kind its provider's identifiers have no rule for: an
    identifier whose kind the contract does not know is then taken for one of it, so the stage is never taken for
    complete for want of knowing."""
    kinds = {
        kind_an_identifier_tells(selector.provider, kind_of(selector.tool, selector.provider, resource_type))
        for selector in target.resources or []
        if isinstance(selector, ToolSelector)
        for resource_type in selector.resource_types
    }
    kind_of_identity = KIND_OF_IDENTITY[reading.covers.provider]
    return [arn for arn in reading.resource_arns if kind_of_identity(arn) in kinds]


def read_kept_document(
    files: Mapping[str, bytes],
    named: str,
    model: type[ResourceIdentities | UnresolvedResources],
    name: ReadDocument,
) -> object | None:
    """The document of kind ``model`` the files hold under the digest ``named``, or None when it is not given as its
    canonical JSON, with that digest, within the limits of documents called ``name`` (checked before it is parsed), and
    a document of that kind."""
    data = files.get(named)
    if data is None:
        return None
    limits = READ_DOCUMENT_LIMITS[name]
    try:
        document = read_sent_document(data, size_bytes=len(data), named_digest=named, limits=limits)
        return model.model_validate(document)
    except (SentDocumentError, ValidationError):
        return None


@dataclass(frozen=True)
class KeptApplied:
    """The applied identities documents a record names, read from its files, and the index over them."""

    documents: list[AppliedDocument]
    index: AppliedIndex


def kept_applied(change: IacRuntimeCheck, files: KeptFiles) -> KeptApplied | None:
    """Each applied identities document the record names, read from the files and indexed, or None when one is not
    given as the document of its unit (``runtime_resolution_problems`` says which)."""
    documents: list[AppliedDocument] = []
    for entry in change.applied_identities:
        found = read_kept_document(files.identities, entry.digest, ResourceIdentities, "resource_identities")
        if not isinstance(found, ResourceIdentities) or found.unit != entry.unit:
            return None
        documents.append(AppliedDocument(entry, found))
    return KeptApplied(documents, index_applied_documents(documents))


def _listed(car: CAR, kind: str) -> int:
    return count_of(car.stages[Stage.RUNTIME].coverage.gaps, kind)


def reading_covers_problems(change: IacRuntimeCheck, identities: Sequence[ReadIdentity]) -> str | None:
    """Why the accounts and regions the record's reading covered (``reading_covers``) do not cover ``identities``, or
    None: an identifier that names an account or a region is of a resource of one the reading covered, for its
    provider."""
    covers = {entry.provider: entry for entry in change.reading_covers}
    for identity in identities:
        account, region = ACCOUNT_AND_REGION_OF_IDENTITY[identity.provider](identity.value)
        covered = covers.get(identity.provider)
        if (account is not None and (covered is None or account not in covered.accounts)) or (
            region is not None and (covered is None or region not in covered.regions)
        ):
            return "the accounts and regions a reading covered include those of each resource it named"
    return None
