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
from iltero_schemas.models.common.fields import Identity
from iltero_schemas.models.common.sent_documents import SentDocumentError, SentDocumentLimits, read_sent_document
from iltero_schemas.models.common.size_limits import MEBIBYTE
from iltero_schemas.models.common.subjects import CLOUD_IDENTITY_SCHEMES
from iltero_schemas.models.iac.applied_identities import (
    applied_identities_character_count_problem,
    applied_identities_resource_count_problem,
)
from iltero_schemas.models.iac.identity_resolution import (
    ACCOUNT_AND_REGION_OF_IDENTITY,
    KIND_OF_IDENTITY,
    AppliedDocument,
    AppliedIndex,
    AppliedIndexBuilder,
    MatchedByIdentifier,
    ReadIdentity,
    kind_an_identifier_tells,
)
from iltero_schemas.models.iac.resource_identities import ResourceIdentities
from iltero_schemas.models.iac.tool_names import ADDRESS_SCHEMES, IacTool
from iltero_schemas.models.iac.unread_resources import selects_type
from iltero_schemas.models.iac.unresolved_resources import UnresolvedResources

if TYPE_CHECKING:
    from iltero_schemas.change_types.iac.runtime_check import IacRuntimeCheck
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.kept_files import KeptFiles
    from iltero_schemas.models.iac.resolved_resources import ResolvedResources
    from iltero_schemas.models.iac.runtime_evaluation_files import RuntimeEvaluation
    from iltero_schemas.models.iac.scanner_reports.prowler_reading import ProwlerReading


# The documents a reader reads to resolve a runtime check's reading again, which the stage's sent documents do not
# include, and the limits it reads each within (checked before the document is parsed). Measured: a unit's resource
# identities document that binds 100,000 resources (the most a list may hold), each to an ARN of 100 characters, is
# 31 MB and holds under 1,500,000 values; the document of the 25,000 resources a reading may name, each unresolved, is
# 6.2 MB and holds under 300,000 values. Measured with scripts/measure_runtime_check.py in a Linux container on arm64
# (Python 3.13): a check with documents of 40 MiB held as bytes takes a fixed part of about 476 MiB, the measuring
# process's 57 MiB included, and one byte of memory for each byte of documents, of which the values of the one document
# open at a time are the largest part (see ``applied_identities``).
ReadDocument = Literal["resource_identities", "unresolved_resources"]
READ_DOCUMENT_LIMITS: Final[Mapping[ReadDocument, SentDocumentLimits]] = MappingProxyType(
    {
        "resource_identities": SentDocumentLimits(max_bytes=40 * MEBIBYTE, max_values=2_000_000),
        "unresolved_resources": SentDocumentLimits(max_bytes=16 * MEBIBYTE, max_values=400_000),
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


_RESOLVED_REFUSAL = (
    "an evaluation of a runtime stage is about a resource a resolution of the record names, with the address that "
    "resolution gives and its cloud identity"
)
_UNRESOLVED_REFUSAL = (
    "an evaluation of a runtime stage of a run that resolves no resource is about a resource only the cloud knows, by "
    "its cloud identity, and is not evaluated for want of a subject"
)


def _resolved_subject_check(
    resources: ResolvedResources, *, resolves_nothing: bool
) -> Callable[[str | None, Sequence[Identity], str, str | None], None]:
    """The function that raises ``ValueError`` unless an evaluation with the given key, identities, status and reason
    is about a resource a resolution names (see ``resolved_evaluation_check``)."""

    def check(key: str | None, identities: Sequence[Identity], status: str, reason: str | None) -> None:
        if key is None:
            return
        cloud = [identity for identity in identities if identity.scheme in CLOUD_IDENTITY_SCHEMES]
        if resolves_nothing:
            if len(cloud) != 1 or len(identities) != 1 or (status, reason) != SUBJECT_UNRESOLVED:
                raise ValueError(_UNRESOLVED_REFUSAL)
            return
        place = resources.place_of(cloud[0].scheme, cloud[0].value) if len(cloud) == 1 else None
        found = None if place is None else resources.resolution_at(place).resolution
        expected = (
            None
            if found is None
            else Identity(scheme=ADDRESS_SCHEMES[found.tool], value=found.address, scope={"unit": found.unit})
        )
        if expected is None or expected not in identities or len(identities) != 2:
            raise ValueError(_RESOLVED_REFUSAL)

    return check


def resolved_evaluation_check(
    resources: ResolvedResources, *, resolves_nothing: bool
) -> Callable[[RuntimeEvaluation], None]:
    """The function that raises ``ValueError`` unless one short evaluation about a resource is about one a resolution
    names, as that resolution gives it: its address in the unit, which its key is of, and its cloud identity, and no
    other identity. The resolutions are indexed once (``ResolvedResources``), so a reader that meets the evaluations one
    at a time checks each in constant time.

    A run that ``resolves_nothing`` (a run the tool opened, which is served no applied identities document) has no
    resolution, so an evaluation about a resource is about a resource only the cloud knows, by its cloud identity alone,
    and it could not be evaluated: ``not_evaluated`` with ``subject_unresolved``."""
    check = _resolved_subject_check(resources, resolves_nothing=resolves_nothing)

    def of_an_evaluation(evaluation: RuntimeEvaluation) -> None:
        check(evaluation.subject.key, evaluation.subject.identities, evaluation.status, evaluation.status_reason)

    return of_an_evaluation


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
    size_bytes: int,
) -> object | None:
    """The document of kind ``model`` the files hold under the digest ``named``, or None when it is not given as its
    canonical JSON, with that digest and the ``size_bytes`` the record's register gives it, within the limits of
    documents called ``name`` (checked before it is parsed), and a document of that kind. A document whose length is
    not the size the register gives is refused whichever document it is: an applied identities document, the
    unresolved resources document, or the unit's document of a drift check."""
    data = files.get(named)
    if data is None:
        return None
    return parse_kept_document(data, named, model, name, size_bytes)


def parse_kept_document(
    data: bytes,
    named: str,
    model: type[ResourceIdentities | UnresolvedResources],
    name: ReadDocument,
    size_bytes: int,
) -> object | None:
    """``read_kept_document`` over the bytes ``data`` the files hold under the digest ``named``."""
    limits = READ_DOCUMENT_LIMITS[name]
    try:
        document = read_sent_document(data, size_bytes=size_bytes, named_digest=named, limits=limits)
        return model.model_validate(document)
    except (SentDocumentError, ValidationError):
        return None


@dataclass(frozen=True)
class KeptApplied:
    """What a reader keeps of the applied identities documents a record names once it has read each: the index over all
    of them, and the document of the record's own unit (None when it was served none), which is the one a check reads
    again. The others are let go of as soon as they are indexed."""

    unit_document: AppliedDocument | None
    index: AppliedIndex


@dataclass(frozen=True)
class KeptDocuments:
    """The documents a runtime check's record names that are not numbered files, each read once: ``document_problems``
    is what is wrong with each applied identities document and with the unresolved resources document (``where`` and
    ``what``, in the record's order), ``applied`` what is kept of the applied identities documents, or None when one is
    not given as the document of its unit or the documents together name more resources or characters than
    ``MAX_APPLIED_IDENTITIES_RESOURCES`` and ``MAX_APPLIED_IDENTITIES_CHARACTERS`` allow, and ``unresolved`` what the
    files hold as the unresolved resources document, None when they hold none or one of another length than the
    register says."""

    document_problems: list[tuple[str, str]]
    applied: KeptApplied | None
    unresolved: UnresolvedResources | None


# The size ``register_size_of`` gives a file the register does not list: no file has it, so a file read with it is
# never taken for the one named.
NO_SIZE_LISTED: Final = -1
# Where a record names its unresolved resources document.
UNRESOLVED_RESOURCES_WHERE: Final = "change.unresolved_resources_digest"


def register_size_of(car: CAR, named: str) -> int:
    """The size the record's evidence register gives the file with the digest ``named``, or ``NO_SIZE_LISTED`` when it
    lists none."""
    return next((ref.size_bytes for ref in car.evidence_refs if ref.digest == named), NO_SIZE_LISTED)


def length_refusal(data: bytes | None, size: int) -> str | None:
    """Why ``data`` is refused for its length: it is not as long as the register says, ``size`` bytes. None when no file
    is given (another message says so), when the register lists none, or when the length is the size."""
    if data is None or size == NO_SIZE_LISTED or len(data) == size:
        return None
    return f"is not as long as the evidence register says: it holds {len(data)} bytes, the register gives {size}"


def characters_named_by(identities: ResourceIdentities, new_types: set[tuple[IacTool, str | None]]) -> int:
    """The characters of the strings an index over ``identities`` keeps: for each resolved resource its address and its
    cloud identifier, for each resource removed as deleted its cloud identifier, and for each of ``new_types`` the
    type (the resource types of the unresolved entries no document read before has, which an index keeps once however
    many documents name them: ``AppliedIndexBuilder.new_unresolved_types``). Characters are counted, not bytes, as an
    index holds a string of one-byte characters in one byte each, and any other in more, and addresses and identifiers
    are ASCII in practice."""
    resolved = sum(len(each.iac.address) + len(each.cloud.identifier.value) for each in identities.resolved)
    deleted = sum(len(each.cloud.identifier.value) for each in identities.removed or [] if each.removal == "deleted")
    return resolved + deleted + sum(len(kind) for _, kind in new_types if kind is not None)


def _read_applied(
    car: CAR, change: IacRuntimeCheck, files: KeptFiles
) -> tuple[list[tuple[str, str]], KeptApplied | None]:
    """Each applied identities document the record names, read from ``files`` one at a time and indexed: what is wrong
    with each, and what is kept (see ``KeptApplied``). It stops at the first document that brings the resources the
    documents name together over ``MAX_APPLIED_IDENTITIES_RESOURCES``, or the characters of what the index keeps of them
    over ``MAX_APPLIED_IDENTITIES_CHARACTERS``, and reads no other after it; a document that passes either limit is a
    problem and leaves nothing kept (see ``KeptApplied``)."""
    problems: list[tuple[str, str]] = []
    builder = AppliedIndexBuilder()
    unit_document: AppliedDocument | None = None
    given = True
    resources = characters = 0
    for number, entry in enumerate(change.applied_identities):
        where = f"change.applied_identities.{number}"
        data = files.identities.get(entry.digest)
        size = register_size_of(car, entry.digest)
        length_problem = length_refusal(data, size)
        if length_problem is not None:
            problems.append((where, length_problem))
            given = False
            continue
        found = (
            parse_kept_document(data, entry.digest, ResourceIdentities, "resource_identities", size)
            if data is not None
            else None
        )
        if not isinstance(found, ResourceIdentities):
            problems.append((where, "is not a resource identities document the files hold with the digest it names"))
            given = False
            continue
        if found.unit != entry.unit:
            problems.append((where, "is the document of another unit than the one it names"))
            given = False
            continue
        if not set(entry.withheld_addresses) <= {resolved.iac.address for resolved in found.resolved}:
            problems.append((where, "withholds an address its document does not list as resolved"))
        named = len(found.resolved) + len(found.removed or []) + len(found.unresolved)
        long = characters_named_by(found, builder.new_unresolved_types(found))
        too_many = applied_identities_resource_count_problem(
            resources, named
        ) or applied_identities_character_count_problem(characters, long)
        if too_many is not None:
            problems.append((where, too_many))
            given = False
            break
        resources, characters = resources + named, characters + long
        document = AppliedDocument(entry, found)
        builder.add(document)
        if entry.unit == car.unit:
            unit_document = document
    return problems, KeptApplied(unit_document, builder.index()) if given else None


def kept_applied(car: CAR, change: IacRuntimeCheck, files: KeptFiles) -> KeptApplied | None:
    """Each applied identities document the record names, read from the files and indexed, or None when one is not
    given as the document of its unit or the documents together pass the limit of resources or of characters
    (``runtime_resolution_problems`` says which)."""
    return _read_applied(car, change, files)[1]


def read_kept_documents(car: CAR, change: IacRuntimeCheck, files: KeptFiles) -> KeptDocuments:
    """Each applied identities document and the unresolved resources document the record names, read once from
    ``files``, in this order. A document whose length is not the size the register gives it is refused, the unresolved
    resources document as well as an applied identities one."""
    problems, applied = _read_applied(car, change, files)
    size = register_size_of(car, change.unresolved_resources_digest)
    data = files.identities.get(change.unresolved_resources_digest)
    refusal = length_refusal(data, size)
    if refusal is not None:
        problems.append((UNRESOLVED_RESOURCES_WHERE, refusal))
        return KeptDocuments(problems, applied, None)
    unresolved = (
        parse_kept_document(data, change.unresolved_resources_digest, UnresolvedResources, "unresolved_resources", size)
        if data is not None
        else None
    )
    return KeptDocuments(problems, applied, unresolved if isinstance(unresolved, UnresolvedResources) else None)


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
