"""What a runtime check's record keeps of resolving the cloud resources it read (``models.iac.identity_resolution``),
and the checks a reader makes of it from the files the record kept.

A record of a runtime check lists, for its own unit, each resource of the reading that resolves to the unit
(``RuntimeResolution``), and keeps the applied identities documents it was resolved against, by the digests the run
statement signs (``AppliedIdentities``). The resources that resolve to no unit are in the run's one document of them
(``UnresolvedResources``), which the record keeps too. A reader works every resolution out again from those documents.
It also counts the resources the unit's document binds that the reading did not name, the entries it lists without a
cloud identifier and the addresses the server withheld, which the stage lists as gaps
(``models.iac.unread_resources``).
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from types import MappingProxyType
from typing import TYPE_CHECKING, Final, Literal

from pydantic import ValidationError

from iltero_schemas.kinds.iac.addresses import RESOURCE_TYPE_OF_ADDRESS
from iltero_schemas.kinds.iac.tables import kind_of
from iltero_schemas.models.common.assertion import Stage, Target, ToolSelector
from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.coverage import RESOLUTIONS_CUT_SHORT_REASON
from iltero_schemas.models.common.coverage_gaps import count_of
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.common.fields import Identity
from iltero_schemas.models.common.sent_documents import SentDocumentError, SentDocumentLimits, read_sent_document
from iltero_schemas.models.common.subjects import CLOUD_IDENTITY_SCHEMES
from iltero_schemas.models.iac.applied_identities import AppliedIdentities
from iltero_schemas.models.iac.identity_resolution import (
    ACCOUNT_AND_REGION_OF_IDENTITY,
    KIND_OF_IDENTITY,
    AppliedDocument,
    AppliedIndex,
    MatchedByIdentifier,
    NotResolved,
    ReadIdentity,
    identity_key,
    index_applied_documents,
    kind_an_identifier_tells,
    resolve_in_index,
)
from iltero_schemas.models.iac.resource_identities import ResourceIdentities
from iltero_schemas.models.iac.stage_assertions import stage_targets
from iltero_schemas.models.iac.tool_names import ADDRESS_SCHEMES
from iltero_schemas.models.iac.unread_resources import NOTHING_UNREAD, selects_type, unread_resources
from iltero_schemas.models.iac.unresolved_resources import UnresolvedResources, check_identities_sorted_once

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


def check_resolutions(resolutions: Sequence[RuntimeResolution]) -> None:
    """Raise ``ValueError`` unless the identities of ``resolutions`` are sorted, each once, and no two resolve to one
    address."""
    check_identities_sorted_once([each.identity for each in resolutions], "the resolutions")
    addresses = [(each.resolution.unit, each.resolution.address) for each in resolutions]
    if len(set(addresses)) != len(addresses):
        raise ValueError("no two resolutions of a record are of one resource of the configuration")


def check_resolution_copies(
    unit: str, resolutions: Sequence[RuntimeResolution], applied: Sequence[AppliedIdentities]
) -> None:
    """Raise ``ValueError`` unless each resolution is of ``unit`` and names the run and the time that ``applied``, the
    entries the record was served, give for its unit."""
    signed = {entry.unit: entry for entry in applied}
    for each in resolutions:
        found = each.resolution
        entry = signed.get(found.unit)
        if found.unit != unit:
            raise ValueError("a record keeps only the resolutions to its own unit")
        if entry is None or (entry.bound_by_run, entry.bound_at) != (found.bound_by_run, found.bound_at):
            raise ValueError(
                "a resolution names the run and the time of the applied identities document its unit was served"
            )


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


def check_resolved_subjects(
    events: Sequence[AssuranceEvent], resolutions: Sequence[RuntimeResolution], *, resolves_nothing: bool
) -> None:
    """Raise ``ValueError`` unless each evaluation of ``events`` about a resource is about one a resolution names
    (``resolved_subject_check``)."""
    check = resolved_subject_check(resolutions, resolves_nothing=resolves_nothing)
    for event in events:
        check(event)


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


def runtime_resolution_problems(car: CAR, change: IacRuntimeCheck, files: KeptFiles) -> list[tuple[str, str]]:
    """Where a record of a runtime check is not what resolving its reading again gives, as (where, what) pairs, worked
    out from the documents ``files`` holds by digest (``KeptFiles.identities``): each applied identities document and
    the unresolved resources document is given, is its register entry's canonical JSON and is of the record's unit or
    run, and the unresolved resources document is of the record's reading; each resolution of the record and each entry
    of the unresolved resources document is what ``resolve_cloud_identity`` gives for its identity, so none is labelled
    not managed that a document binds and none is bound to another address; no resource is in both; the reading covers
    the account and region of each; each address the server withheld is listed as resolved in the document; and the
    stage lists each of the six counts of ``UnreadResources`` (the resources its unit's document binds that the
    reading did not name, the ones a reading made before the document was recorded could not compare, each split by
    whether an assertion of the stage selects the type, and the entries of a selected type listed without a cloud
    identifier or withheld by the server) exactly as many times as there are. A stage whose resolutions were cut short
    lists none but the withheld ones. When an assertion document of an evaluation is not given, the selected types are
    unknown, so none of the counts is compared and one problem says so. Call only on a record whose structure holds."""
    problems: list[tuple[str, str]] = []
    documents: list[AppliedDocument] = []
    for number, entry in enumerate(change.applied_identities):
        where = f"change.applied_identities.{number}"
        found = read_kept_document(files.identities, entry.digest, ResourceIdentities, "resource_identities")
        if not isinstance(found, ResourceIdentities):
            problems.append((where, "is not a resource identities document the files hold with the digest it names"))
        elif found.unit != entry.unit:
            problems.append((where, "is the document of another unit than the one it names"))
        else:
            documents.append(AppliedDocument(entry, found))
            if not set(entry.withheld_addresses) <= {resolved.iac.address for resolved in found.resolved}:
                problems.append((where, "withholds an address its document does not list as resolved"))
    unresolved = read_kept_document(
        files.identities, change.unresolved_resources_digest, UnresolvedResources, "unresolved_resources"
    )
    where = "change.unresolved_resources_digest"
    if not isinstance(unresolved, UnresolvedResources):
        problems.append((where, "is not an unresolved resources document the files hold with the digest it names"))
    elif unresolved.run != car.run.id:
        problems.append((where, "is the unresolved resources of another run"))
    elif (unresolved.read_at, unresolved.reading_digest) != (
        change.read_at,
        car.stages[Stage.RUNTIME].redaction.input.digest,
    ):
        problems.append((where, "is the unresolved resources of another reading than the record's"))
    if problems or not isinstance(unresolved, UnresolvedResources):
        return problems
    index = index_applied_documents(documents)
    unresolved_name = "the unresolved resources document, resources"
    against = "is not what resolving its identity against the applied identities documents gives"
    # An empty reading (no time) names no resource, so it lists no resolution and no unresolved resource.
    if change.read_at is not None:
        for number, each in enumerate(change.resolutions):
            if resolve_in_index(each.identity, index, change.read_at) != each.resolution:
                where = f"change.resolutions.{number}"
                problems.append((where, against))
        for number, resource in enumerate(unresolved.resources):
            if resolve_in_index(resource.identity, index, change.read_at) != resource.resolution:
                where = f"{unresolved_name}.{number}"
                problems.append((where, against))
    named = {identity_key(each.identity) for each in change.resolutions}
    named_unresolved = {identity_key(resource.identity) for resource in unresolved.resources}
    if named & named_unresolved:
        problems.append(("change.resolutions", "names a resource the unresolved resources document lists too"))
    named_identities = [*(each.identity for each in change.resolutions), *(r.identity for r in unresolved.resources)]
    if (uncovered := reading_covers_problems(change, named_identities)) is not None:
        problems.append(("change.reading_covers", uncovered))
    unit_document = next((document for document in documents if document.entry.unit == car.unit), None)
    cut_short = car.stages[Stage.RUNTIME].coverage.truncated
    targets, not_given = stage_targets(car, Stage.RUNTIME, files)
    if not_given:
        problems.append(
            (
                "stages.runtime.coverage.gaps",
                "cannot be recomputed: the assertion document of an evaluation of the stage is not given",
            )
        )
        return problems
    unread = NOTHING_UNREAD
    if unit_document is not None:
        unread = unread_resources(unit_document, index, named | named_unresolved, change.read_at, targets)
        if cut_short.value and cut_short.reason == RESOLUTIONS_CUT_SHORT_REASON:
            # The resolutions the stage lists are only some of them, so what the reading did not name is unknown;
            # what the server withheld does not depend on the reading.
            unread = replace(NOTHING_UNREAD, withheld_selected=unread.withheld_selected)
    for kind, found_count in unread.listed_kinds():
        listed = _listed(car, kind)
        if listed != found_count:
            problems.append(
                (
                    "stages.runtime.coverage.gaps",
                    f"the count it lists as {kind} ({listed}) is not the count of resources the applied identities "
                    f"documents leave that way ({found_count})",
                )
            )
    return problems


def reading_names_problems(
    car: CAR, change: IacRuntimeCheck, files: KeptFiles, applied: KeptApplied | None, named: Sequence[ReadIdentity]
) -> list[tuple[str, str]]:
    """Where the resources of a record are not the ones the reading names, as (where, what) pairs: ``named`` are the
    cloud identities the kept reading names. Each is recomputed against the applied identities documents the record
    keeps (``applied``, read from ``files``): one that resolves to the record's unit is one of its resolutions, one
    that resolves to no unit is in the unresolved resources document, and one that resolves to another unit is in
    neither; and every resource either lists is named by the reading. A stage whose resolutions were cut short lists
    only some of its resolutions, so it is not asked to list each, but none is listed as resolving to no unit.
    Documents that are not given are reported by ``runtime_resolution_problems``."""
    if change.read_at is None:
        return []
    if applied is None:
        return []
    unresolved = read_kept_document(
        files.identities, change.unresolved_resources_digest, UnresolvedResources, "unresolved_resources"
    )
    if not isinstance(unresolved, UnresolvedResources):
        return []
    index = applied.index
    cut_short = car.stages[Stage.RUNTIME].coverage.truncated
    resolutions_listed_in_full = not (cut_short.value and cut_short.reason == RESOLUTIONS_CUT_SHORT_REASON)
    here = {identity_key(each.identity) for each in change.resolutions}
    elsewhere = {identity_key(resource.identity) for resource in unresolved.resources}
    problems: list[tuple[str, str]] = []
    named_keys: set[tuple[str, str, str]] = set()
    for identity in named:
        key = identity_key(identity)
        named_keys.add(key)
        found = resolve_in_index(identity, index, change.read_at)
        if isinstance(found, NotResolved):
            where, listed = "the unresolved resources document", key in elsewhere and key not in here
        elif found.unit == car.unit:
            # A stage whose resolutions were cut short lists only some of them, so it is not asked to list this one,
            # but it never lists it as resolving to no unit.
            where, listed = (
                "change.resolutions",
                (key in here or not resolutions_listed_in_full) and key not in elsewhere,
            )
        else:
            where, listed = "a resource of another unit", key not in here and key not in elsewhere
        if not listed:
            problems.append((where, "is not where resolving a resource the reading names puts it"))
    if not (here | elsewhere) <= named_keys:
        problems.append(("change.resolutions", "lists a resource the reading does not name"))
    return problems
