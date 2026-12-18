"""A runtime check's resolved resources, read from the files its record lists, and what the files and the record say
together.

``read_resolution_files`` (``read_resolutions`` reads the applied identities documents first) takes each file the body
lists (``IacRuntimeCheck.resolutions.files``) from the files a reader
gives (``KeptFiles.resolution_files``, by digest) when it reaches it and never before, reads it as the one rule for a
file of resolutions says (``numbered_files.read_numbered_file``: the digest is checked before anything is parsed), and
lets go of it before it takes the next, so no two files are held at once and each is read once. It checks the files
together (``numbered_files.check_sequence``), and then, for each entry, that no resource of the unit's configuration is
named twice, that resolving its identity again against the applied identities documents the record was served gives the
resource the entry names, run and time included, and that the reading covered its account and region. The resolutions
are given only when the files and the record agree and every file was given.

A file that is not given gets a message that names it as not given (``numbered_files.FileNotGiven``), never one about a
digest that does not match; when it is the only kind of problem the files have, the result is ``some_not_given``, and
the checks that need every resolution are skipped. What a reader gives for each file is in ``kept_files.KeptFiles``.

``resolution_problems_of`` and ``reading_names_problems`` check the resolutions against the documents, which they are
given already read, and the reading the record kept; ``runtime_resolution_problems`` reads what they need first.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final, Literal

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.coverage_gaps import count_of
from iltero_schemas.models.common.numbered_files import (
    FileProblem,
    FileSummary,
    ListedFile,
    check_sequence,
    listing_problems,
    problem_pairs,
    read_numbered_file,
)
from iltero_schemas.models.iac.applied_identities import AppliedIdentities
from iltero_schemas.models.iac.identity_resolution import (
    MATCHED,
    MatchedByIdentifier,
    NotResolved,
    ReadIdentity,
    identity_key,
    resolve_in_index,
)
from iltero_schemas.models.iac.resolved_resources import ResolvedResources
from iltero_schemas.models.iac.runtime_resolution_files import (
    RESOLUTION_FILES,
    resolution_file_ref_id,
    resolution_files_identity,
)
from iltero_schemas.models.iac.runtime_resolutions import (
    UNRESOLVED_RESOURCES_WHERE,
    KeptApplied,
    KeptDocuments,
    RuntimeResolution,
    kept_applied,
    read_kept_documents,
    reading_covers_problems,
)
from iltero_schemas.models.iac.stage_assertions import stage_targets
from iltero_schemas.models.iac.unread_resources import NOTHING_UNREAD, unread_resources
from iltero_schemas.models.iac.unresolved_resources import UnresolvedResources

if TYPE_CHECKING:
    from iltero_schemas.change_types.iac.runtime_check import IacRuntimeCheck
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.kept_files import KeptFiles

__all__ = [
    "APPLIED_IDENTITIES_NOT_GIVEN",
    "COVERS_WHERE",
    "EMPTY_READING",
    "FILES_WHERE",
    "NOT_WHAT_RESOLVING_GIVES",
    "NO_APPLIED_IDENTITIES_ENTRY",
    "OF_A_RESOURCE_TWICE",
    "RESOLUTION_PLACE",
    "ResolutionsRead",
    "listed_resolution_files",
    "read_resolution_files",
    "read_resolutions",
    "reading_names_problems",
    "resolution_problems_of",
    "runtime_resolution_problems",
]

# Where the problems of the files are, and of a resolution by its place in the order of all the files.
FILES_WHERE: Final = "change.resolutions.files"
RESOLUTION_PLACE: Final = "resolutions"
COVERS_WHERE: Final = "change.reading_covers"
# What is listed for a resolution of the files that does not hold.
NOT_WHAT_RESOLVING_GIVES = "is not what resolving its identity against the applied identities documents gives"
OF_A_RESOURCE_TWICE = "is of a resource of the unit's configuration that an earlier resolution is of too"
NO_APPLIED_IDENTITIES_ENTRY = "are listed although the record names no applied identities document of its unit"
EMPTY_READING = "are listed although the reading is empty, so it has no time to resolve them at"
APPLIED_IDENTITIES_NOT_GIVEN = (
    "are listed although an applied identities document the record names is not given as the document of its unit"
)


@dataclass(frozen=True)
class ResolutionsRead:
    """What reading a runtime check's resolution files gave: the problems, as (where, what) pairs, and how far the files
    could be read. ``files_read`` is ``complete`` when every file was read and agrees with the record, so the problems
    are none and ``resolutions`` is every resolution, in order; ``some_not_given`` when the only problems are files the
    record lists that are not given, and ``refused`` when a file, the listing or an entry is refused for another reason.
    ``resolutions`` is empty unless ``files_read`` is ``complete``. ``resources`` is the same resolutions, indexed once
    for the checks that follow (``ResolvedResources``). The message of a file not given is a
    ``numbered_files.FileNotGiven``."""

    resolutions: list[RuntimeResolution]
    files_read: Literal["complete", "some_not_given", "refused"]
    problems: list[tuple[str, str]]
    resources: ResolvedResources


def listed_resolution_files(car: CAR, change: IacRuntimeCheck) -> list[ListedFile]:
    """What the record says of its resolution files: each file's digest and count, and its size from the register (zero
    for a file the register does not hold, which the record's own checks refuse)."""
    sizes = {(ref.ref_id, ref.digest): ref.size_bytes for ref in car.evidence_refs}
    return [
        ListedFile(each.digest, each.count, sizes.get((resolution_file_ref_id(number), each.digest), 0))
        for number, each in enumerate(change.resolutions.files, 1)
    ]


def _unit_entry(car: CAR, change: IacRuntimeCheck) -> AppliedIdentities | None:
    return next((entry for entry in change.applied_identities if entry.unit == car.unit), None)


def _refused(problems: list[tuple[str, str]]) -> ResolutionsRead:
    return ResolutionsRead([], "refused", problems, ResolvedResources(()))


def read_resolutions(car: CAR, change: IacRuntimeCheck, files: KeptFiles) -> ResolutionsRead:
    """The resolutions of a runtime check's resolution files, or the problems that keep them from being read (see the
    module docstring); the applied identities documents are read first. Call only on a record whose structure holds."""
    return read_resolution_files(car, change, files, kept_applied(car, change, files))


def read_resolution_files(
    car: CAR, change: IacRuntimeCheck, files: KeptFiles, applied: KeptApplied | None
) -> ResolutionsRead:
    """``read_resolutions`` given the applied identities documents the record names, already read (None when one is not
    given as the document of its unit, or when the documents together pass the resources or the characters limit,
    ``MAX_APPLIED_IDENTITIES_RESOURCES`` and ``MAX_APPLIED_IDENTITIES_CHARACTERS``)."""
    listed = listed_resolution_files(car, change)
    count = change.resolutions.count
    # What the record lists is checked first, so no file is opened when its listed size or count is over a limit.
    refused = listing_problems(RESOLUTION_FILES, listed, count)
    if refused:
        return _refused(problem_pairs(refused, listed, FILES_WHERE, resolution_file_ref_id))
    if not listed:
        return ResolutionsRead([], "complete", [], ResolvedResources(()))
    entry = _unit_entry(car, change)
    if entry is None:
        return _refused([(FILES_WHERE, NO_APPLIED_IDENTITIES_ENTRY)])
    if change.read_at is None:
        return _refused([(FILES_WHERE, EMPTY_READING)])
    if applied is None:
        return _refused([(FILES_WHERE, APPLIED_IDENTITIES_NOT_GIVEN)])
    identity = resolution_files_identity(
        car.run.id, car.unit, car.stages[Stage.RUNTIME].redaction.input.digest, entry.digest
    )
    found: list[RuntimeResolution] = []
    resources: set[tuple[str, str]] = set()
    entry_problems: list[tuple[str, str]] = []
    summaries: list[FileSummary | FileProblem] = []
    position = 0
    for place, each in enumerate(listed, 1):
        # The file is taken from the reader's files when it is reached, and let go of before the next.
        result = read_numbered_file(
            RESOLUTION_FILES, identity, files.resolution_files.get(each.digest), each.digest, place
        )
        if isinstance(result, FileProblem):
            summaries.append(result)
            position += each.count
            continue
        summaries.append(result.summary)
        for parsed in result.entries:
            resolution = RuntimeResolution(
                identity=parsed.identity,
                resolution=MatchedByIdentifier(
                    outcome=MATCHED,
                    tool=parsed.tool,
                    unit=car.unit,
                    address=parsed.address,
                    bound_by_run=entry.bound_by_run,
                    bound_at=entry.bound_at,
                ),
            )
            found.append(resolution)
            where = f"{RESOLUTION_PLACE}.{position}"
            position += 1
            if (parsed.tool, parsed.address) in resources:
                entry_problems.append((where, OF_A_RESOURCE_TWICE))
            resources.add((parsed.tool, parsed.address))
            if resolve_in_index(parsed.identity, applied.index, change.read_at) != resolution.resolution:
                entry_problems.append((where, NOT_WHAT_RESOLVING_GIVES))
    problems = check_sequence(RESOLUTION_FILES, listed, count, summaries)
    if problems:
        pairs = problem_pairs(problems, listed, FILES_WHERE, resolution_file_ref_id)
        only_absent = all(each.type == "absent" for each in problems) and not entry_problems
        return ResolutionsRead(
            [], "some_not_given" if only_absent else "refused", [*pairs, *entry_problems], ResolvedResources(())
        )
    covers = reading_covers_problems(change, [each.identity for each in found])
    entry_problems += [] if covers is None else [(COVERS_WHERE, covers)]
    if entry_problems:
        return _refused(entry_problems)
    return ResolutionsRead(found, "complete", [], ResolvedResources(found))


def runtime_resolution_problems(car: CAR, change: IacRuntimeCheck, files: KeptFiles) -> list[tuple[str, str]]:
    """Where a record of a runtime check is not what resolving its reading again gives, as (where, what) pairs, worked
    out from the documents ``files`` holds by digest (``KeptFiles.identities``): each applied identities document and
    the unresolved resources document is given, is its register entry's canonical JSON and is of the record's unit or
    run, and the unresolved resources document is of the record's reading; each resolution of the files
    (``read_resolutions``) and each entry of the unresolved resources document is what ``resolve_cloud_identity`` gives
    for its identity, so none is labelled not managed that a document binds and none is bound to another address; no
    resource is in both; the reading covers the account and region of each; each address the server withheld is listed
    as resolved in the document; and the stage lists each of the six counts of ``UnreadResources`` (the resources its
    unit's document binds that the reading did not name, the ones a reading made before the document was recorded could
    not compare, each split by whether an assertion of the stage selects the type, and the entries of a selected type
    listed without a cloud identifier or withheld by the server) exactly as many times as there are. When a resolution
    file is not given, what needs every resolution is not checked. When an assertion document of an evaluation is not
    given, the selected types are unknown, so none of the counts is compared and one problem says so. Call only on a
    record whose structure holds. Each file is read once; ``runtime_file_checks.runtime_file_problems`` reads them once
    for this check and the scanner check together."""
    documents = read_kept_documents(car, change, files)
    read = read_resolution_files(car, change, files, documents.applied)
    return resolution_problems_of(car, change, files, documents, read)


def resolution_problems_of(
    car: CAR, change: IacRuntimeCheck, files: KeptFiles, kept: KeptDocuments, read: ResolutionsRead
) -> list[tuple[str, str]]:
    """What ``runtime_resolution_problems`` lists, from the documents ``kept`` and the resolutions ``read`` already
    read. It reads no applied identities document, unresolved resources document or resolution file."""
    problems: list[tuple[str, str]] = list(kept.document_problems)
    unresolved = kept.unresolved
    where = UNRESOLVED_RESOURCES_WHERE
    if unresolved is None:
        # A document refused for its length is already listed, with that reason.
        if all(problem_where != where for problem_where, _ in problems):
            problems.append((where, "is not an unresolved resources document the files hold with the digest it names"))
    elif unresolved.run != car.run.id:
        problems.append((where, "is the unresolved resources of another run"))
    elif (unresolved.read_at, unresolved.reading_digest) != (
        change.read_at,
        car.stages[Stage.RUNTIME].redaction.input.digest,
    ):
        problems.append((where, "is the unresolved resources of another reading than the record's"))
    if problems or kept.applied is None or unresolved is None:
        return problems
    problems += read.problems
    index = kept.applied.index
    unresolved_name = "the unresolved resources document, resources"
    against = "is not what resolving its identity against the applied identities documents gives"
    # An empty reading (no time) names no resource, so it lists no resolution and no unresolved resource.
    if change.read_at is not None:
        for number, resource in enumerate(unresolved.resources):
            if resolve_in_index(resource.identity, index, change.read_at) != resource.resolution:
                where = f"{unresolved_name}.{number}"
                problems.append((where, against))
    if read.files_read != "complete":
        return problems
    named = {identity_key(each.identity) for each in read.resolutions}
    named_unresolved = {identity_key(resource.identity) for resource in unresolved.resources}
    if named & named_unresolved:
        problems.append(("change.resolutions", "names a resource the unresolved resources document lists too"))
    named_identities = [*(each.identity for each in read.resolutions), *(r.identity for r in unresolved.resources)]
    if (uncovered := reading_covers_problems(change, named_identities)) is not None:
        problems.append((COVERS_WHERE, uncovered))
    unit_document = kept.applied.unit_document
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
    for kind, found_count in unread.listed_kinds():
        listed = count_of(car.stages[Stage.RUNTIME].coverage.gaps, kind)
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
    car: CAR,
    change: IacRuntimeCheck,
    unresolved: UnresolvedResources | None,
    applied: KeptApplied | None,
    named: Sequence[ReadIdentity],
    resolutions: Sequence[RuntimeResolution],
) -> list[tuple[str, str]]:
    """Where the resources of a record are not the ones the reading names, as (where, what) pairs: ``named`` are the
    cloud identities the kept reading names. Each is recomputed against the applied identities documents the record
    keeps (``applied``, already read): one that resolves to the record's unit is one of its ``resolutions``, one
    that resolves to no unit is in the unresolved resources document, and one that resolves to another unit is in
    neither; and every resource either lists is named by the reading. ``unresolved`` is what the files hold as the
    unresolved resources document. Documents that are not given are reported by ``runtime_resolution_problems``, and
    resolutions that are not all given are reported by ``read_resolutions``."""
    if change.read_at is None:
        return []
    if applied is None:
        return []
    if unresolved is None:
        return []
    index = applied.index
    here = {identity_key(each.identity) for each in resolutions}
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
            where, listed = "change.resolutions", key in here and key not in elsewhere
        else:
            where, listed = "a resource of another unit", key not in here and key not in elsewhere
        if not listed:
            problems.append((where, "is not where resolving a resource the reading names puts it"))
    if not (here | elsewhere) <= named_keys:
        problems.append(("change.resolutions", "lists a resource the reading does not name"))
    return problems
