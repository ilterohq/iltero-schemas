"""The numbered files that hold the resources a runtime check's reading resolves to its unit, beside its record.

A reading of a large environment can name more resources of one unit than a record can hold. The record keeps their
count and the digest of each file (``RuntimeCheckResolutions``); each file (``RuntimeResolutionFile``) holds, in the
order of the resources' cloud identities, for each resource the identity, the tool and the address in the unit's
configuration. What every entry would repeat is said once, in the file: the run, the unit, the digest of the reading and
the digest of the unit's applied identities document, which names the run that bound the resources and when. A reader
puts each entry back together from those (``runtime_resolution_reading``) and works the resolution out again from the
applied identities documents.

A file holds at most ``RESOLUTIONS_PER_FILE`` entries and ``BYTES_PER_FILE`` bytes, as an evaluation file does
(``models.iac.runtime_evaluation_files``); the rules for cutting a list into files, reading one file and checking the
files together are those of ``models.common.numbered_files``. ``write_resolutions`` is the one way two writers cut the
same resolutions into the same files.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Annotated, Any, Final, Literal

from pydantic import Field, model_validator

from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.fields import Address, Digest, Identifier, UnitName
from iltero_schemas.models.common.numbered_files import (
    FileLimits,
    NumberedFileKind,
    NumberedFilesWriterFaultError,
    split_into_files,
)
from iltero_schemas.models.common.size_limits import MAX_RESOURCES
from iltero_schemas.models.iac.identity_resolution import ReadIdentity, identity_key
from iltero_schemas.models.iac.runtime_evaluation_files import (
    BYTES_PER_FILE,
    EVALUATION_FILE_REF_ID_FOLDER,
    MAX_CITED_FILES_BYTES,
    MAX_EVALUATION_FILES_BYTES,
    VALUES_PER_FILE,
)
from iltero_schemas.models.iac.tool_names import IacTool

__all__ = [
    "ListedResolutionFile",
    "MAX_RESOLUTIONS",
    "MAX_RESOLUTION_FILES",
    "MAX_RESOLUTION_FILES_BYTES",
    "RESOLUTIONS_FILE_KIND",
    "RESOLUTIONS_PER_FILE",
    "RESOLUTION_FILES",
    "RESOLUTION_FILE_LIMITS",
    "RESOLUTION_FILE_REF_ID_FOLDER",
    "RUNTIME_FILE_REF_ID_FOLDERS",
    "RuntimeCheckResolutions",
    "RuntimeResolutionEntry",
    "RuntimeResolutionFile",
    "WrittenResolutions",
    "resolution_file_path",
    "resolution_file_ref_id",
    "resolution_files_identity",
    "write_resolutions",
]

# The kind of a file of a unit's resolved resources.
RESOLUTIONS_FILE_KIND: Final = "RuntimeResolutions"
# The most resolutions one file holds, and, as for an evaluation file, the most bytes and JSON values: an entry holds
# about eight values, so 5,000 of them are far under ``VALUES_PER_FILE``.
RESOLUTIONS_PER_FILE: Final = 5_000
# The most resolutions a unit's runtime check keeps: the most resources a list may name.
MAX_RESOLUTIONS: Final = MAX_RESOURCES
# The most files a unit's resolutions fill, whatever their entries. An entry can reach about 20 KB: an ARN and an
# address of 2,048 characters each, some of which JSON writes in several bytes. Files of such entries, cut by their
# bytes, stay just under 5 MiB, so the 512 MiB of ``MAX_RESOLUTION_FILES_BYTES`` hold 512 MiB / (5 MiB - 20 KB), about
# 103 of them; 120 leaves room. At the usual 159 bytes an entry, 100,000 resolutions fit in 20 files.
MAX_RESOLUTION_FILES: Final = 120
# The most bytes of all of a unit's resolution files: what is left of ``MAX_CITED_FILES_BYTES`` once the evaluation
# files have their share, so a record within every limit stays within what a record may cite.
MAX_RESOLUTION_FILES_BYTES: Final = MAX_CITED_FILES_BYTES - MAX_EVALUATION_FILES_BYTES
RESOLUTION_FILE_LIMITS: Final = FileLimits(
    entries_per_file=RESOLUTIONS_PER_FILE,
    bytes_per_file=BYTES_PER_FILE,
    values_per_file=VALUES_PER_FILE,
    files=MAX_RESOLUTION_FILES,
    entries_in_all=MAX_RESOLUTIONS,
    bytes_in_all=MAX_RESOLUTION_FILES_BYTES,
)
RESOLUTION_FILE_REF_ID_FOLDER: Final = "runtime/resolutions/"


class RuntimeResolutionEntry(StrictModel):
    """A resource of the reading that resolves to the file's unit: its cloud identity, and the tool and the address of
    the resource of the unit's configuration it is the identifier of."""

    identity: ReadIdentity
    """The cloud identity of the resource that was read: its provider, identifier scheme and value."""
    tool: IacTool
    """The infrastructure as code (IaC) tool whose configuration holds the resource."""
    address: Address
    """The address, in the unit's configuration, of the resource the cloud identity is bound to."""

    @property
    def order_key(self) -> tuple[str, str, str]:
        """Where the entry comes among those of its unit: its cloud identity's provider, scheme and value."""
        return identity_key(self.identity)


class RuntimeResolutionFile(StrictModel):
    """A file of a unit's resolved resources: the run, unit, reading and applied identities document they come from, its
    place in the list, and the entries, in strictly increasing order of their cloud identities."""

    api_version: Literal["iltero.com/v1"] = Field(alias="apiVersion")
    """The version of the document format, always ``iltero.com/v1``."""
    kind: Literal["RuntimeResolutions"]
    """Always ``RuntimeResolutions``, which tells this document apart from other kinds."""
    run: Identifier
    """The id of the run the resolutions belong to."""
    unit: UnitName
    """The name of the unit the listed resources resolve to."""
    reading_digest: Digest
    """The digest of the reading of the deployed resources that the entries come from."""
    identities_digest: Digest
    """The digest of the unit's applied identities document the resolutions were worked out against."""
    number: Annotated[int, Field(ge=1, le=MAX_RESOLUTION_FILES)]
    """The file's number in the unit's numbered list of resolution files, which starts at 1."""
    resolutions: Annotated[list[RuntimeResolutionEntry], Field(min_length=1, max_length=RESOLUTIONS_PER_FILE)]
    """The resources that resolve to the unit, at least one, in strictly increasing order of their cloud identities'
    provider, scheme and value."""

    @model_validator(mode="after")
    def _in_order(self) -> RuntimeResolutionFile:
        keys = [entry.order_key for entry in self.resolutions]
        if any(earlier >= later for earlier, later in zip(keys, keys[1:], strict=False)):
            raise ValueError("the resolutions of a file are in strictly increasing order of their identities")
        return self


class ListedResolutionFile(StrictModel):
    """One of the files of resolutions the record lists: its digest and how many resolutions it holds. The record's
    evidence register gives its path and size."""

    digest: Digest
    """The digest of the file of resolutions."""
    count: Annotated[int, Field(ge=1, le=RESOLUTIONS_PER_FILE)]
    """How many resolutions the file holds: at least 1, at most 5,000."""


class RuntimeCheckResolutions(StrictModel):
    """What a runtime check's record says of the resources of its reading that resolve to its unit, which are kept in
    numbered files beside it: how many there are, and the files, in order."""

    count: Annotated[int, Field(ge=0, le=MAX_RESOLUTIONS)]
    """How many resources of the reading resolve to the unit, which equals the sum of the files' counts."""
    files: Annotated[list[ListedResolutionFile], Field(max_length=MAX_RESOLUTION_FILES)]
    """The numbered files that hold the resources of the reading that resolve to the unit, in the order of their
    numbers, each with its digest and count; each file once."""

    @model_validator(mode="after")
    def _consistent(self) -> RuntimeCheckResolutions:
        if sum(each.count for each in self.files) != self.count:
            raise ValueError("the resolutions of a runtime check's files add up to the count the record gives")
        if len({each.digest for each in self.files}) != len(self.files):
            raise ValueError("a runtime check lists each file of resolutions once")
        return self


def _read_entry(written: Any, identity: Mapping[str, str]) -> RuntimeResolutionEntry:
    return RuntimeResolutionEntry.model_validate(written)


def _order_of(entry: RuntimeResolutionEntry) -> tuple[str, str, str]:
    return entry.order_key


RESOLUTION_FILES: Final[NumberedFileKind[RuntimeResolutionEntry]] = NumberedFileKind(
    kind=RESOLUTIONS_FILE_KIND,
    entries_key="resolutions",
    limits=RESOLUTION_FILE_LIMITS,
    parse=_read_entry,
    dump=lambda entry: entry.model_dump(mode="json"),
    order_key=_order_of,
)


def resolution_files_identity(run: str, unit: str, reading_digest: str, identities_digest: str) -> dict[str, str]:
    """What every file of one unit's resolutions says: the run, the unit, the digest of the reading and the digest of
    the unit's applied identities document the resolutions were worked out against."""
    return {"identities_digest": identities_digest, "reading_digest": reading_digest, "run": run, "unit": unit}


def _resolution_files_folder(unit: str) -> str:
    """The folder of a unit's resolution files in a record as uploaded; the register names each file in it."""
    return f"units/{unit}/runtime/resolutions/"


def resolution_file_ref_id(number: int) -> str:
    """The name the register gives the resolution file ``number``; a package moves a file's path and keeps this name."""
    return f"{RESOLUTION_FILE_REF_ID_FOLDER}{number:03d}.json"


def resolution_file_path(unit: str, number: int) -> str:
    """The path the register of the record of ``unit`` names the resolution file ``number`` at. Three digits keep the
    paths of up to ``MAX_RESOLUTION_FILES`` files in the order of their numbers."""
    return f"{_resolution_files_folder(unit)}{number:03d}.json"


# The folders of the names the register gives the numbered files of a runtime check: its evaluation files, then its
# resolution files. A name that starts with one is of that kind of file.
RUNTIME_FILE_REF_ID_FOLDERS: Final = (EVALUATION_FILE_REF_ID_FOLDER, RESOLUTION_FILE_REF_ID_FOLDER)


@dataclass(frozen=True)
class WrittenResolutions:
    """The body and the bytes of every file of written resolutions."""

    body: RuntimeCheckResolutions
    files: list[bytes]


def write_resolutions(resolutions: Iterable[RuntimeResolutionEntry], identity: Mapping[str, str]) -> WrittenResolutions:
    """The body and the files that hold ``resolutions``, in any order; ``identity`` is what every file says
    (``resolution_files_identity``). Nothing is given unless every limit holds: ``NumberedFilesLimitError`` when there
    are more resolutions, more files or more bytes than the limits of ``RESOLUTION_FILES`` allow, or an entry is larger
    than a file; ``NumberedFilesWriterFaultError`` when two entries name one cloud identity or one resource of the
    unit's configuration (one tool and address)."""
    ordered = sorted(resolutions, key=RESOLUTION_FILES.order_key)
    resources = [(entry.tool, entry.address) for entry in ordered]
    if len(set(resources)) != len(resources):
        raise NumberedFilesWriterFaultError("two resolutions name one resource of the unit's configuration")
    written = list(split_into_files(RESOLUTION_FILES, identity, ordered))
    body = RuntimeCheckResolutions(
        count=len(ordered),
        files=[ListedResolutionFile(digest=each.summary.digest, count=each.summary.count) for each in written],
    )
    return WrittenResolutions(body, [each.data for each in written])
