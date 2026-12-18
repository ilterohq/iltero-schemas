"""The applied identities documents a runtime check's run was served, as the run statement signs them.

An applied identities document is a resource identities document a tracked change's post-deploy stage sent
(``ResourceIdentities``): the cloud identifier each resource of the configuration was bound to. A runtime check resolves
what it reads from the cloud against the documents it was served (``models.iac.identity_resolution``). The server signs,
for each unit, which document it served (by its digest, the digest of the document's canonical JSON), the run that bound
it, when it recorded it, and the addresses it withheld because another stack claims them. A record of the check copies
the entries it was resolved against, and a reader compares the copy with the statement.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Annotated, Final

from pydantic import Field, model_validator

from iltero_schemas.models.common.base import StrictModel, sorted_unique
from iltero_schemas.models.common.fields import Address, Digest, Timestamp, UnitName, Uuid
from iltero_schemas.models.common.size_limits import MAX_RESOURCES, MEBIBYTE
from iltero_schemas.models.common.units_file import MAX_UNITS

__all__ = [
    "AppliedIdentities",
    "AppliedIdentitiesList",
    "MAX_APPLIED_IDENTITIES_BYTES",
    "MAX_APPLIED_IDENTITIES_CHARACTERS",
    "MAX_APPLIED_IDENTITIES_RESOURCES",
    "applied_identities_character_count_problem",
    "applied_identities_resource_count_problem",
    "applied_identities_size_problem",
    "check_applied_identities",
]

# Three limits bound what a runtime check holds in memory while it reads the applied identities documents it was
# resolved against (a reader opens one at a time and indexes it, but may hold every document's bytes). Each was
# measured with scripts/measure_runtime_check.py in a Linux container on arm64 (times and memory vary with the
# hardware), on Python 3.13, checking a record of a run the server opened with 1,000,000 evaluations of 40 checks, the
# documents held as bytes and a reader that keeps what it reads of each evaluation. The memory is that of the measuring
# process (57 MiB) plus the checking process, which is how every figure below is given.
#
# The most the documents may hold together, in bytes, as their canonical JSON. It bounds documents whose bytes the
# index keeps almost none of: documents of 40 MiB each (the most one may be) of unresolved entries, which took a fixed
# part of about 476 MiB plus one byte of memory for each byte of documents (2,000 evaluations: 160 MiB took 639 MiB,
# 320 MiB took 801 MiB, 639 MiB took 1,125 MiB; twelve documents of 40 MiB took 962 MiB). Of such documents, 511 MiB
# held as bytes peaked at 1,081 MiB (measured) by the time the resource limit refused the third, and 383 MiB at 953 MiB,
# so the bytes held are a large part of what a check holds before either of the other two limits is reached.
MAX_APPLIED_IDENTITIES_BYTES: Final = 384 * MEBIBYTE

# The most resources the documents may name together, each listed as resolved, removed or unresolved. It bounds many
# documents of many short resources: the index keeps a small entry for each, and reading a document costs more the more
# resources it lists (each list of a document holds at most 100,000). With the record's own document of 125,000
# resources beside documents of 100,000 resources each of short addresses, 325,000 resources in three documents took
# 978 MiB, 625,000 in six took 1,178 MiB and 925,000 in nine took 1,367 MiB (fitted: 767 MiB plus 0.65 MiB for each
# thousand resources); at the limit, 300,000 resources in three documents took 903 MiB.
MAX_APPLIED_IDENTITIES_RESOURCES: Final = 300_000

# The most characters the documents may name together in the strings the index keeps: for each resolved resource its
# address and its cloud identifier, for each resource removed as deleted its cloud identifier, and for each resource
# type of an unresolved entry the type, once (``AppliedIdentitiesTally``). A string of ASCII characters is held in
# one byte each, which is what addresses and identifiers are in practice, so characters stand for memory. It bounds
# documents of few resources with long strings. With the longest addresses the contract allows (documents of about 40
# MiB, every identifier its own), 117 million characters took 937 MiB, 271 million took 1,264 MiB and 457 million took
# 1,659 MiB: 687 MiB plus 2.13 MiB for each million characters (fitted).
#
# The three limits together, with the record's own document of 125,000 resources beside documents of the other units
# that fill the most the limits leave, took:
#   175,000 resources of 100-character addresses (28 million characters)   967 MiB
#   175,000 resources of 150-character addresses (37 million characters)   934 MiB
#   175,000 resources of 200-character addresses (45 million characters)   980 MiB
#   175,000 resources of 626-character addresses (120 million characters)  999 MiB
#   55,000 resources of 2,048-character addresses (117 million characters) 935 MiB
#   57,000 unresolved entries, each of a resource type of 2,043 characters (118 million characters)   980 MiB
#   115,000 unresolved entries, each of a resource type of 995 characters (116 million characters)    998 MiB
# Each took 255 to 480 s.
MAX_APPLIED_IDENTITIES_CHARACTERS: Final = 120_000_000


def applied_identities_resource_count_problem(total: int, count: int) -> str | None:
    """Why a reader refuses a document that names ``count`` resources after documents that named ``total`` together, or
    None when together they name no more than ``MAX_APPLIED_IDENTITIES_RESOURCES``. A document names a resource as
    resolved, removed or unresolved. The count is only known by reading a document, so a reader adds each document's to
    the total and stops at the first that passes the limit."""
    if total + count > MAX_APPLIED_IDENTITIES_RESOURCES:
        return (
            f"brings the resources the applied identities documents name together past "
            f"{MAX_APPLIED_IDENTITIES_RESOURCES}, the most a runtime check is resolved against"
        )
    return None


def applied_identities_character_count_problem(total: int, count: int) -> str | None:
    """Why a reader refuses a document whose addresses, identifiers and resource types have ``count`` characters after
    documents that had ``total`` together, or None when together they have no more than
    ``MAX_APPLIED_IDENTITIES_CHARACTERS``. The count is only known by reading a document, or from the count
    stored when the document was applied (``applied_identities_count``), so each document's is added to the total, and
    the first document that passes the limit is the one refused."""
    if total + count > MAX_APPLIED_IDENTITIES_CHARACTERS:
        return (
            f"brings the characters of the addresses, identifiers and resource types the applied identities documents "
            f"name together past {MAX_APPLIED_IDENTITIES_CHARACTERS}, the most a runtime check is resolved against"
        )
    return None


def applied_identities_size_problem(sizes: Sequence[int]) -> str | None:
    """Why documents of ``sizes`` bytes are too many bytes together to be checked, or None when they are not. It is
    told from the sizes the record's evidence register gives, before any document is opened."""
    if sum(sizes) > MAX_APPLIED_IDENTITIES_BYTES:
        return (
            f"the applied identities documents a runtime check was resolved against hold {sum(sizes)} bytes together, "
            f"more than the {MAX_APPLIED_IDENTITIES_BYTES} bytes ({MAX_APPLIED_IDENTITIES_BYTES // MEBIBYTE} MiB), "
            f"the most it is resolved against"
        )
    return None


class AppliedIdentities(StrictModel):
    """The applied identities document of one unit that the server served a runtime check: its digest, the run that
    applied the change it was read after (``bound_by_run``), when the server recorded the document (``bound_at``), and
    the addresses of the unit's resources the server withheld, sorted, each once.

    ``later_apply_without_a_document`` is the latest run that deployed the unit after ``bound_by_run`` and whose
    document the server did not accept, or null. A run deployed the unit when the server accepted a record of its
    post-deploy or post-verify stage for the unit before the runtime check opened. A run that deployed but sent no such
    record cannot be told from one that never deployed, so it is not named. A run whose document arrived but was not
    applied because a newer run's document already was is not named. Of several runs, the latest by opening time, then
    by run id, is named. Such a record does not show that the apply succeeded."""

    unit: UnitName
    """The unit the document is about."""
    digest: Digest
    """The digest of the applied identities document's canonical JSON."""
    bound_by_run: Uuid
    """The id of the tracked run that applied the change the document was read after."""
    bound_at: Timestamp
    """The time at which the server recorded the document."""
    withheld_addresses: Annotated[list[Address], Field(max_length=MAX_RESOURCES)]
    """The addresses of the unit's resources the server withheld from the runtime check because another stack claims
    them, sorted, each once."""
    later_apply_without_a_document: Uuid | None
    """The id of the most recent run that deployed the unit after the run that bound the document, and whose document
    the server did not accept; null when there is none. A run deployed the unit when the server accepted a record of
    its post-deploy or post-verify stage for the unit before the runtime check opened."""

    @model_validator(mode="after")
    def _sorted_once(self) -> AppliedIdentities:
        if not sorted_unique(self.withheld_addresses):
            raise ValueError("the withheld addresses are sorted and named once")
        if self.later_apply_without_a_document == self.bound_by_run:
            raise ValueError("a later apply is never the run that bound the document")
        return self


# At most one document for each unit of the environment.
AppliedIdentitiesList = Annotated[list[AppliedIdentities], Field(max_length=MAX_UNITS)]


def check_applied_identities(entries: Sequence[AppliedIdentities]) -> None:
    """Raise ``ValueError`` unless ``entries`` name each unit once, sorted by unit."""
    if not sorted_unique([entry.unit for entry in entries]):
        raise ValueError("the applied identities documents are sorted by unit, one for each unit")
