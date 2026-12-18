"""``UnresolvedResources`` v1: the resources a runtime check read that resolve to no unit, kept once for the run.

A runtime check reads the whole environment, so most of what it reads belongs to no unit of it, or to none the server
could tell (``models.iac.identity_resolution``). A resource that resolves to a unit is in that unit's record. The
rest are listed here, each with the reason it resolves to no unit, in one document for the run. Every unit's record of
the run keeps this document, names it by its digest (``IacRuntimeCheck.unresolved_resources_digest``), and the run
statement signs that digest. No unit's verdict counts these resources.

The document names the run, when the cloud was read (no time for an empty reading, which names no resource) and the
digest of the redacted reading, and every record of the run names the same reading. A reading that names more
resources than the document may list is refused: its run has no document of it.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Annotated, Final, Literal

from pydantic import Field, model_validator

from iltero_schemas.canonical.common.encoding import canonical_bytes, digest
from iltero_schemas.models.common.base import API_VERSION as API_VERSION
from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.fields import Digest, Timestamp, Uuid
from iltero_schemas.models.common.size_limits import MAX_RESOURCES
from iltero_schemas.models.iac.identity_resolution import NotResolved, ReadIdentity, identity_key

__all__ = ["EMPTY_READING_DIGEST", "KIND", "UnresolvedResource", "UnresolvedResources"]

KIND = "UnresolvedResources"
# The digest of an empty reading: the kept form of a report that holds no finding, the same for any list of checks.
EMPTY_READING_DIGEST: Final = digest(canonical_bytes([]))


class UnresolvedResource(StrictModel):
    """A resource a reading named, by its cloud identity, and why it resolves to no unit."""

    identity: ReadIdentity
    """The cloud identity of the resource that was read: its provider, identifier scheme and value."""
    resolution: NotResolved
    """Always an unresolved outcome, with the reason the resource resolves to no unit."""


def _check_identities_sorted_once(identities: Sequence[ReadIdentity], name: str) -> None:
    """Raise ``ValueError`` unless ``identities`` are in order of provider, scheme and value, each once."""
    keys = [identity_key(identity) for identity in identities]
    if any(earlier >= later for earlier, later in zip(keys, keys[1:], strict=False)):
        raise ValueError(f"{name} are sorted by provider, scheme and value, each once")


class UnresolvedResources(StrictModel):
    """The unresolved resources of one run, as the pipeline wrote them when it read the environment."""

    api_version: Literal["iltero.com/v1"] = Field(alias="apiVersion")
    """The version of the document format, always ``iltero.com/v1``."""
    kind: Literal["UnresolvedResources"]
    """Always ``UnresolvedResources``, which tells this document apart from other kinds."""
    run: Uuid
    """The id of the run whose reading the document lists."""
    read_at: Timestamp | None
    """When the cloud was read; null for an empty reading."""
    reading_digest: Digest
    """The digest of the redacted reading, which every record of the run names the same; the digest of an empty list
    for an empty reading."""
    resources: Annotated[list[UnresolvedResource], Field(max_length=MAX_RESOURCES)]
    """The resources the reading named that resolve to no unit; sorted by provider, scheme and value, each once;
    empty for an empty reading."""

    @model_validator(mode="after")
    def _consistent(self) -> UnresolvedResources:
        if (self.read_at is None) != (self.reading_digest == EMPTY_READING_DIGEST) or (
            self.read_at is None and self.resources
        ):
            raise ValueError(
                "an unresolved resources document names the time of its reading, unless the reading is empty: then it "
                "names no time and lists no resource"
            )
        _check_identities_sorted_once([resource.identity for resource in self.resources], "the unresolved resources")
        return self
