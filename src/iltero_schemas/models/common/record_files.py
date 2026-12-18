"""The files a record cites, and where each came from."""

from __future__ import annotations

from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.fields import (
    Count,
    Digest,
    FileName,
    GivenFileDigest,
    Identifier,
    MemberPath,
    Timestamp,
)
from iltero_schemas.models.common.redaction import RedactionPolicyRef

__all__ = ["AssertionIndex", "Collector", "EventsFile", "EvidenceRef", "EvidenceSource"]


class Collector(StrictModel):
    """The tool that collected the file, by name and version."""

    tool: Identifier
    """The name of the tool that collected the file, such as ``iltero`` for the Iltero CLI, or a scanner's name."""
    version: Identifier
    """The version of the tool that collected the file."""


class EvidenceSource(StrictModel):
    """The file as the pipeline gave it, before the record kept it: its name and, where the record names one, its
    digest.

    For a file kept as the pipeline gave it, the digest is the kept file's own. For a file kept redacted, it is made
    with the run's digest key in a tracked run and is null in a local run.
    """

    name: FileName
    """The file's name as the pipeline gave it."""
    digest: GivenFileDigest | None
    """The digest of the file as the pipeline gave it. For a file kept as given, the kept file's own digest; for a
    file kept redacted, made with the run's digest key in a tracked run, and null in a local run."""


class EvidenceRef(StrictModel):
    """One file the record cites, named by its digest and by where it sits inside the record's directory."""

    ref_id: Identifier
    """The name other parts of the record use to cite the file, such as ``plan/events.json``."""
    media_type: Identifier
    """The kind of content the file holds, as a media type, such as ``application/json``."""
    digest: Digest
    """The digest of the file's bytes, as the record keeps them."""
    size_bytes: Count
    """The file's size in bytes."""
    path: MemberPath
    """The file's path inside the record's directory, relative to it."""
    collected_at: Timestamp
    """When the file was collected."""
    collector: Collector
    """The tool that collected the file."""
    source: EvidenceSource | None
    """The file as the pipeline gave it; null for a file the tool wrote itself."""
    canonicalization: Identifier | None
    """The name of the rule that put the file into its canonical form, such as ``RFC8785`` for canonical JSON; null
    when none was applied."""
    redaction_policy: RedactionPolicyRef | None
    """The redaction policy that ran over the file's content; null when no redaction policy ran over it."""


class EventsFile(StrictModel):
    """A file a stage wrote, as the stage record names it."""

    path: MemberPath
    """The events file's path inside the record's directory, relative to it."""
    digest: Digest
    """The digest of the events file."""
    count: Count
    """The number of events the file holds."""


class AssertionIndex(StrictModel):
    """Where the assertions a stage compiled are indexed, so a reader finds them without walking the directory."""

    index: MemberPath
    """The assertion index file's path inside the record's directory, relative to it."""
    digest: Digest
    """The digest of the assertion index file."""
    count: Count
    """The number of assertions the index lists."""
