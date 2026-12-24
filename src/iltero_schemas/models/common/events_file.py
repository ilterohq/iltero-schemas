"""The events file of a stage: the stage's events in the order its record lists them, and the digest of one event."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Final

from iltero_schemas.canonical.common.encoding import canonical_bytes, digest_of
from iltero_schemas.models.common.base import API_VERSION
from iltero_schemas.models.common.event import AssuranceEvent

__all__ = ["EVENTS_FILE_KIND", "event_digest", "events_file_bytes"]

# The kind of a stage's events file: the stage's events, in the order its record lists them.
EVENTS_FILE_KIND: Final = "AssuranceEvents"


def events_file_bytes(events: Sequence[AssuranceEvent]) -> bytes:
    """The bytes of a stage's events file holding ``events``: their canonical JSON (RFC 8785), which the stage's
    ``events.digest`` and its evidence register entry are the digest of."""
    return canonical_bytes(
        {
            "apiVersion": API_VERSION,
            "kind": EVENTS_FILE_KIND,
            "events": [event.model_dump(mode="json", by_alias=True) for event in events],
        }
    )


def event_digest(event: AssuranceEvent) -> str:
    """The digest of ``event``: of its canonical JSON (RFC 8785), the same whether it is read from a record's events
    file or on its own."""
    return digest_of(event.model_dump(mode="json", by_alias=True))
