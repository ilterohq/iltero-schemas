"""The reference time: the time a document's comparisons use, and where it came from."""

from __future__ import annotations

from typing import Final, Literal

from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.fields import Timestamp

__all__ = ["REFERENCE_TIME_FROM_THE_SERVER", "ReferenceTime", "ReferenceTimeSource", "taken_after_the_scans"]

# Where a stage took its reference time: the time the server that opened the run gave it, or the runner's own clock.
# The record states the source; a verifier judges how far it can be trusted (the report's ``reference_time``).
ReferenceTimeSource = Literal["server", "runner_clock"]
# The source of a reference time the server gave the stage.
REFERENCE_TIME_FROM_THE_SERVER: Final[ReferenceTimeSource] = "server"


class ReferenceTime(StrictModel):
    """The time every expiry or ordering comparison uses, and the source it came from."""

    value: Timestamp
    """The time every expiry or ordering comparison in the document uses."""
    source: ReferenceTimeSource
    """Where the time came from: ``server``, the time the server gave the stage in a tracked run; ``runner_clock``,
    the runner's own clock."""


def taken_after_the_scans(reference: ReferenceTime) -> bool:
    """Whether ``reference``, the reference time of a stage that holds vulnerability scans, was taken after the scans
    ran. A time from the server is not: it is when the server issued the stage's token, before the scans run."""
    return reference.source != REFERENCE_TIME_FROM_THE_SERVER
