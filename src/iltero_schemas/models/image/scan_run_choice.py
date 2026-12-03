"""Which scan run of an accepted external image the server names for a deploy.

The server accepts a scan run when it reads its plan-stage record and keeps it. Among the accepted scan runs of the
image, ``scan_run_to_cite`` chooses the run the deploy's vulnerability checks read: the most recent one that read every
platform image without an undecided result (``read_every_platform_image_decided``), and only when none did, the most
recent accepted run. Recency is the plan stage's ``token_issued_at``, the server's own time, never the order the
records arrived in; two runs scanned at the same time are told apart by their ids, the later id counting as the more
recent. Run ids are lowercase UUIDs, so comparing them as text compares them as numbers.

Nothing else decides the choice: not an approval, not what the vulnerability checks gave, not what the pipeline asked
for. Running a scan again therefore cannot make the server name a better one, and a rescan that is empty or broke
cannot hide a scan that read every platform image.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime

from iltero_schemas.models.common.fields import parse_timestamp
from iltero_schemas.models.image.cited_scans import PlatformImageScans
from iltero_schemas.models.image.vulnerability_markers import CANNOT_DECIDE


def read_every_platform_image_decided(platform_images: Sequence[PlatformImageScans]) -> bool:
    """Whether a scan run read every one of its ``platform_images`` and none of the scans it kept says it cannot decide:
    each platform image has at least one kept scan (it does not hold the marker ``platform_image_not_scanned``), and no
    kept scan gives a reason that nothing fills (``CANNOT_DECIDE``), such as a database whose build time is not
    stated. The server and a verifier derive ``ScanRunCandidate.read_every_platform_image_decided`` with this."""
    for platform_image in platform_images:
        if not isinstance(platform_image.scans, list):
            return False
        if any(reason in CANNOT_DECIDE for scan in platform_image.scans for reason in scan.reasons):
            return False
    return True


@dataclass(frozen=True)
class ScanRunCandidate:
    """One scan run the server accepted: its id (a lowercase UUID), when it was scanned (its plan stage's
    ``token_issued_at``), and whether it read every platform image without an undecided result
    (``read_every_platform_image_decided``)."""

    run_id: str
    scanned_at: str
    read_every_platform_image_decided: bool


def _recency(candidate: ScanRunCandidate) -> tuple[tuple[datetime, int], str]:
    return parse_timestamp(candidate.scanned_at), candidate.run_id


def scan_run_to_cite(candidates: Sequence[ScanRunCandidate]) -> ScanRunCandidate | None:
    """The scan run among ``candidates``, the accepted scan runs of one image, that a deploy cites (see the module
    docstring); None when there is no candidate."""
    decided = [candidate for candidate in candidates if candidate.read_every_platform_image_decided]
    chosen_from = decided or list(candidates)
    return max(chosen_from, key=_recency, default=None)
