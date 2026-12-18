"""``AcceptedExternalImage``: an image an environment accepted by its repository and digest in place of an accepted
build, such as a vendor's image.

One Iltero user requests the acceptance and a different Iltero user approves it. It holds from its approval to a later
time at most ``MAX_EXCEPTION_DAYS`` on (the longest an exception holds: a policy choice of this contract, so each
acceptance is reviewed at least once a year). The server serves the latest acceptance in force for one digest in one
environment, and a run statement signs it for an image deploy (``UnitStatement.accepted_external_image``). An acceptance
stands in for the build check of the deploy: it never vouches for what the image holds. The deploy's vulnerability
checks read the scan of the accepted digest the server names in it, when the organization ran one
(``ExternalImageScanRun``); a scan shows what the scanners found in that digest on that day, not who built it or from
what.

The requester uploads the bytes the accepted digest names: the image's index, or its manifest when the image was pushed
as a single manifest. Once the server has checked that their SHA-256 digest equals the accepted digest, it reads the
platform images from the index, or none from a single manifest, and signs them: the pipeline never names them. Which
user is the run's starter is told apart as in an exception (``SameAsRunStarter``), and an environment's policy can
refuse an acceptance approved by the run's starter (``RunSettings.exceptions_approved_by_the_run_starter``).
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Annotated

from pydantic import Field, model_validator

from iltero_schemas.canonical import digest_of
from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.exception_terms import MAX_EXCEPTION_DAYS, duration_problem
from iltero_schemas.models.common.fields import Count, Digest, Identifier, Timestamp, Uuid
from iltero_schemas.models.common.iltero_user import IlteroUser
from iltero_schemas.models.common.served_exceptions import SameAsRunStarter
from iltero_schemas.models.common.server_held_parts import Text, VerifiedSource
from iltero_schemas.models.image.cited_scans import PlatformImageScans, check_scanned_platform_images
from iltero_schemas.models.image.naming import (
    MAX_PLATFORM_DIGESTS,
    ImageRepository,
    PlatformOfImage,
    check_platform_digests,
    check_platforms,
)

__all__ = [
    "AcceptedExternalImage",
    "ExternalImageScanRun",
    "ScanRunsOfTheImage",
    "check_external_image_of",
    "scan_run_ids_digest",
]


def scan_run_ids_digest(run_ids: Sequence[str]) -> str:
    """The digest of the canonical JSON list of ``run_ids``, sorted: what ``ScanRunsOfTheImage.run_ids_digest`` is of
    the ids of the scan runs of an image."""
    return digest_of(sorted(run_ids))


class ScanRunsOfTheImage(StrictModel):
    """How many scan runs the organization opened of the accepted repository and digest by the time the deploy run
    opened, and the digest of their ids.

    It counts every scan run, including a run opened but never recorded and one whose record the server refused, so a
    reader that has the server's list of ids (which the server shows beside the acceptance) recomputes the digest
    (``scan_run_ids_digest``) and sees the list is whole. ``count`` is 0 when the organization ran none.
    """

    count: Count
    """How many scan runs the organization opened of the accepted repository and digest by the time the deploy run
    opened; 0 when it ran none."""
    run_ids_digest: Digest
    """The digest of the canonical JSON list of the scan runs' ids, sorted, so a reader with the server's list of ids
    can recompute it; the digest of the empty list when ``count`` is 0."""

    @model_validator(mode="after")
    def _ids_listed_exactly_when_counted(self) -> ScanRunsOfTheImage:
        is_the_empty_list = self.run_ids_digest == scan_run_ids_digest([])
        if self.count == 0 and not is_the_empty_list:
            raise ValueError("no scan run of the image holds the digest of the empty list of ids")
        if self.count > 0 and is_the_empty_list:
            raise ValueError("scan runs of the image are not the digest of the empty list of ids")
        return self


class ExternalImageScanRun(StrictModel):
    """The scan run of the accepted image that the server named for the deploy: its run, its plan-stage record, the
    image its settings named, the CI repository and pipeline definitions that ran it, when it was scanned, and the
    scans it kept.

    ``vulnerability_scans`` and ``scanner_pin_digest`` are as in an accepted build: one entry for each platform image of
    the acceptance, or for the image itself when it was pushed as a single manifest, and the scanner pin the scans ran
    under. ``scanned_at`` is the plan stage's ``token_issued_at``, as the scan run's statement signs it. A scan run of
    no environment names no allowed pipeline definition, so its verified source is never admitted by a protected tag.
    """

    run_id: Uuid
    """The id of the scan run."""
    record_digest: Digest
    """The digest of the scan run's plan-stage record."""
    repository: ImageRepository
    """The repository of the image the scan run's settings named."""
    digest: Digest
    """The digest of the image the scan run's settings named."""
    verified_source: VerifiedSource
    """The CI repository and pipeline definitions that ran the scan, as the server verified them."""
    scanned_at: Timestamp
    """When the image was scanned: when the scan run's plan stage was issued its token, as the scan run's statement
    signs it."""
    vulnerability_scans: Annotated[list[PlatformImageScans], Field(min_length=1, max_length=MAX_PLATFORM_DIGESTS)]
    """The scans the run kept, one entry for each platform image of the acceptance or for the image itself when it
    was pushed as a single manifest."""
    scanner_pin_digest: Digest
    """The scanner pin digest the scans ran under: one digest of the pinned scanner releases, every change type's
    reviewed runs and the publisher locations of the vulnerability databases."""

    @model_validator(mode="after")
    def _of_a_run_of_no_environment(self) -> ExternalImageScanRun:
        # A scan run of no environment lists no allowed pipeline definitions, so no protected tag can admit its job
        # definition: the field is null, never a value.
        if self.verified_source.job_definition_admitted_by_protected_tag is not None:
            raise ValueError(
                "a scan run of an external image names no allowed pipeline definition, so its verified source is not "
                "admitted by a protected tag"
            )
        return self


class AcceptedExternalImage(StrictModel):
    """An image an environment accepted by its repository and digest, why, who asked for it, who approved it, and the
    times it holds between.

    ``platform_digests`` are the images of the platforms a multi-platform image lists, as the server read them from the
    image index the requester uploaded, whose SHA-256 digest equals the accepted digest; empty when the uploaded bytes
    with that digest are the image's single manifest, not an index. ``platforms`` names the platform of each, as the
    image's index names it. ``scan_runs`` counts the scan runs of the digest and ``scan`` is the one the server named
    for the deploy: null when no scan run of it was accepted, which is always so when ``scan_runs.count`` is 0. ``id``
    names the approval. ``approver_and_run_starter`` says whether the approver is the run's starter, as the
    ``approver_and_run_starter`` of a served exception does; the requester is never judged.
    """

    id: Identifier
    """The id of the approval, so an auditor can ask Iltero for it."""
    repository: ImageRepository
    """The repository of the accepted image."""
    digest: Digest
    """The digest of the accepted image, which is the digest of its index or of its single manifest."""
    platform_digests: Annotated[list[Digest], Field(max_length=MAX_PLATFORM_DIGESTS)]
    """The digests of the platform images the image index lists, as the server read them from the uploaded index;
    sorted, each once, and empty when the accepted bytes are a single manifest."""
    platforms: Annotated[list[PlatformOfImage], Field(max_length=MAX_PLATFORM_DIGESTS)]
    """The platform the image index names for each of ``platform_digests``, in the same order."""
    reason: Text
    """The reason given for accepting the image."""
    requested_by: IlteroUser
    """The Iltero user who asked for the acceptance."""
    approved_by: IlteroUser
    """The Iltero user who approved the acceptance, always a different user from the one who asked."""
    approved_at: Timestamp
    """When the acceptance was approved, which is when it starts to hold."""
    expires_at: Timestamp
    """When the acceptance stops holding: after its approval, and at most 365 days after it."""
    approver_and_run_starter: SameAsRunStarter
    """Whether the approver is the user who started the run, as the server found: ``same_user``, ``different_users`` or
    ``could_not_tell``."""
    scan_runs: ScanRunsOfTheImage
    """How many scan runs of this image the organization opened, with a digest of their ids."""
    scan: ExternalImageScanRun | None
    """The scan run of the accepted image the server named for the deploy; null when no scan run of it was accepted, as
    always when the organization ran none."""

    @model_validator(mode="after")
    def _follows_the_rules_of_an_acceptance(self) -> AcceptedExternalImage:
        check_platform_digests(self.digest, self.platform_digests)
        check_platforms(self.platform_digests, self.platforms)
        if self.requested_by.id == self.approved_by.id:
            raise ValueError("an external image is accepted by an Iltero user other than the one who asked for it")
        if self.scan is not None:
            self._check_scan(self.scan)
        problem = duration_problem(self.approved_at, self.expires_at)
        if problem == "not_after_the_start":
            raise ValueError("an accepted external image expires after it is approved")
        if problem == "too_long":
            raise ValueError(f"an accepted external image holds at most {MAX_EXCEPTION_DAYS} days from its approval")
        return self

    def _check_scan(self, scan: ExternalImageScanRun) -> None:
        if self.scan_runs.count == 0:
            raise ValueError("an accepted external image names a scan run only when the organization ran one")
        if (scan.repository, scan.digest) != (self.repository, self.digest):
            raise ValueError("the scan run an accepted external image names is of its repository and digest")
        check_scanned_platform_images(self.platform_digests, scan.vulnerability_scans, self.digest)


def check_external_image_of(image_repository: str, image_digest: str, accepted: AcceptedExternalImage) -> None:
    """Raise ``ValueError`` unless ``accepted`` is an acceptance of the image of ``image_repository`` and
    ``image_digest``."""
    if (accepted.repository, accepted.digest) != (image_repository, image_digest):
        raise ValueError("an accepted external image names the repository and digest of the deployed image")
