"""The rules of an image deploy's cited vulnerability scans that the record alone decides.

What the server accepted for the deployed image names the scans of its platform images: the accepted build
(``AcceptedBuild.vulnerability_scans``, ``models.image.cited_scans``), or the scan run its acceptance of an external
image names (``ExternalImageScanRun.vulnerability_scans``), both through ``accepted_image_scans``. The deploy names the
scanner groups and age limit its environment holds its vulnerability checks to
(``ImageDeploy.vulnerability_scan_settings``) exactly when the server opened its run and accepted a build or an
external image, whether or not it names scans, so a reader compares them with the run statement. These rules check that
the groups name only image scanners, that a pre-deploy stage whose acceptance names scans keeps scanner reports at all,
that in a tracked run the stage took its reference time from the server, and that every file the scans cite is an entry
of the record's evidence register with the same digest, media type and size, kept as the run that made them kept it: a
kept report and a package counts document as canonical JSON, a manifest as the registry gave it. The deploy sends none
of them again: the server holds them. What the cited files show is ``cited_scan_problems``.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import TYPE_CHECKING

from iltero_schemas.change_types.common.scanner_requirements import check_scanner_requirements
from iltero_schemas.change_types.image.scan_files import check_kept_document, check_kept_manifest
from iltero_schemas.change_types.image.vulnerability_scan_checks import check_scanner_platforms, check_server_time
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.fields import OPENED_BY_THE_SERVER
from iltero_schemas.models.common.scanner_run_details import RecordedScannerRun
from iltero_schemas.models.image.cited_scans import CitedFile, cited_files, cited_scans
from iltero_schemas.models.image.deploy import accepted_image_scans
from iltero_schemas.scanners import SCANNER_PIN_DIGEST
from iltero_schemas.scanners.image.runs import CONTAINER_IMAGE_RUN

if TYPE_CHECKING:
    from iltero_schemas.change_types.common.activity import Activity
    from iltero_schemas.change_types.image.deploy import ImageDeploy
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.record_files import EvidenceRef

__all__ = [
    "NOT_IN_THE_REGISTER",
    "check_cited_scans",
    "recorded_cited_scanner_runs",
    "register_entry",
    "scanner_pin_of_the_cited_scans",
]

NOT_IN_THE_REGISTER = (
    "every file the vulnerability scans of the accepted build or scan run cite is an entry of the record's evidence "
    "register with the same digest, media type and size"
)
# What each cited file is, by the field that cites it, as a rule's message names it.
_CITED_DOCUMENTS = {"report": "a cited kept report", "package_counts": "a cited package counts document"}


def register_entry(car: CAR, cited: CitedFile) -> EvidenceRef | None:
    """The entry of ``car``'s evidence register of the file ``cited`` names: the same digest, media type and size;
    None when the register holds none."""
    return next(
        (
            ref
            for ref in car.evidence_refs
            if (ref.digest, ref.media_type, ref.size_bytes) == (cited.digest, cited.media_type, cited.size_bytes)
        ),
        None,
    )


def check_cited_scans(car: CAR, deploy: ImageDeploy, activity: Activity) -> None:
    """Raise ``ValueError`` unless the scans ``deploy``'s accepted build or scan run cites hold together with ``car``, a
    record of ``activity`` (see the module docstring). A deploy whose acceptance names no scan has none to check."""
    accepted = accepted_image_scans(deploy)
    scans = accepted.vulnerability_scans if accepted is not None else None
    settings = deploy.vulnerability_scan_settings
    tracked = car.run.opened_by == OPENED_BY_THE_SERVER and accepted is not None
    if (settings is None) == tracked:
        raise ValueError(
            "a deploy names the vulnerability scan settings its environment holds it to exactly when the server "
            "opened its run and accepted a build or an external image for the image"
        )
    if settings is None:
        return
    check_scanner_requirements(
        activity, settings.scanner_requirements, f"the pre-deploy stage of an {activity.name} record"
    )
    if scans is None:
        return
    if Stage.PRE_DEPLOY not in activity.stages_that_keep_scanner_reports:
        raise ValueError(f"the pre-deploy stage of an {activity.name} record keeps no vulnerability scan")
    check_scanner_platforms(scan.run_details.scanner_platform for _, _, scan in cited_scans(scans))
    if car.run.opened_by == OPENED_BY_THE_SERVER:
        check_server_time(car, Stage.PRE_DEPLOY)
    for cited in cited_files(scans):
        ref = register_entry(car, cited.file)
        if ref is None:
            raise ValueError(NOT_IN_THE_REGISTER)
        if cited.field == "platform_manifest":
            check_kept_manifest(ref, cited.file.digest)
        else:
            check_kept_document(ref, _CITED_DOCUMENTS[cited.field])


def recorded_cited_scanner_runs(deploy: ImageDeploy) -> tuple[RecordedScannerRun, ...]:
    """The run details of each scan ``deploy``'s accepted build or scan run cites, each a scan of a container image,
    when it ran them under the scanner pin this package ships (``SCANNER_PIN_DIGEST``). Scans run under another pin are
    not compared with this one, which is not the pin they ran under: the ``scanner_reports`` result says so
    (``scanner_pin_of_the_cited_scans``)."""
    accepted = accepted_image_scans(deploy)
    if accepted is None or accepted.scanner_pin_digest != SCANNER_PIN_DIGEST:
        return ()
    scans = accepted.vulnerability_scans
    return tuple(
        RecordedScannerRun(
            details=scan.run_details,
            where=f"{accepted.cited_at}.{where}.run_details",
            run=CONTAINER_IMAGE_RUN,
            # The scanner names the one run a scan of a container image is.
            run_field="tool",
        )
        for where, _, scan in cited_scans(scans or [])
    )


def scanner_pin_of_the_cited_scans(deploy: ImageDeploy) -> Mapping[Stage, str]:
    """The scanner pin the scans ``deploy``'s accepted build or scan run cites ran under, for the pre-deploy stage,
    which reads them; none when it cites no scan that kept a report."""
    accepted = accepted_image_scans(deploy)
    if accepted is None or accepted.scanner_pin_digest is None:
        return MappingProxyType({})
    if not any(True for _ in cited_scans(accepted.vulnerability_scans or [])):
        return MappingProxyType({})
    return MappingProxyType({Stage.PRE_DEPLOY: accepted.scanner_pin_digest})
