"""The rules of an image deploy's cited vulnerability scans that the record alone decides.

The accepted build names the scans of its platform images (``AcceptedBuild.vulnerability_scans``,
``models.image.cited_scans``). The deploy names the scanner groups and age limit its environment holds its vulnerability
checks to (``ImageDeploy.vulnerability_scan_settings``) exactly when the server opened its run and accepted a build,
whether or not the build names scans, so a reader compares them with the run statement. These rules check that the
groups name only image scanners, that a pre-deploy stage whose build names scans keeps scanner reports at all, that in a
tracked run the stage took its reference time from the server, and that every file the scans cite is an entry of the
record's evidence register with the same digest, media type and size, kept as the build kept it: a kept report and a
package counts document as canonical JSON, a manifest as the registry gave it. The deploy sends none of them again: the
server holds them. What the cited files show is ``cited_scan_problems``.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from iltero_schemas.change_types.common.scanner_requirements import check_scanner_requirements
from iltero_schemas.change_types.image.scan_files import check_kept_document, check_kept_manifest
from iltero_schemas.change_types.image.vulnerability_scan_checks import check_scanner_platforms, check_server_time
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.fields import OPENED_BY_THE_SERVER
from iltero_schemas.models.common.scanner_run_details import RecordedScannerRun
from iltero_schemas.models.image.cited_scans import CitedFile, cited_files, cited_scans
from iltero_schemas.scanners import SCANNER_PIN_DIGEST
from iltero_schemas.scanners.image.runs import CONTAINER_IMAGE_RUN

if TYPE_CHECKING:
    from iltero_schemas.change_types.common.activity import Activity
    from iltero_schemas.change_types.image.deploy import ImageDeploy
    from iltero_schemas.models.common.car import CAR, EvidenceRef

# Where a deploy record names the scans its accepted build cites.
CITED_AT = "change.build.vulnerability_scans"
NOT_IN_THE_REGISTER = (
    "every file the accepted build's vulnerability scans cite is an entry of the record's evidence register with the "
    "same digest, media type and size"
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
    """Raise ``ValueError`` unless the scans ``deploy``'s accepted build cites hold together with ``car``, a record of
    ``activity`` (see the module docstring). A deploy whose build names no scan has none to check."""
    scans = deploy.build.vulnerability_scans if deploy.build is not None else None
    settings = deploy.vulnerability_scan_settings
    tracked = car.run.opened_by == OPENED_BY_THE_SERVER and deploy.build is not None
    if (settings is None) == tracked:
        raise ValueError(
            "a deploy names the vulnerability scan settings its environment holds it to exactly when the server "
            "opened its run and accepted a build of the image"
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
    """The run details of each scan ``deploy``'s accepted build cites, each a scan of a container image, when the build
    ran them under the scanner pin this package ships (``SCANNER_PIN_DIGEST``). Scans run under another pin were checked
    against it when the build's record was read, and the run statement signs the accepted build that names it, so they
    are not compared with this one."""
    build = deploy.build
    if build is None or build.scanner_pin_digest != SCANNER_PIN_DIGEST:
        return ()
    scans = build.vulnerability_scans
    return tuple(
        RecordedScannerRun(
            details=scan.run_details,
            where=f"{CITED_AT}.{where}.run_details",
            run=CONTAINER_IMAGE_RUN,
            # The scanner names the one run a scan of a container image is.
            run_field="tool",
        )
        for where, _, scan in cited_scans(scans or [])
    )
