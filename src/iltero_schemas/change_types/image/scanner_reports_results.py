"""The ``scanner_reports`` results an image build, an external image scan or a deploy gives
(``Activity.scanner_reports_results``), from its vulnerability scans and the files its stages kept.

For both, ``kept_files_do_not_give_the_verdicts`` when the vulnerability findings the record holds do not follow from
the kept scan files (``vulnerability_scan_problems.image_scan_problems``, ``cited_scan_problems.cited_scan_problems``),
its detail naming the findings; and ``scanner_requirement_not_met_for_a_platform_image`` when no scanner of a group the
stage requires read a platform image of the image.

A build's scans are the stage's own. A Trivy report the pipeline ran gives ``scanner_filters_stated_by_record``: its
report does not show the settings it ran with, while a Grype report states its own. A scan that kept a report in a run
the tool opened gives ``vulnerability_database_stated_by_record``: no server served the databases it names. Then
``ran_by_pipeline`` or ``ran_by_iltero_cli``, and ``no_scanner_report`` for a build no scan of which kept a report.

A deploy reads the scans of the build the server accepted, or of the scan run its acceptance of an external image
names. In a run the tool opened no server accepted one: ``run_opened_locally``. Otherwise it is held to its
environment's groups whether or not the acceptance names scans: a group no member of which read a platform image, every
platform image when it names no scans, gives ``scanner_requirement_not_met_for_a_platform_image``. Then
``ran_by_iltero_cli`` when it names a scan that kept a report, which only the Iltero CLI runs in a tracked run, and
``no_scanner_report`` when it names none. An image deploy never gives ``not_in_activity``.

Scans made under another scanner pin than the one this package ships also give ``ran_under_another_scanner_pin``, or
``unknown_scanner_pin`` when no release shipped it and no run statement holds it (``models.common.report_results``).
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING

from iltero_schemas.models.common.fields import OPENED_BY_THE_SERVER
from iltero_schemas.models.common.scanners import PIPELINE
from iltero_schemas.models.common.verification_states import first_problem_detail
from iltero_schemas.models.image.cited_scans import PlatformImageScans
from iltero_schemas.models.image.deploy import accepted_image_scans
from iltero_schemas.models.image.scanner_traits import IMAGE_SCANNER_TRAITS

if TYPE_CHECKING:
    from iltero_schemas.change_types.image.deploy import ImageDeploy
    from iltero_schemas.change_types.image.scan_body import ScannedImage
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.scanners import ScannerRequirement
    from iltero_schemas.models.common.verification_states import VerificationState

__all__ = [
    "DATABASES_STATED_TOO",
    "KEPT_FILES_DO_NOT_GIVE_THE_FINDINGS",
    "NO_SCANNER_REPORT",
    "REQUIREMENT_NOT_MET",
    "build_scanner_reports_results",
    "deploy_scanner_reports_results",
]

KEPT_FILES_DO_NOT_GIVE_THE_FINDINGS: tuple[VerificationState, str] = ("failed", "kept_files_do_not_give_the_verdicts")
REQUIREMENT_NOT_MET: tuple[VerificationState, str] = (
    "not_performed",
    "scanner_requirement_not_met_for_a_platform_image",
)
NO_SCANNER_REPORT: tuple[VerificationState, str] = ("not_assessed", "no_scanner_report")
# The detail of scanner_filters_stated_by_record when the vulnerability databases are the record's word too.
DATABASES_STATED_TOO = (
    "no server served the vulnerability databases the scans matched against either, so which databases they were and "
    "when they were built are the record's word too"
)


def _findings_detail(problems: list[tuple[str, str]]) -> str:
    return f"the vulnerability findings do not follow from the kept scan files: {first_problem_detail(problems)}"


def _unmet_requirement(requirements: Sequence[ScannerRequirement], read: dict[str, set[str]]) -> str | None:
    """The detail of the first platform image, of ``read``, the scanners that read each, by digest, that some group of
    ``requirements`` has no member that read, naming every group that has none; None when every group read every
    platform image."""
    for platform_digest, scanners in read.items():
        unmet = [", ".join(group.any_of) for group in requirements if not set(group.any_of) & scanners]
        if unmet:
            groups = " and of the required group of ".join(unmet)
            return f"no scanner of the required group of {groups} read the platform image {platform_digest}"
    return None


def build_scanner_reports_results(
    car: CAR, scanned: ScannedImage, problems: list[tuple[str, str]]
) -> dict[tuple[VerificationState, str], str | None]:
    """Every ``scanner_reports`` result that holds for ``car``, an image build or an external image scan whose body is
    ``scanned``, given the ``problems`` its plan stage's kept files show
    (``vulnerability_scan_problems.image_scan_problems``), with its detail (see the module docstring)."""
    holding: dict[tuple[VerificationState, str], str | None] = {}
    if problems:
        holding[KEPT_FILES_DO_NOT_GIVE_THE_FINDINGS] = _findings_detail(problems)
    scans = scanned.vulnerability_scans
    if scans is None:
        holding[NO_SCANNER_REPORT] = None
        return holding
    read: dict[str, set[str]] = {}
    for scan in scans.scans:
        read.setdefault(scan.platform_digest, set()).update({scan.tool} if scan.scan_read else set())
    unmet = _unmet_requirement(scans.scanner_requirements, read)
    if unmet is not None:
        holding[REQUIREMENT_NOT_MET] = unmet
    ran = [scan.run_details for scan in scans.scans if scan.run_details is not None]
    databases_stated = bool(ran) and car.run.opened_by != OPENED_BY_THE_SERVER
    if any(
        not IMAGE_SCANNER_TRAITS[details.tool].report_shows_its_settings and details.ran_by == PIPELINE
        for details in ran
    ):
        # This result comes first, so it names the databases the record states too.
        holding[("claimed_by_record", "scanner_filters_stated_by_record")] = (
            DATABASES_STATED_TOO if databases_stated else None
        )
    if databases_stated:
        holding[("claimed_by_record", "vulnerability_database_stated_by_record")] = None
    if any(details.ran_by == PIPELINE for details in ran):
        holding[("claimed_by_record", "ran_by_pipeline")] = None
    elif ran:
        holding[("claimed_by_record", "ran_by_iltero_cli")] = None
    else:
        holding[NO_SCANNER_REPORT] = None
    return holding


def _read_by(platform_images: Sequence[PlatformImageScans] | None, deploy: ImageDeploy) -> dict[str, set[str]]:
    """The scanners whose cited scan read each platform image of ``deploy``'s accepted build or external image, by its
    digest: none of any platform image when it names no scans."""
    if platform_images is None:
        accepted = accepted_image_scans(deploy)
        digests = (accepted.platform_digests if accepted is not None else []) or [deploy.image.digest]
        return {digest: set() for digest in digests}
    return {
        entry.platform_digest: {scan.tool for scan in entry.scans if scan.scan_read}
        if isinstance(entry.scans, list)
        else set()
        for entry in platform_images
    }


def deploy_scanner_reports_results(
    car: CAR, deploy: ImageDeploy, problems: list[tuple[str, str]]
) -> dict[tuple[VerificationState, str], str | None]:
    """Every ``scanner_reports`` result that holds for ``car``, an image deploy whose body is ``deploy``, given the
    ``problems`` its pre-deploy stage's kept files show (``cited_scan_problems.cited_scan_problems``), with its detail
    (see the module docstring)."""
    holding: dict[tuple[VerificationState, str], str | None] = {}
    if problems:
        holding[KEPT_FILES_DO_NOT_GIVE_THE_FINDINGS] = _findings_detail(problems)
    if car.run.opened_by != OPENED_BY_THE_SERVER:
        holding[("not_performed", "run_opened_locally")] = None
        return holding
    settings = deploy.vulnerability_scan_settings
    accepted = accepted_image_scans(deploy)
    if accepted is None or settings is None:
        holding[NO_SCANNER_REPORT] = None
        return holding
    platform_images = accepted.vulnerability_scans
    unmet = _unmet_requirement(settings.scanner_requirements, _read_by(platform_images, deploy))
    if unmet is not None:
        holding[REQUIREMENT_NOT_MET] = unmet
    cited = any(isinstance(entry.scans, list) for entry in platform_images or [])
    holding[("claimed_by_record", "ran_by_iltero_cli") if cited else NO_SCANNER_REPORT] = None
    return holding
