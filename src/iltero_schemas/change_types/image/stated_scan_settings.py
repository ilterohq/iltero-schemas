"""What the stage of an image build or deploy that holds vulnerability scans says it was held to for its scanners
(``Activity.stated_scan_settings``), which a reader compares with a run statement's settings.

A build's plan stage states the groups its scans require (none when it names no scans) and, when it names scans, the age
limit they were measured with, each database they matched against and the scanner pin they ran under. A deploy's
pre-deploy stage, in a run the server opened that accepted a build, states the groups and age limit of its environment
(``ImageDeploy.vulnerability_scan_settings``), each database the cited scans matched against, and the scanner pin the
build's scans ran under. No other stage states them.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.stated_scan_settings import (
    StatedDatabase,
    StatedScanSettings,
    StatedVulnerabilityScanSettings,
    stated_databases,
)
from iltero_schemas.models.image.cited_scans import cited_scans

if TYPE_CHECKING:
    from iltero_schemas.change_types.image.build import ImageBuild
    from iltero_schemas.change_types.image.deploy import ImageDeploy


def build_stated_scan_settings(build: ImageBuild, stage: Stage) -> StatedScanSettings | None:
    """What the plan stage of the build ``build`` says it was held to for its scanners; None for any other stage."""
    if stage is not Stage.PLAN:
        return None
    scans = build.vulnerability_scans
    if scans is None:
        return StatedScanSettings((), None)
    databases = [StatedDatabase(scan.tool, database) for scan in scans.scans for database in scan.databases]
    return StatedScanSettings(
        tuple(scans.scanner_requirements),
        StatedVulnerabilityScanSettings(
            scans.vulnerability_database_age_limit_days, stated_databases(databases), scans.scanner_pin_digest
        ),
    )


def deploy_stated_scan_settings(deploy: ImageDeploy, stage: Stage) -> StatedScanSettings | None:
    """What the pre-deploy stage of the deploy ``deploy`` says it was held to for its scanners, whenever it names the
    settings its environment holds it to; None otherwise, and for any other stage."""
    settings, build = deploy.vulnerability_scan_settings, deploy.build
    if stage is not Stage.PRE_DEPLOY or settings is None or build is None:
        return None
    databases = [
        StatedDatabase(cited.scan.tool, database)
        for cited in cited_scans(build.vulnerability_scans or [])
        for database in cited.scan.databases
    ]
    return StatedScanSettings(
        tuple(settings.scanner_requirements),
        StatedVulnerabilityScanSettings(
            settings.vulnerability_database_age_limit_days, stated_databases(databases), build.scanner_pin_digest
        ),
    )
