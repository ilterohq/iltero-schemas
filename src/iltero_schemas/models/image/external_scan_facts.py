"""What a display shows of the scan run a deploy's accepted external image names, from the acceptance a verified run
statement signs.

``external_image_scan_facts`` gives the scan run's id, the CI repository and pipeline definition that ran it, its date,
its age at the deploy's reference time in whole days (rounded down as a database's age is, so the two sit side by side),
each database by scanner with its digest, schema version and build time, how many scan runs the server counted of the
digest and the digest of the list of their ids. A scan shows what the scanners found in that digest on that day, not
who built it or from what: the facts say what the server named, and never that Iltero scanned the image or vouches for
what its report holds.
"""

from __future__ import annotations

from dataclasses import dataclass

from iltero_schemas.models.image.cited_scans import cited_scans
from iltero_schemas.models.image.database_age import scan_age_days
from iltero_schemas.models.image.external_images import AcceptedExternalImage
from iltero_schemas.models.image.vulnerability_scans import BuildTimeNotStated

__all__ = ["ExternalImageScanFacts", "ScanDatabaseFacts", "external_image_scan_facts"]


@dataclass(frozen=True)
class ScanDatabaseFacts:
    """One database a scan matched against: its scanner and role, and, as the scan run's record names them, its
    digest, schema version and build time (None where the record names none, or the build time is not stated)."""

    scanner: str
    database: str
    digest: str | None
    schema_version: str | None
    built_at: str | None


@dataclass(frozen=True)
class ExternalImageScanFacts:
    """What a display shows of the scan run an accepted external image names (see the module docstring)."""

    scan_run_id: str
    ci_repository: str
    pipeline_definition_repository: str
    pipeline_definition_path: str
    scanned_at: str
    scan_age_days: int | None
    databases: tuple[ScanDatabaseFacts, ...]
    scan_run_count: int
    run_ids_digest: str


def external_image_scan_facts(accepted: AcceptedExternalImage, reference_time: str) -> ExternalImageScanFacts | None:
    """The facts of the scan run ``accepted`` names, at the deploy's ``reference_time``; None when it names none."""
    scan = accepted.scan
    if scan is None:
        return None
    databases = []
    for cited in cited_scans(scan.vulnerability_scans):
        for database in cited.scan.databases:
            databases.append((cited.scan.tool, database))
    return ExternalImageScanFacts(
        scan_run_id=scan.run_id,
        ci_repository=scan.verified_source.repository,
        pipeline_definition_repository=scan.verified_source.pipeline_definition.repository,
        pipeline_definition_path=scan.verified_source.pipeline_definition.path,
        scanned_at=scan.scanned_at,
        scan_age_days=scan_age_days(scan.scanned_at, reference_time),
        databases=tuple(
            ScanDatabaseFacts(
                tool,
                database.database,
                database.digest,
                database.schema_version,
                None if isinstance(database.built, BuildTimeNotStated) else database.built,
            )
            for tool, database in databases
        ),
        scan_run_count=accepted.scan_runs.count,
        run_ids_digest=accepted.scan_runs.run_ids_digest,
    )
