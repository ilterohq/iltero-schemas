"""What the server that opened a run held its scanners to, as a vector run statement's settings name it."""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import Any

from iltero_schemas.change_types.common.registry import ACTIVITIES
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.scanners import ScannerRequirement
from iltero_schemas.models.image.scanner_tools import TRIVY
from iltero_schemas.scanners.image.database_publishers import DATABASE_PUBLISHERS, from_the_publisher

__all__ = ["TRIVY_MANIFEST_DIGESTS", "served_scan_settings"]

# The digest of the manifest the publisher's registry served for each Trivy database it publishes, as the server names
# it for a run's settings, by the database's role: the one captured at the first location of the publisher's list
# (``docker.io``), which a mirror of it, such as ``mirror.gcr.io``, holds too. Grype downloads an archive by its address
# and has none.
TRIVY_MANIFEST_DIGESTS: Mapping[str, str] = MappingProxyType(
    {
        "vulnerability_database": "sha256:a1aef27236264230c723d42427b7a39adc70525fe5d2e69aabe6349309b1fdb7",
        "java_database": "sha256:17021289a9116cb885a20e1591cc358a34ddf10a6edd982dd7c725fb082a4b65",
    }
)


def served_scan_settings(car: CAR) -> dict[str, Any]:
    """What the server that opened the run of ``car`` held its scanners to, as a run statement's settings name it: what
    the first stage of ``car`` that says what it was held to for its scanners says (``Activity.stated_scan_settings``),
    each database as the server served it, sorted by scanner and role, seen at the first of its publisher's locations
    and declared by Iltero when downloaded from it, by the organization otherwise, and the scanner pin, only for a run
    that downloads its databases, and the age limit as the server's default; no groups and no database for a record none
    of whose stages says it."""
    activity = ACTIVITIES[car.change.activity]
    found = (activity.stated_scan_settings(car, stage) for stage in car.stages)
    stated = next((each for each in found if each is not None), None)
    scans = stated.vulnerability_scans if stated is not None else None
    # A run that downloads no database names none and no scanner pin of its own: an image deploy's are its build's.
    downloads = activity.vulnerability_database_settings == "databases_and_age_limit"
    databases = [
        {
            "tool": each.tool,
            "database": each.database.database,
            "declared_by": "iltero"
            if from_the_publisher(
                DATABASE_PUBLISHERS[each.tool][each.database.database][0], each.database.registry or ""
            )
            else "organization",
            "registry": each.database.registry,
            "published_at": DATABASE_PUBLISHERS[each.tool][each.database.database][0].published_at,
            "digest": each.database.digest,
            "size_bytes": each.database.size_bytes,
            "manifest_digest": TRIVY_MANIFEST_DIGESTS[each.database.database] if each.tool == TRIVY else None,
            "schema_version": each.database.schema_version,
            "built": each.database.built,
        }
        for each in (scans.databases if scans is not None and downloads else ())
    ]
    return {
        "scanner_requirements": [
            ScannerRequirement(any_of=r.any_of).model_dump(mode="json")
            for r in (stated.scanner_requirements if stated else ())
        ],
        "vulnerability_databases": sorted(databases, key=lambda database: (database["tool"], database["database"])),
        "vulnerability_database_age_limit": {
            "days": scans.vulnerability_database_age_limit_days,
            "source": "server_default",
            "policy_version": None,
        }
        if scans is not None and scans.vulnerability_database_age_limit_days is not None
        else None,
        "scanner_pin_digest": scans.scanner_pin_digest if scans and downloads else None,
    }
