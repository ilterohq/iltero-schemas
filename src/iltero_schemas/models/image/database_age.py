"""How old the vulnerability databases a scan matched against were at the stage's reference time.

A database's **age** is the time from its build time to the stage's reference time, in whole days, rounded down: a
database built 2 days and 23 hours before is 2 days old. It is **older than the limit** only when its age is strictly
greater than the limit: a database exactly as many days old as the limit allows is within it. Times are compared to
the nanosecond.

A scan used every database it matched against: Trivy its vulnerability database, and its Java database only when it
found Java packages; Grype its one database. ``database_age_reasons`` gives a scan's gaps, in this order: a database
whose build time is not stated, one built after the reference time (a time a database cannot have, so its age is never
taken as zero, except when the reference time was taken before the scans ran), no age limit set, and the oldest
database older than the limit. A reference time the server gave a stage before its scans ran can be earlier than a
database the scan matched against: that database is not a gap, since the reference time is not a time the scan could
have seen, and its age counts as zero.

A stage's **counted** databases are those whose age the scan outcome rules measure: every scan's vulnerability
database, and a Trivy scan's Java database only when Trivy found Java packages and its build time is stated.
``oldest_counted_database_age`` gives the oldest of them, for the note a report shows beside the vulnerability checks.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from iltero_schemas.models.common.fields import NANOSECONDS_PER_SECOND, nanoseconds_between
from iltero_schemas.models.image.vulnerability_markers import (
    VULNERABILITY_DATABASE_AGE_LIMIT_NOT_SET,
    VULNERABILITY_DATABASE_BUILD_TIME_AFTER_REFERENCE_TIME,
    VULNERABILITY_DATABASE_BUILD_TIME_NOT_STATED,
    VULNERABILITY_DATABASE_OLDER_THAN_LIMIT,
)
from iltero_schemas.models.image.vulnerability_scans import (
    JAVA_DATABASE,
    BuildTimeNotStated,
    DatabaseRole,
    VulnerabilityDatabase,
)

__all__ = [
    "OldestDatabase",
    "SECONDS_PER_DAY",
    "ScanDatabases",
    "database_age_days",
    "database_age_reasons",
    "oldest_counted_database_age",
    "scan_age_days",
]

SECONDS_PER_DAY = 86_400
_NANOSECONDS_PER_DAY = SECONDS_PER_DAY * NANOSECONDS_PER_SECOND


def database_age_days(built: str, reference_time: str) -> int | None:
    """The age in whole days, rounded down, at the timestamp ``reference_time`` of a database built at the timestamp
    ``built``; None when it was built after the reference time."""
    elapsed = nanoseconds_between(built, reference_time)
    return None if elapsed < 0 else elapsed // _NANOSECONDS_PER_DAY


def scan_age_days(scanned_at: str, reference_time: str) -> int | None:
    """The age in whole days, rounded down as a database's is, at the timestamp ``reference_time`` of a scan made at the
    timestamp ``scanned_at``, so that a display reads both ages alike; None when it was made after the reference
    time."""
    return database_age_days(scanned_at, reference_time)


def database_age_reasons(
    build_times: Sequence[str | None],
    reference_time: str,
    age_limit_days: int | None,
    *,
    reference_time_after_the_scans: bool,
) -> list[str]:
    """The gaps of a scan that used databases of ``build_times`` (None for one whose build time is not stated), at the
    timestamp ``reference_time``, against ``age_limit_days`` (None when no limit is set), in the order the module
    names; ``reference_time_after_the_scans`` says the reference time was taken after the scans ran. Raises
    ``ValueError`` for a scan that used no database, or a limit that is not a positive number of days."""
    if not build_times:
        raise ValueError("a scan matches against at least one vulnerability database")
    if age_limit_days is not None and age_limit_days < 1:
        raise ValueError("a vulnerability database age limit is a positive number of days")
    stated = [built for built in build_times if built is not None]
    ages = [database_age_days(built, reference_time) for built in stated]
    if not reference_time_after_the_scans:
        ages = [0 if age is None else age for age in ages]
    known = [age for age in ages if age is not None]
    reasons = []
    if len(stated) < len(build_times):
        reasons.append(VULNERABILITY_DATABASE_BUILD_TIME_NOT_STATED)
    if len(known) < len(ages):
        reasons.append(VULNERABILITY_DATABASE_BUILD_TIME_AFTER_REFERENCE_TIME)
    if age_limit_days is None:
        reasons.append(VULNERABILITY_DATABASE_AGE_LIMIT_NOT_SET)
    elif known and max(known) > age_limit_days:
        reasons.append(VULNERABILITY_DATABASE_OLDER_THAN_LIMIT)
    return reasons


@dataclass(frozen=True)
class ScanDatabases:
    """The databases one scan matched against, as its record names them, by its scanner, and whether the scanner found
    Java packages (``scan_outcome.found_java_packages`` of its kept Trivy report; false for Grype)."""

    tool: str
    databases: Sequence[VulnerabilityDatabase]
    found_java_packages: bool


@dataclass(frozen=True)
class OldestDatabase:
    """The oldest counted database of a stage: its scanner, its role, and its age in whole days."""

    tool: str
    database: DatabaseRole
    age_days: int


def _counted(scan: ScanDatabases, database: VulnerabilityDatabase) -> bool:
    return database.database != JAVA_DATABASE or (
        scan.found_java_packages and not isinstance(database.built, BuildTimeNotStated)
    )


def oldest_counted_database_age(
    scans: Sequence[ScanDatabases], reference_time: str, *, reference_time_after_the_scans: bool
) -> OldestDatabase | None:
    """The oldest counted database of ``scans`` (see the module docstring) at the timestamp ``reference_time``, the
    first in the order of ``scans`` and their databases on a tie; None when the scans used no database, or when the
    age of a counted database is not known: its build time is not stated, or is after the reference time. When
    ``reference_time_after_the_scans`` is false (the reference time was taken before the scans ran), a database built
    after the reference time is zero days old."""
    oldest: OldestDatabase | None = None
    for scan in scans:
        for database in scan.databases:
            if not _counted(scan, database):
                continue
            if isinstance(database.built, BuildTimeNotStated):
                return None
            age = database_age_days(database.built, reference_time)
            if age is None and not reference_time_after_the_scans:
                age = 0
            if age is None:
                return None
            if oldest is None or age > oldest.age_days:
                oldest = OldestDatabase(scan.tool, database.database, age)
    return oldest
