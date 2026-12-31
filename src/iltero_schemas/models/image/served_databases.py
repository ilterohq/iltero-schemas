"""``ServedVulnerabilityDatabase``: a vulnerability database the server served a run's scans, as a run statement's
settings name it (``RunSettings.vulnerability_databases``), the age limit the settings measure databases with
(``VulnerabilityDatabaseAgeLimit``), and how a database a record names differs from those served.

The server names each database by the scanner that matches against it and its role, and by its identity: where it was
downloaded from (``registry``), the SHA-256 and size of the file or archive the Iltero CLI checks
(``VulnerabilityDatabase``), its schema version and when it was built. A record's database is the one served when all
five are the same, the build time as the same instant. For a Trivy database the server also gives the digest of the
manifest it saw at the location ``published_at`` names, which the Iltero CLI downloads the database by
(``manifest_digest``); a Grype database is an archive downloaded by its address and has none. A record does not name the
manifest and nothing compares its digest with one: a record's database is compared by its file's digest and size
(``served_database_difference``). A mirror must hold the same manifest, byte for byte; another of the publisher's
locations can hold the same database file under another manifest. The registry address is signed and kept, so it is one
address without user information, query string or fragment. The server also names who chose the database's location
(``declared_by``: Iltero, or the organization, which may choose a mirror) and where it saw the publisher publish a
database with that digest (``published_at``), one of the publisher's own locations
(``scanners.image.database_publishers``): a database downloaded from anywhere but that location's download base came
from a mirror the organization declared. No organization builds a database. Neither publisher signs its databases, so
these are the server's statements of what it observed; they do not show that the publisher made the database.

An image deploy downloads no database: the databases it is compared with are those of the cited scans of its accepted
build or of the scan run its acceptance of an external image names, which a run statement signs in the unit
(``served_by_accepted_scans``).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from types import MappingProxyType
from typing import Annotated, Literal

from pydantic import Field, model_validator

from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.fields import Address, Count, Digest, Identifier, Timestamp, parse_timestamp
from iltero_schemas.models.common.setting_sources import SettingSource, names_its_policy_version
from iltero_schemas.models.image.cited_scans import cited_scans
from iltero_schemas.models.image.deploy import AcceptedImageScans
from iltero_schemas.models.image.scanner_tools import ImageScannerTool
from iltero_schemas.models.image.scanner_traits import IMAGE_SCANNER_TRAITS
from iltero_schemas.models.image.vulnerability_scans import (
    DATABASES_OF,
    JAVA_DATABASE,
    MAX_VULNERABILITY_DATABASE_AGE_LIMIT_DAYS,
    REFUSED_IN_A_REGISTRY,
    REGISTRY_REFUSAL,
    VULNERABILITY_DATABASE,
    BuildTimeNotStated,
    DatabaseRole,
    VulnerabilityDatabase,
)
from iltero_schemas.scanners.image.database_publishers import from_the_publisher, publisher_location

__all__ = [
    "DatabaseDeclaredBy",
    "MAX_SERVED_VULNERABILITY_DATABASES",
    "ROLE_WORDS",
    "SCANNER_WORDS",
    "ServedVulnerabilityDatabase",
    "SignedDatabase",
    "VulnerabilityDatabaseAgeLimit",
    "check_served_databases",
    "served_by_accepted_scans",
    "served_by_settings",
    "served_database_difference",
]

# More databases than a run's settings name: one of each role of each scanner.
MAX_SERVED_VULNERABILITY_DATABASES = sum(len(roles) for roles in DATABASES_OF.values())
# Who chose where a served database is downloaded from: Iltero, or the organization the run belongs to.
DatabaseDeclaredBy = Literal["iltero", "organization"]
# Each scanner and each database role in words, as a difference of a record from its run statement names them: the
# sentences of those differences are contract text, like a refusal's.
SCANNER_WORDS: Mapping[str, str] = MappingProxyType(
    {tool: traits.display_name for tool, traits in IMAGE_SCANNER_TRAITS.items()}
)
ROLE_WORDS: Mapping[str, str] = MappingProxyType(
    {VULNERABILITY_DATABASE: "vulnerability database", JAVA_DATABASE: "Java database"}
)


class VulnerabilityDatabaseAgeLimit(StrictModel):
    """How many days old a database may be, and where the limit came from: the server's default, its build policy or
    the environment's policy (``server_default``, ``build_policy`` or ``environment_policy``); ``policy_version`` is the
    id of the policy version that set it, named exactly when a policy set it."""

    days: Annotated[int, Field(ge=1, le=MAX_VULNERABILITY_DATABASE_AGE_LIMIT_DAYS)]
    """The most days old a vulnerability database may be; at least 1 and at most 30."""
    source: SettingSource
    """Where the limit came from: ``server_default``, ``build_policy`` or ``environment_policy``."""
    policy_version: Identifier | None
    """The id of the policy version that set the limit; null when the server's default set it."""

    @model_validator(mode="after")
    def _names_its_policy(self) -> VulnerabilityDatabaseAgeLimit:
        if not names_its_policy_version(self.source, self.policy_version):
            raise ValueError(
                "a vulnerability database age limit names its policy version exactly when a policy set it, not the "
                "server's default"
            )
        return self


class ServedVulnerabilityDatabase(StrictModel):
    """One vulnerability database the server served a run's scans."""

    tool: ImageScannerTool
    """The scanner that matches against this database."""
    database: DatabaseRole
    """The role of the database: ``vulnerability_database``, or Trivy's ``java_database``."""
    declared_by: DatabaseDeclaredBy
    """Who chose where the database is downloaded from: ``iltero``, or ``organization`` when the organization chose it,
    such as a mirror."""
    registry: Address
    """Where the database is downloaded from; one address, without user information, query string or fragment."""
    published_at: Address
    """Where the server saw the publisher publish a database with this digest: one of the locations the contract package
    lists for the scanner and database role."""
    digest: Digest
    """The SHA-256 digest of the database the Iltero CLI checks: for Trivy the database file itself, for Grype the
    archive it imports."""
    size_bytes: Count
    """The size in bytes of the database file or archive that the digest covers."""
    manifest_digest: Digest | None
    """The SHA-256 digest of the manifest the server saw at the location ``published_at`` names, which it gives the
    Iltero CLI to download a Trivy database by; null for Grype, whose archive is downloaded by its address. A record
    does not name the manifest and nothing compares it with one: a record's database is compared by its file's digest
    and size. A mirror must hold the same manifest, byte for byte; another of the publisher's locations can hold the
    same database file under another manifest."""
    schema_version: Identifier
    """The database's schema version as the scanner names it."""
    built: Timestamp
    """When the database was built, in UTC."""

    @model_validator(mode="after")
    def _role_of_its_scanner(self) -> ServedVulnerabilityDatabase:
        if self.database not in DATABASES_OF[self.tool]:
            raise ValueError("a served database is one its scanner matches against: Grype has no Java database")
        if (self.manifest_digest is not None) != IMAGE_SCANNER_TRAITS[self.tool].downloads_databases_by_manifest:
            raise ValueError(
                "a served database names the digest of its manifest exactly when its scanner is Trivy: Trivy downloads "
                "a database by its manifest, Grype an archive by its address"
            )
        if set(self.registry) & REFUSED_IN_A_REGISTRY:
            raise ValueError(REGISTRY_REFUSAL)
        location = publisher_location(self.tool, self.database, self.published_at)
        if location is None:
            raise ValueError(
                "a served database names where the server saw its publisher publish it: one of the publisher "
                "locations this contract lists for its scanner and role, as written"
            )
        if not from_the_publisher(location, self.registry) and self.declared_by != "organization":
            raise ValueError(
                "a served database downloaded from anywhere but its publisher's download location is from a mirror the "
                "organization declared: declared_by is organization"
            )
        return self


# A database a scan matched against, by the scanner that matched against it, as a run statement signs it.
SignedDatabase = tuple[str, VulnerabilityDatabase | ServedVulnerabilityDatabase]


def served_by_settings(databases: Sequence[ServedVulnerabilityDatabase]) -> list[SignedDatabase]:
    """Each database a run's settings name, with its scanner."""
    return [(database.tool, database) for database in databases]


def served_by_accepted_scans(accepted: AcceptedImageScans) -> list[SignedDatabase]:
    """Each database the cited scans of ``accepted`` matched against, with its scanner, as the record of the build or
    scan run that made them names it."""
    return [
        (cited.scan.tool, database)
        for cited in cited_scans(accepted.vulnerability_scans or [])
        for database in cited.scan.databases
    ]


def check_served_databases(databases: Sequence[ServedVulnerabilityDatabase]) -> None:
    """Raise ``ValueError`` unless ``databases`` are sorted by scanner, then role, each scanner's role once."""
    keys = [(database.tool, database.database) for database in databases]
    if keys != sorted(set(keys)):
        raise ValueError("a run's settings name each scanner's database of each role once, sorted by scanner and role")


def _parts(database: VulnerabilityDatabase | ServedVulnerabilityDatabase) -> list[tuple[str, object]]:
    built = None if isinstance(database.built, BuildTimeNotStated) else parse_timestamp(database.built)
    return [
        ("registry", database.registry),
        ("digest", database.digest),
        ("size", database.size_bytes),
        ("schema version", database.schema_version),
        ("build time", built),
    ]


def served_database_difference(
    tool: str, database: VulnerabilityDatabase, served: Sequence[SignedDatabase], where: str
) -> str | None:
    """How ``database``, one a scan by ``tool`` matched against, differs from those of its scanner and role that
    ``served`` names, as the end of a sentence about it naming ``where`` they are signed; None when it is one of
    them."""
    entries = [each for scanner, each in served if (scanner, each.database) == (tool, database.database)]
    if not entries:
        return f"that is not in {where}"
    differing = [
        next(
            (name for (name, value), (_, other) in zip(_parts(database), _parts(entry), strict=True) if value != other),
            None,
        )
        for entry in entries
    ]
    return None if None in differing else f"whose {differing[0]} differs from the one in {where}"
