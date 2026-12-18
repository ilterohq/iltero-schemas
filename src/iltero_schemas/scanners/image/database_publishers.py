"""The locations where the publisher of each vulnerability database an image scanner matches against publishes it.

``DATABASE_PUBLISHERS.json`` beside this module is the only place they are written: for each scanner and each database
it matches against, the publisher's own locations, sorted, each once, and at least one. It is a closed, reviewed list,
changed only by a reviewed change to that file, and the scanner pin's digest covers it
(``scanners.common.pin_digest``). Each location names:

- ``published_at``: where the publisher says which database it published, and its digest. For Trivy it is the
  repository; for Grype it is the listing of archives.
- ``download_base``: where the publisher serves the database itself. For Trivy it is the repository; for Grype it is
  the folder the listing's archive paths are relative to.

Every address is compared exactly, as written: another spelling of the same place, such as ``index.docker.io`` or
``registry-1.docker.io`` for ``docker.io``, is another address. A served database names the location it was seen at
(``ServedVulnerabilityDatabase.published_at``); one downloaded from anywhere but that location's ``download_base`` was
downloaded from a mirror (``from_the_publisher``). Neither publisher signs its databases, so a location is where the
server says it saw a database published; it does not show that the publisher made it.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from importlib import resources
from types import MappingProxyType
from typing import Any

from iltero_schemas.models.common.strict_json import strict_json
from iltero_schemas.models.image.vulnerability_scans import DATABASES_OF

__all__ = [
    "DATABASE_PUBLISHERS",
    "PUBLISHERS_FILE_NAME",
    "PublisherLocation",
    "from_the_publisher",
    "parse_database_publishers",
    "publisher_location",
]

PUBLISHERS_FILE_NAME = "DATABASE_PUBLISHERS.json"
_FIELDS = ("download_base", "published_at")


@dataclass(frozen=True)
class PublisherLocation:
    """One location where a publisher publishes a database (see the module's description)."""

    published_at: str
    download_base: str


def _location(entry: Any, where: str) -> PublisherLocation:
    if (
        not isinstance(entry, dict)
        or sorted(entry) != list(_FIELDS)
        or not all(isinstance(entry[field], str) and entry[field] for field in _FIELDS)
    ):
        raise ValueError(f"the database publishers file names each location of {where} by its {' and '.join(_FIELDS)}")
    return PublisherLocation(published_at=entry["published_at"], download_base=entry["download_base"])


def parse_database_publishers(data: bytes) -> Mapping[str, Mapping[str, tuple[PublisherLocation, ...]]]:
    """The publisher locations in ``data``, by scanner and database: every scanner and database of ``DATABASES_OF``
    and no other, each with its locations sorted by ``published_at``, each once, and at least one. ``ValueError``
    otherwise."""
    document = strict_json(data, "the database publishers file")
    expected = {tool: sorted(roles) for tool, roles in DATABASES_OF.items()}
    if (
        not isinstance(document, dict)
        or {tool: sorted(roles) if isinstance(roles, dict) else None for tool, roles in document.items()} != expected
    ):
        raise ValueError("the database publishers file names each scanner's databases, and no other")
    found: dict[str, Mapping[str, tuple[PublisherLocation, ...]]] = {}
    for tool, roles in document.items():
        by_role: dict[str, tuple[PublisherLocation, ...]] = {}
        for role, entries in roles.items():
            where = f"{tool}'s {role}"
            locations = tuple(_location(entry, where) for entry in entries) if isinstance(entries, list) else ()
            published = [location.published_at for location in locations]
            if not published or published != sorted(set(published)):
                raise ValueError(f"the database publishers file names the locations of {where} sorted, each once")
            by_role[role] = locations
        found[tool] = MappingProxyType(by_role)
    return MappingProxyType(found)


def publisher_location(tool: str, role: str, published_at: str) -> PublisherLocation | None:
    """The location of ``tool``'s ``role`` database this contract lists at ``published_at``, compared exactly; None
    when it lists none there."""
    return next((each for each in DATABASE_PUBLISHERS[tool][role] if each.published_at == published_at), None)


def from_the_publisher(location: PublisherLocation, registry: str) -> bool:
    """Whether ``registry``, where a database was downloaded from, is the publisher's own ``location``: its
    ``download_base`` exactly, or, for a base that is a folder (ending ``/``), an address inside it."""
    base = location.download_base
    return registry == base or (base.endswith("/") and registry.startswith(base))


DATABASE_PUBLISHERS: Mapping[str, Mapping[str, tuple[PublisherLocation, ...]]] = parse_database_publishers(
    resources.files("iltero_schemas.scanners.image").joinpath(PUBLISHERS_FILE_NAME).read_bytes()
)
