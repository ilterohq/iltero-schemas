"""The closed list of the locations where each vulnerability database's publisher publishes it."""

from __future__ import annotations

import json

import pytest

from iltero_schemas.models.image.vulnerability_scans import DATABASES_OF
from iltero_schemas.scanners.image.database_publishers import (
    DATABASE_PUBLISHERS,
    from_the_publisher,
    parse_database_publishers,
    publisher_location,
)


def _at(*places: str) -> list[dict[str, str]]:
    return [{"published_at": place, "download_base": place} for place in places]


GOOD = {
    "grype": {"vulnerability_database": _at("a")},
    "trivy": {"java_database": _at("b"), "vulnerability_database": _at("c")},
}


def test_the_shipped_list_names_each_database_of_each_scanner() -> None:
    assert {tool: set(roles) for tool, roles in DATABASE_PUBLISHERS.items()} == {
        tool: set(roles) for tool, roles in DATABASES_OF.items()
    }
    assert all(locations for roles in DATABASE_PUBLISHERS.values() for locations in roles.values())


@pytest.mark.parametrize(
    "spelling",
    ["index.docker.io/aquasec/trivy-db", "registry-1.docker.io/aquasec/trivy-db", "ghcr.io/aquasecurity/trivy-db:2"],
)
def test_a_location_is_compared_exactly_as_written(spelling: str) -> None:
    assert publisher_location("trivy", "vulnerability_database", "docker.io/aquasec/trivy-db") is not None
    assert publisher_location("trivy", "vulnerability_database", spelling) is None


def test_a_grype_archive_inside_its_publishers_folder_is_from_the_publisher_and_mirror_gcr_io_is_a_mirror() -> None:
    grype = publisher_location("grype", "vulnerability_database", "https://grype.anchore.io/databases/v6/latest.json")
    assert grype is not None
    assert from_the_publisher(grype, "https://grype.anchore.io/databases/v6/vulnerability-db_v6.1.4.tar.zst")
    assert not from_the_publisher(grype, "https://grype.anchore.io/databases/v5/vulnerability-db.tar.zst")
    trivy = publisher_location("trivy", "vulnerability_database", "ghcr.io/aquasecurity/trivy-db")
    assert trivy is not None and from_the_publisher(trivy, "ghcr.io/aquasecurity/trivy-db")
    assert not from_the_publisher(trivy, "mirror.gcr.io/aquasec/trivy-db")
    assert not from_the_publisher(trivy, "ghcr.io/aquasecurity/trivy-db-extra")


@pytest.mark.parametrize(
    "document",
    [
        {**GOOD, "syft": {"vulnerability_database": _at("d")}},
        {**GOOD, "grype": {"java_database": _at("a")}},
        {**GOOD, "grype": {"vulnerability_database": _at()}},
        {**GOOD, "grype": {"vulnerability_database": _at("b", "a")}},
        {**GOOD, "grype": {"vulnerability_database": _at("a", "a")}},
        {**GOOD, "grype": {"vulnerability_database": [{"published_at": "a"}]}},
    ],
    ids=["another scanner", "another role", "no location", "out of order", "twice", "no download base"],
)
def test_a_list_naming_other_databases_or_locations_out_of_order_is_refused(document: dict[str, object]) -> None:
    parse_database_publishers(json.dumps(GOOD).encode())
    with pytest.raises(ValueError, match="the database publishers file names"):
        parse_database_publishers(json.dumps(document).encode())
