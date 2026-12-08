"""A served vulnerability database as a run statement's settings name it, and how a database a scan names differs
from the one served."""

from __future__ import annotations

from typing import Any

import pytest

from iltero_schemas.change_types import ImageDeploy
from iltero_schemas.models.image.deploy import accepted_image_scans
from iltero_schemas.models.image.served_databases import (
    ServedVulnerabilityDatabase,
    VulnerabilityDatabaseAgeLimit,
    served_by_accepted_scans,
    served_database_difference,
)
from iltero_schemas.models.image.vulnerability_scans import VulnerabilityDatabase
from tests.image.cited_scan_records import scanned_deploy

SETTINGS = "the run's settings"
SERVED = ServedVulnerabilityDatabase(
    tool="trivy",
    database="vulnerability_database",
    declared_by="organization",
    registry="mirror.gcr.io/aquasec/trivy-db",
    published_at="ghcr.io/aquasecurity/trivy-db",
    digest="sha256:" + "1" * 64,
    size_bytes=1024,
    schema_version="2",
    built="2026-11-25T19:00:05.49217Z",
)


def _named(**changed: Any) -> VulnerabilityDatabase:
    fields = SERVED.model_dump(exclude={"tool", "declared_by", "published_at"})
    return VulnerabilityDatabase.model_validate({**fields, "metadata_evidence_ref": None, **changed})


def test_the_database_served_is_no_difference_and_the_same_build_time_written_otherwise_is_the_same() -> None:
    assert served_database_difference("trivy", _named(), [("trivy", SERVED)], SETTINGS) is None
    assert (
        served_database_difference(
            "trivy", _named(built="2026-11-25T19:00:05.492170000Z"), [("trivy", SERVED)], SETTINGS
        )
        is None
    )


@pytest.mark.parametrize(
    ("field", "value", "part"),
    [
        ("registry", "ghcr.io/aquasecurity/trivy-db", "registry"),
        ("digest", "sha256:" + "3" * 64, "digest"),
        ("size_bytes", 2048, "size"),
        ("schema_version", "3", "schema version"),
        ("built", "2026-11-25T19:00:06Z", "build time"),
        ("built", {"__unknown": True, "reason": "vulnerability_database_build_time_not_stated"}, "build time"),
    ],
)
def test_each_part_of_a_database_other_than_the_one_served_is_named(field: str, value: Any, part: str) -> None:
    found = served_database_difference("trivy", _named(**{field: value}), [("trivy", SERVED)], SETTINGS)
    assert found == f"whose {part} differs from the one in the run's settings"


def test_a_database_of_another_scanner_or_role_than_any_served_is_not_named_by_the_settings() -> None:
    assert (
        served_database_difference("grype", _named(), [("trivy", SERVED)], SETTINGS)
        == "that is not in the run's settings"
    )
    java = _named(database="java_database")
    assert (
        served_database_difference("trivy", java, [("trivy", SERVED)], SETTINGS) == "that is not in the run's settings"
    )


def test_a_database_is_the_one_served_when_any_served_entry_of_its_scanner_and_role_is_it() -> None:
    other = SERVED.model_copy(update={"digest": "sha256:" + "4" * 64})
    assert served_database_difference("trivy", _named(), [("trivy", other), ("trivy", SERVED)], SETTINGS) is None
    assert served_database_difference(
        "trivy", _named(digest="sha256:" + "5" * 64), [("trivy", other), ("trivy", SERVED)], SETTINGS
    ) == ("whose digest differs from the one in the run's settings")


@pytest.mark.parametrize(
    "registry", ["user@mirror.gcr.io/aquasec/trivy-db", "https://a.example/db?x=1", "a.example/db#f"]
)
def test_a_served_registry_names_no_user_information_query_string_or_fragment(registry: str) -> None:
    with pytest.raises(ValueError, match="names no user information, query string or fragment"):
        ServedVulnerabilityDatabase.model_validate({**SERVED.model_dump(), "registry": registry})


def test_the_databases_an_accepted_build_cites_are_signed_with_their_scanner() -> None:
    car = scanned_deploy()
    assert isinstance(car.change, ImageDeploy) and car.change.build is not None
    accepted = accepted_image_scans(car.change)
    assert accepted is not None
    served = served_by_accepted_scans(accepted)
    assert [(tool, each.database) for tool, each in served] == [
        ("grype", "vulnerability_database"),
        ("trivy", "vulnerability_database"),
    ]


def test_grype_is_served_no_java_database() -> None:
    with pytest.raises(ValueError, match="Grype has no Java database"):
        ServedVulnerabilityDatabase.model_validate(
            {**SERVED.model_dump(), "tool": "grype", "database": "java_database"}
        )


def test_a_served_database_was_published_at_one_of_its_publishers_locations_and_a_mirror_may_serve_it() -> None:
    assert SERVED.registry != SERVED.published_at
    with pytest.raises(ValueError, match="one of the publisher locations this contract lists for its scanner and role"):
        ServedVulnerabilityDatabase.model_validate({**SERVED.model_dump(), "published_at": SERVED.registry})


@pytest.mark.parametrize(("source", "version"), [("server_default", "v3"), ("build_policy", None)])
def test_an_age_limit_names_its_policy_version_exactly_when_a_policy_set_it(source: str, version: str | None) -> None:
    with pytest.raises(ValueError, match="names its policy version exactly when a policy set it"):
        VulnerabilityDatabaseAgeLimit.model_validate({"days": 7, "source": source, "policy_version": version})


def test_a_database_downloaded_from_a_mirror_is_one_the_organization_declared() -> None:
    with pytest.raises(ValueError, match="from a mirror the organization declared: declared_by is organization"):
        ServedVulnerabilityDatabase.model_validate({**SERVED.model_dump(), "declared_by": "iltero"})
    official = {**SERVED.model_dump(), "registry": "ghcr.io/aquasecurity/trivy-db", "declared_by": "iltero"}
    assert ServedVulnerabilityDatabase.model_validate(official).declared_by == "iltero"


@pytest.mark.parametrize("registry", ["user@mirror.gcr.io/aquasec/trivy-db", "a.example/db?x=1", "a.example/db#f"])
def test_a_registry_a_record_names_holds_no_user_information_query_string_or_fragment(registry: str) -> None:
    with pytest.raises(ValueError, match="names no user information, query string or fragment"):
        _named(registry=registry)
