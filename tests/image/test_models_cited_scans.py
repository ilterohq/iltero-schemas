"""The vulnerability scans an accepted build cites: each in the shape only a tracked build's scan has, per platform
image, naming exactly the build's platform images; and the settings an environment holds a deploy's scans to."""

from __future__ import annotations

import copy
import json
from collections.abc import Callable
from typing import Any

import pytest
from pydantic import ValidationError

from iltero_schemas.models.image.cited_scans import (
    CitedScan,
    PlatformImageScans,
    check_scanned_platform_images,
    cited_files,
)
from iltero_schemas.models.image.deploy import AcceptedBuild, VulnerabilityScanSettings, check_accepted_build
from tests.conftest import VECTORS
from tests.image.cited_scan_records import (
    NOT_SCANNED,
    PLATFORM,
    UNSCANNED,
    accepted_build,
    cited_scan,
    platforms_of,
    scans_of,
)

Edit = Callable[[dict[str, Any]], None]


def _scan(tool: str, edit: Edit) -> dict[str, Any]:
    scan = copy.deepcopy(cited_scan(tool))
    edit(scan)
    return scan


def test_a_cited_scan_of_each_scanner_holds() -> None:
    CitedScan.model_validate(cited_scan("grype"))
    CitedScan.model_validate(cited_scan("trivy"))


@pytest.mark.parametrize(
    ("tool", "edit", "message"),
    [
        ("grype", lambda s: s["run_details"].update(tool="trivy"), "run details are of the scan's own scanner"),
        (
            "grype",
            lambda s: s.update(
                run_details={
                    **s["run_details"],
                    "ran_by": "pipeline",
                    "scanner_digest": None,
                    "scanner_platform": None,
                    "outbound_network": None,
                    "configuration_digest": None,
                }
            ),
            "a cited scan is one the Iltero CLI ran in a tracked run",
        ),
        ("grype", lambda s: s.update(package_counts=None), "cites a package counts document exactly when"),
        ("trivy", lambda s: s.update(package_counts=s["report"]), "cites a package counts document exactly when"),
        ("grype", lambda s: s["platform_manifest"].update(media_type="application/json"), "manifest is a file of type"),
        ("trivy", lambda s: s["databases"][0].update(database="java_database"), "its scanner's vulnerability database"),
        ("trivy", lambda s: s["databases"][0].update(registry=None), "named by its registry, digest, size, schema"),
        (
            "trivy",
            lambda s: s["databases"][0].update(
                built={"__unknown": True, "reason": "vulnerability_database_build_time_not_stated"}
            ),
            "named by its registry, digest, size, schema",
        ),
        (
            "trivy",
            lambda s: s["databases"][0].update(metadata_evidence_ref="pre_deploy/metadata.json"),
            "named by its registry, digest, size, schema",
        ),
        (
            "grype",
            lambda s: s.update(reasons=["no_packages_read", "scan_names_another_image"]),
            "each written once, in the order of their reasons",
        ),
        ("grype", lambda s: s.update(reasons=["platform_image_not_scanned"]), "a cited scan kept its report"),
        ("trivy", lambda s: s.update(reasons=["scanner_run_with_other_settings"]), "a tracked run's record is"),
    ],
    ids=[
        "run_details_of_another_scanner",
        "run_by_the_pipeline",
        "grype_without_package_counts",
        "trivy_with_package_counts",
        "manifest_of_another_type",
        "databases_out_of_order",
        "database_without_its_registry",
        "database_build_time_not_stated",
        "database_read_from_a_metadata_file",
        "reasons_out_of_order",
        "not_scanned_with_a_report",
        "reason_a_tracked_build_is_refused_for",
    ],
)
def test_a_cited_scan_not_of_a_tracked_build_is_refused(tool: str, edit: Edit, message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        CitedScan.model_validate(_scan(tool, edit))


def test_a_platform_image_holds_its_scans_by_scanner_or_the_builds_gap_reason() -> None:
    (scanned,) = scans_of()
    PlatformImageScans.model_validate(scanned)
    PlatformImageScans.model_validate({"platform_digest": UNSCANNED, "scans": NOT_SCANNED})
    with pytest.raises(ValidationError, match="holds the marker platform_image_not_scanned"):
        PlatformImageScans.model_validate(
            {"platform_digest": UNSCANNED, "scans": {"__unknown": True, "reason": "no_packages_read"}}
        )
    with pytest.raises(ValidationError, match="sorted by scanner, one per scanner"):
        PlatformImageScans.model_validate({**scanned, "scans": list(reversed(scanned["scans"]))})
    with pytest.raises(ValidationError):
        PlatformImageScans.model_validate({**scanned, "scans": []})
    with pytest.raises(ValidationError, match="cites the manifest of its platform image"):
        PlatformImageScans.model_validate({**scanned, "platform_digest": UNSCANNED})


def test_the_files_the_scans_cite_are_each_named_by_where_they_stand() -> None:
    found = cited_files([PlatformImageScans.model_validate(entry) for entry in scans_of(unscanned=True)])
    assert [(file.where, file.field) for file in found] == [
        ("1.scans.0", "report"),
        ("1.scans.0", "platform_manifest"),
        ("1.scans.0", "package_counts"),
        ("1.scans.1", "report"),
        ("1.scans.1", "platform_manifest"),
    ]


def test_an_accepted_build_names_the_scans_of_exactly_its_platform_images() -> None:
    AcceptedBuild.model_validate(accepted_build(scans_of(unscanned=True)))
    AcceptedBuild.model_validate(accepted_build(None))
    message = "vulnerability_scans names each platform image once, sorted by digest"
    with pytest.raises(ValidationError, match=message):
        AcceptedBuild.model_validate(
            {
                **accepted_build(scans_of()),
                "platform_digests": [UNSCANNED, PLATFORM],
                "platforms": platforms_of([UNSCANNED, PLATFORM]),
            }
        )
    with pytest.raises(ValidationError, match=message):
        AcceptedBuild.model_validate(
            {**accepted_build(scans_of(unscanned=True)), "platform_digests": [], "platforms": []}
        )
    with pytest.raises(ValidationError):
        AcceptedBuild.model_validate({**accepted_build(scans_of()), "vulnerability_scans": []})
    pin = "names the scanner pin its vulnerability scans ran under exactly when it names them"
    with pytest.raises(ValidationError, match=pin):
        AcceptedBuild.model_validate({**accepted_build(scans_of()), "scanner_pin_digest": None})
    with pytest.raises(ValidationError, match=pin):
        AcceptedBuild.model_validate({**accepted_build(None), "scanner_pin_digest": "sha256:" + "0" * 64})


def test_the_scans_of_an_image_pushed_as_a_single_manifest_name_the_image_itself() -> None:
    build = AcceptedBuild.model_validate({**accepted_build(scans_of()), "platform_digests": [], "platforms": []})
    check_accepted_build(PLATFORM, build)
    with pytest.raises(ValueError, match="or the image itself for an image pushed as a single manifest"):
        check_accepted_build(UNSCANNED, build)


def test_the_scan_settings_name_sorted_groups_each_group_once_and_a_bounded_age_limit() -> None:
    settings = {"scanner_requirements": [{"any_of": ["grype"]}, {"any_of": ["trivy"]}]}
    VulnerabilityScanSettings.model_validate({**settings, "vulnerability_database_age_limit_days": 7})
    with pytest.raises(ValidationError, match="sorted by their members"):
        VulnerabilityScanSettings.model_validate(
            {
                "scanner_requirements": [{"any_of": ["trivy"]}, {"any_of": ["grype"]}],
                "vulnerability_database_age_limit_days": 7,
            }
        )
    with pytest.raises(ValidationError, match="name each group once"):
        VulnerabilityScanSettings.model_validate(
            {
                "scanner_requirements": [{"any_of": ["grype"]}, {"any_of": ["grype"]}],
                "vulnerability_database_age_limit_days": 7,
            }
        )
    overlapping = [{"any_of": ["grype"]}, {"any_of": ["grype", "trivy"]}]
    VulnerabilityScanSettings.model_validate(
        {"scanner_requirements": overlapping, "vulnerability_database_age_limit_days": 7}
    )
    for limit in (0, 3651, None):
        with pytest.raises(ValidationError):
            VulnerabilityScanSettings.model_validate({**settings, "vulnerability_database_age_limit_days": limit})


def test_the_shared_rule_of_the_scanned_platform_images_serves_a_build_and_a_scan_run() -> None:
    record = json.loads(
        (VECTORS / "records" / "image" / "tracked_run_deploy_accepted_by_its_digest_with_a_scan.json").read_text(
            encoding="utf-8"
        )
    )["change"]["accepted_external_image"]
    scans = [PlatformImageScans.model_validate(each) for each in record["scan"]["vulnerability_scans"]]
    other = "sha256:" + "8" * 64
    check_scanned_platform_images([], scans, record["digest"])
    with pytest.raises(ValueError, match="names each platform image once"):
        check_scanned_platform_images([], scans, other)
    with pytest.raises(ValueError, match="names each platform image once"):
        check_scanned_platform_images([other, record["digest"]], scans, None)
    with pytest.raises(ValueError, match="names each platform image once"):
        check_scanned_platform_images([], [*scans, *scans], None)
