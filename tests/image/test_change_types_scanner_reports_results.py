"""The ``scanner_reports`` results of an image build and deploy (``Activity.scanner_reports_results``), and the one
result a verifier takes from them in the common order."""

from __future__ import annotations

import json
from typing import Any

import pytest

from iltero_schemas.change_types import IMAGE_BUILD, IMAGE_DEPLOY, ImageBuild, ImageDeploy
from iltero_schemas.change_types.image.cited_scan_problems import cited_scan_problems
from iltero_schemas.change_types.image.scanner_reports_results import (
    build_scanner_reports_results,
    deploy_scanner_reports_results,
)
from iltero_schemas.change_types.image.vulnerability_scan_problems import image_scan_problems
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.verification_states import VerificationState
from iltero_schemas.models.image.deploy import VulnerabilityScanSettings
from iltero_schemas.vectors.kept_files import kept_files_of
from iltero_schemas.vectors.reader_files import reader_kept_files
from tests.common.scanner_reports import scanner_reports_result_of
from tests.conftest import VECTORS
from tests.image.cited_scan_records import deploy_files, scanned_deploy, scans_of, settings
from tests.image.vulnerability_scan_records import PLATFORM, files, run_details, scanned_build, scans_document
from tests.records import PROJECT_CONFIG

UNMET: tuple[VerificationState, str] = ("not_performed", "scanner_requirement_not_met_for_a_platform_image")
FILTERS: tuple[VerificationState, str] = ("claimed_by_record", "scanner_filters_stated_by_record")
DATABASES: tuple[VerificationState, str] = ("claimed_by_record", "vulnerability_database_stated_by_record")
PIPELINE: tuple[VerificationState, str] = ("claimed_by_record", "ran_by_pipeline")
ILTERO_CLI: tuple[VerificationState, str] = ("claimed_by_record", "ran_by_iltero_cli")
NO_REPORT: tuple[VerificationState, str] = ("not_assessed", "no_scanner_report")


def _read(tracked: bool, *, groups: list[list[str]] | None = None) -> dict[str, Any]:
    """The scans of a build that read the platform image with both scanners, held to ``groups``."""
    block = scans_document(tracked)
    for scan in block["scans"]:
        scan.update(scan_read=True, reasons=[])
    if groups is not None:
        source = "server" if tracked else "project_file"
        block["scanner_requirements"] = [{"any_of": group, "source": source} for group in groups]
        block["scanner_requirements_declared_in"] = None if tracked else PROJECT_CONFIG
    return block


def _build(car: CAR) -> dict[tuple[VerificationState, str], str | None]:
    assert isinstance(car.change, ImageBuild)
    return dict(build_scanner_reports_results(car, car.change, image_scan_problems(car, car.change, files())))


def _deploy(car: CAR) -> dict[tuple[VerificationState, str], str | None]:
    assert isinstance(car.change, ImageDeploy)
    return dict(deploy_scanner_reports_results(car, car.change, cited_scan_problems(car, car.change, deploy_files())))


def _vector(name: str) -> tuple[CAR, Any]:
    document = json.loads((VECTORS / "records" / "image" / name).read_text(encoding="utf-8"))
    return CAR.model_validate(document), reader_kept_files(document, kept_files_of(f"image/{name}"))


def test_a_local_build_scanned_by_the_pipeline_states_its_trivy_filters_and_databases_before_who_ran_it() -> None:
    held = _build(scanned_build(scans=_read(False), outcomes=False))
    assert {FILTERS, DATABASES, PIPELINE} <= set(held) and UNMET not in held


def test_a_local_build_whose_trivy_scan_the_iltero_cli_ran_states_only_its_databases() -> None:
    block = _read(False)
    block["scans"][1]["run_details"] = run_details("trivy", tracked=True)
    held = _build(scanned_build(scans=block, outcomes=False))
    assert DATABASES in held and FILTERS not in held and PIPELINE in held


def test_a_tracked_build_whose_scans_the_iltero_cli_ran_is_its_word() -> None:
    held = _build(scanned_build(tracked=True, scans=_read(True), outcomes=False))
    assert ILTERO_CLI in held and not {FILTERS, DATABASES, PIPELINE} & set(held)


def test_a_group_no_member_of_which_read_a_platform_image_is_not_met_and_names_the_platform_image() -> None:
    block = _read(True, groups=[["grype"], ["trivy"]])
    block["scans"][0].update(scan_read=False, reasons=["no_packages_read"])
    held = _build(scanned_build(tracked=True, scans=block, outcomes=False))
    assert held[UNMET] == f"no scanner of the required group of grype read the platform image {PLATFORM}"


def test_the_detail_names_every_group_no_member_of_which_read_the_platform_image() -> None:
    block = _read(True, groups=[["grype"], ["grype", "trivy"], ["trivy"]])
    for scan in block["scans"]:
        scan.update(scan_read=False, reasons=["no_packages_read"])
    held = _build(scanned_build(tracked=True, scans=block, outcomes=False))
    assert held[UNMET] == (
        "no scanner of the required group of grype and of the required group of grype, trivy and of the required "
        f"group of trivy read the platform image {PLATFORM}"
    )


def test_overlapping_groups_each_need_one_member_that_read_the_platform_image() -> None:
    block = _read(True, groups=[["grype"], ["grype", "trivy"]])
    block["scans"][0].update(scan_read=False, reasons=["no_packages_read"])
    held = _build(scanned_build(tracked=True, scans=block, outcomes=False))
    assert held[UNMET] == f"no scanner of the required group of grype read the platform image {PLATFORM}"


def test_a_group_one_member_of_which_read_the_platform_image_is_met() -> None:
    block = _read(True)
    block["scans"][0].update(scan_read=False, reasons=["no_packages_read"])
    assert UNMET not in _build(scanned_build(tracked=True, scans=block, outcomes=False))


def test_a_build_whose_scans_kept_no_report_has_no_scanner_report() -> None:
    block = scans_document(False)
    block["scanner_requirements"] = []
    for scan in block["scans"]:
        scan.update(
            run_details=None,
            report_evidence_ref=None,
            platform_manifest_evidence_ref=None,
            package_counts_evidence_ref=None,
            report_time=None,
            databases=[],
            scan_read=False,
            reasons=["platform_image_not_scanned"],
        )
    assert _build(scanned_build(scans=block, outcomes=False)) == {NO_REPORT: None}


def test_a_build_whose_findings_do_not_follow_from_its_kept_files_names_the_findings() -> None:
    held = _build(scanned_build(tracked=True, scans=_read(True), outcomes=False))
    detail = held[("failed", "kept_files_do_not_give_the_verdicts")]
    assert detail is not None and detail.startswith(
        "the vulnerability findings do not follow from the kept scan files:"
    )


def test_a_build_that_names_no_scan_has_no_scanner_report_and_never_not_in_activity() -> None:
    car, kept = _vector("local_run_build.json")
    assert IMAGE_BUILD.stages_that_keep_scanner_reports
    found = scanner_reports_result_of(car, kept)
    assert (found.state, found.reason) == NO_REPORT


def test_a_local_build_scanned_by_the_pipeline_gives_the_scanner_filters_the_record_states() -> None:
    block = scans_document(False)
    block["scanner_requirements"] = []
    found = scanner_reports_result_of(scanned_build(scans=block), files())
    assert (found.state, found.reason) == FILTERS


def test_a_tracked_deploy_whose_build_cites_scans_is_the_iltero_clis_word() -> None:
    assert _deploy(scanned_deploy()) == {ILTERO_CLI: None}


def test_a_tracked_deploy_whose_build_left_a_platform_image_unscanned_does_not_meet_its_groups() -> None:
    held = _deploy(scanned_deploy(scans_of(unscanned=True)))
    assert UNMET in held and ILTERO_CLI in held


def test_a_tracked_deploy_held_to_no_group_meets_every_group() -> None:
    assert _deploy(scanned_deploy(scans_of(unscanned=True), settings(groups=[]))) == {ILTERO_CLI: None}


@pytest.mark.parametrize(
    ("name", "result"),
    [
        ("local_run_deploy_rolled_out.json", ("not_performed", "run_opened_locally")),
        ("tracked_run_deploy_rolled_out.json", NO_REPORT),
    ],
)
def test_a_deploy_of_a_local_run_or_of_a_build_that_names_no_scan_gives_its_result(
    name: str, result: tuple[str, str]
) -> None:
    car, kept = _vector(name)
    assert IMAGE_DEPLOY.name == car.change.activity
    found = scanner_reports_result_of(car, kept)
    assert (found.state, found.reason) == result


def test_a_tracked_deploy_of_a_build_that_names_no_scan_meets_no_required_group() -> None:
    car = scanned_deploy()
    assert isinstance(car.change, ImageDeploy) and car.change.build is not None
    build = car.change.build.model_copy(update={"vulnerability_scans": None, "scanner_pin_digest": None})
    unscanned = car.model_copy(update={"change": car.change.model_copy(update={"build": build})})
    held = _deploy(unscanned)
    platform = (build.platform_digests or [car.change.image.digest])[0]
    assert held == {
        UNMET: f"no scanner of the required group of grype, trivy read the platform image {platform}",
        NO_REPORT: None,
    }
    no_group = car.change.model_copy(
        update={
            "build": build,
            "vulnerability_scan_settings": VulnerabilityScanSettings.model_validate(settings(groups=[])),
        }
    )
    assert _deploy(car.model_copy(update={"change": no_group})) == {NO_REPORT: None}


def test_a_local_build_scanned_by_the_pipeline_names_both_claims_in_its_detail() -> None:
    held = _build(scanned_build(scans=_read(False), outcomes=False))
    detail = held[FILTERS]
    assert detail is not None and "vulnerability databases" in detail
