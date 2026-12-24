"""What the stage of an image build or deploy that holds vulnerability scans says it was held to for its scanners."""

from __future__ import annotations

from iltero_schemas.change_types import ImageBuild, ImageDeploy
from iltero_schemas.change_types.image.stated_scan_settings import (
    build_stated_scan_settings,
    deploy_stated_scan_settings,
)
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.stated_scan_settings import StatedScanSettings
from iltero_schemas.scanners import SCANNER_PIN_DIGEST
from tests.conftest import VECTORS
from tests.image.cited_scan_records import scanned_deploy, scans_of, settings
from tests.image.vulnerability_scan_records import AGE_LIMIT_DAYS, scanned_build, scans_document


def load_record(change_type: str, name: str) -> CAR:
    return CAR.model_validate_json((VECTORS / "records" / change_type / f"{name}.json").read_bytes())


def test_a_build_that_names_no_scan_states_no_group_and_nothing_of_vulnerability_scans() -> None:
    car = load_record("image", "local_run_build")
    assert isinstance(car.change, ImageBuild)
    assert build_stated_scan_settings(car.change, Stage.PLAN) == StatedScanSettings((), None, None)


def test_a_scanned_build_states_its_groups_age_limit_pin_and_each_database_once() -> None:
    block = scans_document(True)
    car = scanned_build(tracked=True)
    assert isinstance(car.change, ImageBuild)
    stated = build_stated_scan_settings(car.change, Stage.PLAN)
    assert stated is not None and stated.vulnerability_scans is not None
    assert [group.any_of for group in stated.scanner_requirements] == [["grype", "trivy"]]
    scans = stated.vulnerability_scans
    assert (scans.vulnerability_database_age_limit_days, scans.scanner_pin_digest) == (
        AGE_LIMIT_DAYS,
        SCANNER_PIN_DIGEST,
    )
    assert [(each.tool, each.database.digest) for each in scans.databases] == [
        (scan["tool"], scan["databases"][0]["digest"]) for scan in block["scans"]
    ]


def test_a_deploy_states_its_environments_groups_and_limit_with_the_cited_databases_once_its_build_names_scans() -> (
    None
):
    car = scanned_deploy(scans_of(unscanned=True), settings(groups=[["grype"], ["trivy"]], limit=3))
    assert isinstance(car.change, ImageDeploy)
    stated = deploy_stated_scan_settings(car.change, Stage.PRE_DEPLOY)
    assert stated is not None and stated.vulnerability_scans is not None
    assert [group.any_of for group in stated.scanner_requirements] == [["grype"], ["trivy"]]
    assert stated.vulnerability_scans.vulnerability_database_age_limit_days == 3
    assert len(stated.vulnerability_scans.databases) == len(
        {each.database.digest for each in stated.vulnerability_scans.databases}
    )
    assert deploy_stated_scan_settings(car.change, Stage.POST_DEPLOY) is None


def test_a_tracked_deploy_whose_build_names_no_scan_states_its_environments_settings_and_no_database() -> None:
    deploy = load_record("image", "tracked_run_deploy_rolled_out")
    assert isinstance(deploy.change, ImageDeploy)
    stated = deploy_stated_scan_settings(deploy.change, Stage.PRE_DEPLOY)
    assert stated is not None and stated.vulnerability_scans is not None
    assert stated.scanner_requirements == ()
    scans = stated.vulnerability_scans
    assert (scans.vulnerability_database_age_limit_days, scans.databases, scans.scanner_pin_digest) == (7, (), None)


def test_a_local_deploy_and_a_build_at_another_stage_state_nothing() -> None:
    deploy = load_record("image", "local_run_deploy_rolled_out")
    assert isinstance(deploy.change, ImageDeploy)
    assert deploy_stated_scan_settings(deploy.change, Stage.PRE_DEPLOY) is None
    build = scanned_build()
    assert isinstance(build.change, ImageBuild)
    assert build_stated_scan_settings(build.change, Stage.PRE_DEPLOY) is None
