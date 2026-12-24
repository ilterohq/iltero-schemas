"""An image deploy whose acceptance of an external image names a scan run: the scan run's files its pre-deploy stage
cites and keeps, the findings the cited files give at the deploy, the scan settings and scanner pin it states, the
database age measured at the deploy's own reference time, and the readers that serve a build's scans and this scan
alike."""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest

from iltero_schemas.change_types import IMAGE_DEPLOY, ImageDeploy
from iltero_schemas.change_types.image.cited_scan_checks import (
    NOT_IN_THE_REGISTER,
    check_cited_scans,
    recorded_cited_scanner_runs,
)
from iltero_schemas.change_types.image.cited_scan_problems import cited_scan_problems, cited_tool_scans
from iltero_schemas.change_types.image.scanner_reports_results import deploy_scanner_reports_results
from iltero_schemas.change_types.image.stated_scan_settings import deploy_stated_scan_settings
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.pinned_scanner import recorded_scanner_run_problems
from iltero_schemas.models.image.deploy import accepted_image_scans, accepted_of
from iltero_schemas.models.image.external_images import ExternalImageScanRun
from iltero_schemas.models.image.served_databases import served_by_accepted_scans
from iltero_schemas.models.image.vulnerability_findings_input import accepted_image_findings
from iltero_schemas.scanners.common.pin import SCANNER_PIN
from iltero_schemas.vectors.vector_run_statement_cases import case_kept_files, case_record
from tests.conftest import VECTORS

SCANNED = "image/tracked_run_deploy_accepted_by_its_digest_with_a_scan.json"
TOO_OLD = "image/tracked_run_deploy_accepted_by_its_digest_with_a_scan_whose_database_is_too_old.json"
UNSCANNED = "image/tracked_run_deploy_accepted_by_its_digest.json"
CITED = "change.accepted_external_image.scan.vulnerability_scans"


def _car(name: str, **set_pointers: Any) -> CAR:
    document = json.loads((VECTORS / "records" / name).read_text(encoding="utf-8"))
    for pointer, value in set_pointers.items():
        target: Any = document
        *path, last = pointer.strip("/").split("/")
        for token in path:
            target = target[int(token)] if isinstance(target, list) else target[token]
        target[int(last) if isinstance(target, list) else last] = value
    return CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})


def _deploy(car: CAR) -> ImageDeploy:
    assert isinstance(car.change, ImageDeploy)
    return car.change


def _statuses(name: str) -> dict[str, tuple[str, str | None]]:
    car = case_record({"record": name})
    return {
        event.assertion.id.rsplit(".", 1)[1]: (event.evaluation.status, event.evaluation.status_reason)
        for event in car.events_if_listed
    }


def test_the_cited_scans_of_a_deploy_of_an_accepted_external_image_hold_and_their_files_give_its_findings() -> None:
    car = case_record({"record": SCANNED})
    check_cited_scans(car, _deploy(car), IMAGE_DEPLOY)
    assert cited_scan_problems(car, _deploy(car), case_kept_files({"record": SCANNED})) == []


def test_the_vulnerability_checks_of_a_deploy_read_the_findings_of_the_scan_its_acceptance_names() -> None:
    statuses = _statuses(SCANNED)
    assert statuses["NO_CRITICAL_OR_HIGH_AT_DEPLOY"] == ("pass", None)
    assert statuses["NO_FIXABLE_CRITICAL_OR_HIGH"] == ("pass", None)


def test_a_deploy_of_an_accepted_external_image_that_names_no_scan_reads_each_platform_image_as_not_scanned() -> None:
    statuses = _statuses(UNSCANNED)
    assert statuses["NO_CRITICAL_OR_HIGH_AT_DEPLOY"] == ("unknown", "platform_image_not_scanned")
    car = case_record({"record": UNSCANNED})
    assert cited_scan_problems(car, _deploy(car), case_kept_files({"record": UNSCANNED})) == []


def _scan_run(car: CAR) -> ExternalImageScanRun:
    accepted = _deploy(car).accepted_external_image
    assert accepted is not None and accepted.scan is not None
    return accepted.scan


def test_the_age_of_a_database_is_measured_at_the_deploys_reference_time() -> None:
    # The scan run's own record reads each database as current; a deploy 15 days later reads them as past the limit.
    car = case_record({"record": TOO_OLD})
    reasons = {
        reason
        for entry in _scan_run(car).vulnerability_scans
        if isinstance(entry.scans, list)
        for scan in entry.scans
        for reason in scan.reasons
    }
    assert reasons == set()
    statuses = _statuses(TOO_OLD)
    assert statuses["NO_CRITICAL_OR_HIGH_AT_DEPLOY"] == ("unknown", "vulnerability_database_older_than_limit")
    assert statuses["NO_FIXABLE_CRITICAL_OR_HIGH"] == ("unknown", "vulnerability_database_older_than_limit")
    assert cited_scan_problems(car, _deploy(car), case_kept_files({"record": TOO_OLD})) == []


def test_the_findings_never_follow_the_reasons_the_cited_scan_names() -> None:
    # A reason the scan run's record gave is not read again: the findings follow the files and the deploy's time.
    base = case_record({"record": SCANNED})
    edited = _car(
        SCANNED, **{"/change/accepted_external_image/scan/vulnerability_scans/0/scans/0/reasons": ["no_packages_read"]}
    )
    files = case_kept_files({"record": SCANNED})
    for car in (base, edited):
        deploy = _deploy(car)
        scans = cited_tool_scans(car, deploy, files, [])
        settings = deploy.vulnerability_scan_settings
        assert scans is not None and settings is not None
        part = accepted_image_findings(
            deploy.image.digest,
            accepted_of(deploy),
            scans,
            reference_time=car.stages[Stage.PRE_DEPLOY].reference_time.value,
            age_limit_days=settings.vulnerability_database_age_limit_days,
            scanner_requirements=settings.scanner_requirements,
        )
        assert isinstance(part, list) and [entry.scan_read for entry in part] == [True]
        severities = [getattr(finding, "severity", None) for entry in part for finding in entry.findings]
        assert severities and set(severities) <= {"low", "medium"}


def test_a_deploy_of_an_accepted_external_image_names_the_scan_settings_of_its_environment() -> None:
    with pytest.raises(ValueError, match="accepted a build or an external image for the image"):
        _car(UNSCANNED, **{"/change/vulnerability_scan_settings": None})


def test_every_file_the_cited_scan_names_is_an_entry_of_the_deploys_register() -> None:
    car = case_record({"record": SCANNED})
    refs = [ref for ref in car.evidence_refs if ref.ref_id != "pre_deploy/scans/grype.json"]
    car = car.model_copy(update={"evidence_refs": refs})
    with pytest.raises(ValueError, match=NOT_IN_THE_REGISTER):
        check_cited_scans(car, _deploy(car), IMAGE_DEPLOY)


def test_the_files_a_scan_run_kept_are_read_from_the_copies_the_deploy_keeps() -> None:
    car = case_record({"record": SCANNED})
    files = case_kept_files({"record": SCANNED})
    assert len(files.reports) == 2 and len(files.platform_manifests) == 1 and len(files.package_counts) == 1
    assert cited_tool_scans(car, _deploy(car), files, []) is not None


def test_a_deploy_states_the_scan_settings_the_databases_and_the_scanner_pin_of_the_scan_run_it_cites() -> None:
    car = case_record({"record": SCANNED})
    stated = deploy_stated_scan_settings(_deploy(car), Stage.PRE_DEPLOY)
    assert stated is not None and stated.vulnerability_scans is not None
    assert stated.vulnerability_scans.scanner_pin_digest == _scan_run(car).scanner_pin_digest
    assert {entry.tool for entry in stated.vulnerability_scans.databases} == {"grype", "trivy"}
    assert deploy_stated_scan_settings(_deploy(car), Stage.POST_DEPLOY) is None


def test_a_deploy_of_an_external_image_that_names_no_scan_states_no_database_and_no_scanner_pin() -> None:
    stated = deploy_stated_scan_settings(_deploy(case_record({"record": UNSCANNED})), Stage.PRE_DEPLOY)
    assert stated is not None and stated.vulnerability_scans is not None
    assert (stated.vulnerability_scans.databases, stated.vulnerability_scans.scanner_pin_digest) == ((), None)


def test_the_databases_the_statement_signs_for_a_deploy_are_those_of_the_scan_run() -> None:
    accepted = accepted_image_scans(_deploy(case_record({"record": SCANNED})))
    assert accepted is not None
    assert [(tool, each.database) for tool, each in served_by_accepted_scans(accepted)] == [
        ("grype", "vulnerability_database"),
        ("trivy", "vulnerability_database"),
    ]
    assert accepted.described_as == "the scan run of the accepted external image"


def test_the_runs_of_a_cited_scan_are_compared_with_the_scanner_pin_under_the_path_of_the_scan_run() -> None:
    car = case_record({"record": SCANNED})
    runs = recorded_cited_scanner_runs(_deploy(car))
    assert [run.where for run in runs] == [f"{CITED}.0.scans.0.run_details", f"{CITED}.0.scans.1.run_details"]
    assert recorded_scanner_run_problems(car, IMAGE_DEPLOY, SCANNER_PIN) == []


def test_a_deploy_of_an_accepted_external_image_is_held_to_the_environments_scanner_groups() -> None:
    car = case_record({"record": SCANNED})
    kept = case_kept_files({"record": SCANNED})
    holding = deploy_scanner_reports_results(car, _deploy(car), cited_scan_problems(car, _deploy(car), kept))
    assert ("claimed_by_record", "ran_by_iltero_cli") in holding
    unscanned = case_record({"record": UNSCANNED})
    kept = case_kept_files({"record": UNSCANNED})
    holding = deploy_scanner_reports_results(
        unscanned, _deploy(unscanned), cited_scan_problems(unscanned, _deploy(unscanned), kept)
    )
    assert ("claimed_by_record", "ran_by_iltero_cli") not in holding


def test_the_scan_run_a_deploy_cites_is_kept_by_the_files_the_record_holds() -> None:
    document = copy.deepcopy(json.loads((VECTORS / "records" / SCANNED).read_text(encoding="utf-8")))
    cited_digests = {
        scan["report"]["digest"]
        for entry in document["change"]["accepted_external_image"]["scan"]["vulnerability_scans"]
        for scan in entry["scans"]
    }
    assert cited_digests <= {ref["digest"] for ref in document["evidence_refs"]}
