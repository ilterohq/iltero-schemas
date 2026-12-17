"""Each scanner report the Iltero CLI ran is checked against the pinned release, by its platform and, for Checkov, its
Python version."""

from __future__ import annotations

import copy
import dataclasses
import json
from typing import Any

import pytest

from iltero_schemas.change_types.common.activity import Activity
from iltero_schemas.change_types.common.registry import ACTIVITIES
from iltero_schemas.change_types.image.deploy import ImageDeploy
from iltero_schemas.models.common import pinned_scanner
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.pinned_scanner import (
    pinned_scanner_problems,
    scanner_pin_coverage_problems,
    unpinned_scanners,
)
from iltero_schemas.models.image.cited_scans import cited_scans
from iltero_schemas.models.image.deploy import accepted_image_scans
from iltero_schemas.scanners import SCANNER_PIN_DIGEST
from iltero_schemas.scanners.common.pin import SCANNER_PIN
from tests.conftest import VECTORS
from tests.records import ran_by_the_cli

SCANNED: dict[str, Any] = json.loads(
    (VECTORS / "records" / "iac" / "local_run_scanned.json").read_text(encoding="utf-8")
)
CHECKOV = "stages.plan.scanners.reports.0"
TRIVY = "stages.plan.scanners.reports.1"


def _lock(wheel_platform: str, python_version: str) -> str:
    return next(
        lock.sha256
        for lock in SCANNER_PIN.python_packages["checkov"].locks
        if lock.wheel_platform == wheel_platform and lock.python_version == python_version
    )


def _record(
    platform: str = "linux-x86_64", checkov: dict[str, Any] | None = None, trivy: dict[str, Any] | None = None
) -> CAR:
    """The vectors' scanned record as one whose plan stage ran on ``platform``, its Checkov and Trivy reports from the
    pinned releases the Iltero CLI ran (Checkov under Python 3.12 with the glibc lock), with ``checkov`` and ``trivy``
    changes to each report."""
    document = copy.deepcopy(SCANNED)
    for event in document["events"]:
        evaluator = event["provenance"].get("evaluator") or {}
        if evaluator.get("engine") == "opa":
            evaluator["limits"]["platform"] = platform
    ran_by_the_cli(document)
    reports = {report["tool"]: report for report in document["stages"]["plan"]["scanners"]["reports"]}
    assert [report["tool"] for report in document["stages"]["plan"]["scanners"]["reports"]] == ["checkov", "trivy"]
    reports["checkov"].update(
        {
            "tool_version": SCANNER_PIN.python_packages["checkov"].version,
            "scanner_digest": "sha256:" + _lock("manylinux_2_17_x86_64", "cp312"),
            **(checkov or {}),
        }
    )
    programs = SCANNER_PIN.programs["trivy"].platforms
    trivy_digest = "sha256:" + (programs[platform].program_sha256 if platform in programs else "c" * 64)
    reports["trivy"].update(
        {"tool_version": SCANNER_PIN.programs["trivy"].version, "scanner_digest": trivy_digest, **(trivy or {})}
    )
    for event in document["events"]:
        evaluator = event["provenance"].get("evaluator") or {}
        if evaluator.get("engine") in reports:
            evaluator["version"] = reports[evaluator["engine"]]["tool_version"]
    return CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})


def test_a_report_naming_what_the_pin_gives_has_no_problem() -> None:
    assert pinned_scanner_problems(_record()) == []


def test_a_stage_naming_another_scanner_pin_than_the_shipped_one_is_not_compared_with_the_shipped_release() -> None:
    document = copy.deepcopy(SCANNED)
    ran_by_the_cli(document)
    document["stages"]["plan"]["scanners"]["reports"][0]["scanner_digest"] = "sha256:" + "e" * 64
    car = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    assert ("stages.plan.scanners.reports.0.scanner_digest", "is not a digest the pinned") in [
        (where, what[:26]) for where, what in pinned_scanner_problems(car)
    ]
    document["stages"]["plan"]["scanners"]["scanner_pin_digest"] = "sha256:" + "d" * 64
    other = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    assert pinned_scanner_problems(other) == []


def test_a_stage_whose_scanners_name_the_shipped_scanner_pin_is_still_compared_with_it() -> None:
    document = copy.deepcopy(SCANNED)
    ran_by_the_cli(document)
    assert document["stages"]["plan"]["scanners"]["scanner_pin_digest"] == SCANNER_PIN_DIGEST
    document["stages"]["plan"]["scanners"]["reports"][0]["scanner_digest"] = "sha256:" + "e" * 64
    car = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    assert pinned_scanner_problems(car) != []


@pytest.mark.parametrize("cli_ran", [True, False])
def test_a_stage_names_a_scanner_pin_exactly_when_the_iltero_cli_ran_a_scanner(cli_ran: bool) -> None:
    document = copy.deepcopy(SCANNED)
    if cli_ran:
        ran_by_the_cli(document)
    scanners = document["stages"]["plan"]["scanners"]
    assert scanners["scanner_pin_digest"] == (SCANNER_PIN_DIGEST if cli_ran else None)
    CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    scanners["scanner_pin_digest"] = None if cli_ran else SCANNER_PIN_DIGEST
    with pytest.raises(ValueError, match="name the scanner pin they ran under exactly when the Iltero CLI ran"):
        CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})


def test_glibc_and_musl_locks_of_one_platform_and_python_version_are_both_pinned() -> None:
    musl = "sha256:" + _lock("musllinux_1_2_x86_64", "cp312")
    assert pinned_scanner_problems(_record(checkov={"scanner_digest": musl})) == []


def test_a_report_the_pipeline_ran_names_nothing_to_compare() -> None:
    assert pinned_scanner_problems(CAR.model_validate(SCANNED, context={SKIP_INTEGRITY_CHECKS: True})) == []


def test_another_release_is_listed() -> None:
    assert pinned_scanner_problems(_record(checkov={"tool_version": "3.3.8"})) == [
        (
            f"{CHECKOV}.tool_version",
            f"is not the pinned checkov release {SCANNER_PIN.python_packages['checkov'].version}",
        )
    ]


def test_a_python_version_the_pin_does_not_cover_is_listed() -> None:
    assert pinned_scanner_problems(_record(checkov={"python_version": "cp310"})) == [
        (f"{CHECKOV}.scanner_platform", "is not a platform and Python version the pinned checkov release covers")
    ]


@pytest.mark.parametrize(
    ("platform", "listed"), [("windows-aarch64", [CHECKOV, TRIVY]), ("linux-s390x", [CHECKOV, TRIVY])]
)
def test_a_platform_the_pin_does_not_cover_is_listed(platform: str, listed: list[str]) -> None:
    targets = {CHECKOV: ("checkov", "platform and Python version"), TRIVY: ("trivy", "platform")}
    problems = pinned_scanner_problems(_record(platform))
    assert [(where, what) for where, what in problems if where.endswith(".scanner_platform")] == [
        (f"{where}.scanner_platform", f"is not a {targets[where][1]} the pinned {targets[where][0]} release covers")
        for where in listed
    ]


def test_a_digest_the_pin_does_not_give_for_the_platform_is_listed() -> None:
    other_python = "sha256:" + _lock("manylinux_2_17_x86_64", "cp313")
    other_platform = "sha256:" + SCANNER_PIN.programs["trivy"].platforms["windows-x86_64"].program_sha256
    assert pinned_scanner_problems(
        _record(checkov={"scanner_digest": other_python}, trivy={"scanner_digest": other_platform})
    ) == [
        (
            f"{CHECKOV}.scanner_digest",
            "is not a digest the pinned checkov release gives for its platform and Python version",
        ),
        (f"{TRIVY}.scanner_digest", "is not a digest the pinned trivy release gives for its platform"),
    ]


def test_a_report_no_evaluation_reads_is_listed_too() -> None:
    other_platform = "sha256:" + SCANNER_PIN.programs["trivy"].platforms["windows-x86_64"].program_sha256
    car = _record(trivy={"scanner_digest": other_platform})
    without_trivy = [
        event for event in car.events_if_listed if getattr(event.provenance.evaluator, "engine", None) != "trivy"
    ]
    assert len(without_trivy) < len(car.events_if_listed)
    car = car.model_copy(update={"events": without_trivy})
    assert pinned_scanner_problems(car) == [
        (f"{TRIVY}.scanner_digest", "is not a digest the pinned trivy release gives for its platform")
    ]


def test_a_report_whose_configuration_is_not_its_pinned_runs_is_listed() -> None:
    other = "sha256:" + "d" * 64
    assert pinned_scanner_problems(_record(trivy={"configuration_digest": other})) == [
        (f"{TRIVY}.configuration_digest", "is not the digest of the pinned trivy run over what it read")
    ]


def test_a_report_of_an_input_no_pinned_run_reads_is_listed() -> None:
    assert pinned_scanner_problems(_record(checkov={"input_kinds": ["deployed_resources"]})) == [
        (f"{CHECKOV}.input_kinds", "is not one input kind a pinned checkov run reads: ['plan']")
    ]


def test_a_run_of_a_scanner_the_pin_holds_no_release_of_is_listed_and_nothing_else_is_compared(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    without_trivy = dataclasses.replace(SCANNER_PIN, programs={})
    monkeypatch.setattr(pinned_scanner, "SCANNER_PIN", without_trivy)
    assert pinned_scanner_problems(_record()) == [
        (f"{TRIVY}.tool", "names trivy, which the scanner pin holds no release of")
    ]


def test_each_run_is_compared_with_the_runs_of_its_record_s_activity(monkeypatch: pytest.MonkeyPatch) -> None:
    activity = ACTIVITIES["iac_change"]
    other = dataclasses.replace(activity, scanner_runs={**activity.scanner_runs, "trivy": {}})
    monkeypatch.setattr(pinned_scanner, "ACTIVITIES", {**ACTIVITIES, "iac_change": other})
    assert pinned_scanner_problems(_record()) == [
        (f"{TRIVY}.input_kinds", "is not one input kind a pinned trivy run reads: []")
    ]


def test_a_scanner_only_activities_that_keep_no_scanner_reports_name_may_be_left_unpinned() -> None:
    unpinned = unpinned_scanners(dataclasses.replace(SCANNER_PIN, programs={}), ACTIVITIES)
    assert unpinned["trivy"] == ("external_image_scan", "iac_change", "image_build", "image_deploy")
    assert unpinned_scanners(SCANNER_PIN, ACTIVITIES) == {}
    assert scanner_pin_coverage_problems(SCANNER_PIN, ACTIVITIES) == []
    kept_none = {
        name: dataclasses.replace(activity, stages_that_keep_scanner_reports=frozenset())
        for name, activity in ACTIVITIES.items()
    }
    assert scanner_pin_coverage_problems(dataclasses.replace(SCANNER_PIN, programs={}), kept_none) == []


def test_the_pin_holds_every_scanner_an_activity_that_keeps_scanner_reports_may_name() -> None:
    assert scanner_pin_coverage_problems(dataclasses.replace(SCANNER_PIN, programs={}), ACTIVITIES) == [
        "the scanner pin holds no release of grype, which a record of external_image_scan may name a run of",
        "the scanner pin holds no release of grype, which a record of image_build may name a run of",
        "the scanner pin holds no release of grype, which a record of image_deploy may name a run of",
        "the scanner pin holds no release of trivy, which a record of external_image_scan may name a run of",
        "the scanner pin holds no release of trivy, which a record of iac_change may name a run of",
        "the scanner pin holds no release of trivy, which a record of image_build may name a run of",
        "the scanner pin holds no release of trivy, which a record of image_deploy may name a run of",
    ]
    without_grype = dataclasses.replace(SCANNER_PIN, programs={"trivy": SCANNER_PIN.programs["trivy"]})
    assert scanner_pin_coverage_problems(without_grype, ACTIVITIES) == [
        "the scanner pin holds no release of grype, which a record of external_image_scan may name a run of",
        "the scanner pin holds no release of grype, which a record of image_build may name a run of",
        "the scanner pin holds no release of grype, which a record of image_deploy may name a run of",
    ]
    assert scanner_pin_coverage_problems(SCANNER_PIN, ACTIVITIES) == []


def test_a_run_that_reached_another_network_than_its_reviewed_run_allows_is_listed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    activity = ACTIVITIES["iac_change"]
    trivy = activity.scanner_runs["trivy"]
    blocked = {**activity.scanner_runs, "trivy": {"plan": dataclasses.replace(trivy["plan"], network="blocked")}}
    monkeypatch.setattr(pinned_scanner, "ACTIVITIES", {**ACTIVITIES, "iac_change": _with_runs(activity, blocked)})
    assert pinned_scanner_problems(_record()) == [
        (f"{TRIVY}.outbound_network", "is not blocked, as the pinned trivy run requires")
    ]
    assert pinned_scanner_problems(_record(trivy={"outbound_network": "blocked"})) == []


def _with_runs(activity: Activity, scanner_runs: Any) -> Activity:
    return dataclasses.replace(activity, scanner_runs=scanner_runs)


def _hook_finds_every_kept_scanner_report(activity: Activity, car: CAR) -> bool:
    """Whether ``activity``'s hook finds each scanner report the stages of ``car`` keep, so none is left out of the
    pin check."""
    kept = sum(len(record.scanners.reports) for record in car.stages.values() if record.scanners is not None)
    scans = getattr(car.change, "vulnerability_scans", None)
    kept += sum(1 for scan in (scans.scans if scans is not None else []) if scan.run_details is not None)
    # A deploy cites the scans of its accepted build, or of the scan run its acceptance of an external image names.
    accepted = accepted_image_scans(car.change) if isinstance(car.change, ImageDeploy) else None
    kept += sum(1 for _ in cited_scans(accepted.vulnerability_scans or [])) if accepted is not None else 0
    return len(activity.recorded_scanner_runs(car)) == kept


def test_every_activity_that_keeps_scanner_reports_finds_each_run_its_records_name() -> None:
    for path in sorted((VECTORS / "records").rglob("*.json")):
        if path.name == "digests.json":
            continue
        record = CAR.model_validate(json.loads(path.read_text(encoding="utf-8")), context={SKIP_INTEGRITY_CHECKS: True})
        activity = ACTIVITIES[record.change.activity]
        if activity.stages_that_keep_scanner_reports:
            assert _hook_finds_every_kept_scanner_report(activity, record), path.name
    car = _record()
    assert [run.where for run in ACTIVITIES["iac_change"].recorded_scanner_runs(car)] == [CHECKOV, TRIVY]
    assert {run.run for run in ACTIVITIES["iac_change"].recorded_scanner_runs(car)} == {"plan"}
    blind = dataclasses.replace(ACTIVITIES["iac_change"], recorded_scanner_runs=lambda _car: ())
    assert not _hook_finds_every_kept_scanner_report(blind, car)
