"""An image deploy's cited vulnerability scans: the rules the record alone decides, the scanner runs the record names,
and what the files its pre-deploy stage kept give: a tracked deploy with scans, a build that left a platform image
unscanned, a scanner group the build did not meet, and a database too old at the deploy."""

from __future__ import annotations

import dataclasses
from typing import Any

import pytest

from iltero_schemas.canonical import digest
from iltero_schemas.change_types import IMAGE_DEPLOY, ImageDeploy
from iltero_schemas.change_types.image.cited_scan_checks import (
    NOT_IN_THE_REGISTER,
    check_cited_scans,
    recorded_cited_scanner_runs,
)
from iltero_schemas.change_types.image.cited_scan_problems import OTHER_DEPLOY_FINDINGS_PART, cited_scan_problems
from iltero_schemas.change_types.image.scan_files import NOT_GIVEN, OTHER_DATABASE, OTHER_SCANNER
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.pinned_scanner import recorded_scanner_run_problems
from iltero_schemas.models.common.record_files import EvidenceRef
from iltero_schemas.scanners.common.pin import SCANNER_PIN
from iltero_schemas.vectors.reader_files import image_scan_files
from tests.image.cited_scan_records import (
    COUNTS,
    FILES,
    GRYPE,
    MANIFEST,
    NOT_SCANNED,
    PLATFORM,
    TRIVY,
    UNSCANNED,
    cited,
    deploy_files,
    findings_of,
    scanned_deploy,
    scans_of,
    settings,
    with_kept_input,
)
from tests.image.vulnerability_scan_records import honest_record_document

CITED = "change.build.vulnerability_scans"


def _check(car: CAR) -> None:
    assert isinstance(car.change, ImageDeploy)
    check_cited_scans(car, car.change, IMAGE_DEPLOY)


def _problems(car: CAR, part: Any = None, **changed: dict[str, bytes]) -> list[tuple[str, str]]:
    """What the hook finds of ``car`` whose first pre-deploy input carries ``part`` (the one its files give when
    None)."""
    with_input, inputs = with_kept_input(car, findings_of(car) if part is None else part)
    assert isinstance(with_input.change, ImageDeploy)
    return cited_scan_problems(with_input, with_input.change, deploy_files(inputs=inputs, **changed))


def _entry_of(car: CAR, digest: str, **changed: Any) -> CAR:
    refs = [
        EvidenceRef.model_validate({**ref.model_dump(mode="json"), **changed}) if ref.digest == digest else ref
        for ref in car.evidence_refs
    ]
    return car.model_copy(update={"evidence_refs": refs})


def test_the_cited_scans_of_a_tracked_deploy_hold() -> None:
    car = scanned_deploy()
    _check(car)
    assert _problems(car) == []


def test_a_deploy_whose_build_names_no_scan_states_its_settings_and_has_no_scan_to_check() -> None:
    car = scanned_deploy()
    assert isinstance(car.change, ImageDeploy) and car.change.build is not None
    change = car.change.model_copy(
        update={"build": car.change.build.model_copy(update={"vulnerability_scans": None, "scanner_pin_digest": None})}
    )
    check_cited_scans(car, change, IMAGE_DEPLOY)
    assert cited_scan_problems(car, change, deploy_files()) == []


def test_cited_scans_are_refused_for_an_activity_whose_pre_deploy_stage_keeps_no_scanner_report() -> None:
    car = scanned_deploy()
    assert isinstance(car.change, ImageDeploy) and Stage.PRE_DEPLOY in IMAGE_DEPLOY.stages_that_keep_scanner_reports
    keeping_none = dataclasses.replace(IMAGE_DEPLOY, stages_that_keep_scanner_reports=frozenset())
    with pytest.raises(ValueError, match="the pre-deploy stage of an image_deploy record keeps no vulnerability scan"):
        check_cited_scans(car, car.change, keeping_none)


@pytest.mark.parametrize("platform", ["windows-x86_64", "windows-aarch64"])
def test_a_deploy_whose_build_cites_a_scan_the_iltero_cli_ran_on_windows_is_refused(platform: str) -> None:
    scans = scans_of()
    scans[0]["scans"][0]["run_details"]["scanner_platform"] = platform
    with pytest.raises(ValueError, match="names a platform image scans do not run on, such as Windows"):
        _check(scanned_deploy(scans))


def test_a_deploy_whose_build_cites_honest_scans_is_accepted_by_the_whole_record_check() -> None:
    document = honest_record_document(scanned_deploy(), IMAGE_DEPLOY)
    CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})


def test_the_scan_settings_are_named_exactly_when_the_server_opened_the_run_and_accepted_a_build() -> None:
    car = scanned_deploy()
    assert isinstance(car.change, ImageDeploy) and car.change.build is not None
    message = "names the vulnerability scan settings its environment holds it to exactly when the server opened its run"
    with pytest.raises(ValueError, match=message):
        check_cited_scans(car, car.change.model_copy(update={"vulnerability_scan_settings": None}), IMAGE_DEPLOY)
    with pytest.raises(ValueError, match=message):
        check_cited_scans(car, car.change.model_copy(update={"build": None}), IMAGE_DEPLOY)
    local = car.model_copy(update={"run": car.run.model_copy(update={"opened_by": "local"})})
    with pytest.raises(ValueError, match=message):
        check_cited_scans(local, car.change, IMAGE_DEPLOY)


def test_a_group_naming_a_scanner_of_another_change_type_is_refused() -> None:
    with pytest.raises(ValueError, match="may name only scanners of its activity: grype, trivy"):
        _check(scanned_deploy(scan_settings=settings([["checkov"]])))


def test_every_cited_file_is_an_entry_of_the_register_with_the_same_digest_media_type_and_size() -> None:
    with pytest.raises(ValueError, match=NOT_IN_THE_REGISTER):
        _check(scanned_deploy(register=False))
    with pytest.raises(ValueError, match=NOT_IN_THE_REGISTER):
        _check(_entry_of(scanned_deploy(), PLATFORM, size_bytes=len(MANIFEST) + 1))
    car = scanned_deploy(register=False)
    assert isinstance(car.change, ImageDeploy)
    assert (f"{CITED}.0.scans.0.report", NOT_IN_THE_REGISTER) in cited_scan_problems(car, car.change, deploy_files())


def test_a_cited_report_and_package_counts_document_are_kept_as_canonical_json() -> None:
    with pytest.raises(ValueError, match="a cited kept report is kept as canonical JSON"):
        _check(_entry_of(scanned_deploy(), cited(GRYPE)["digest"], canonicalization=None))
    with pytest.raises(ValueError, match="a cited package counts document is kept as canonical JSON"):
        _check(_entry_of(scanned_deploy(), cited(COUNTS)["digest"], canonicalization=None))


def test_a_cited_manifest_is_kept_as_the_registry_gave_it() -> None:
    redacted = {"digest": "sha256:" + "0" * 64, "id": "iltero.redaction", "version": "1"}
    with pytest.raises(ValueError, match="a platform image's manifest is kept as the registry gave it"):
        _check(_entry_of(scanned_deploy(), PLATFORM, redaction_policy=redacted))


def test_the_deploy_names_the_run_details_of_each_cited_scan_and_they_hold_against_the_pin() -> None:
    car = scanned_deploy(scans_of(unscanned=True))
    assert isinstance(car.change, ImageDeploy)
    runs = recorded_cited_scanner_runs(car.change)
    assert [run.where for run in runs] == [f"{CITED}.1.scans.0.run_details", f"{CITED}.1.scans.1.run_details"]
    assert {(run.run, run.run_field) for run in runs} == {("container_image", "tool")}
    deploy = IMAGE_DEPLOY
    assert recorded_scanner_run_problems(car, deploy, SCANNER_PIN) == []
    assert IMAGE_DEPLOY.recorded_scanner_runs(car) == runs


def test_the_run_details_of_scans_a_build_ran_under_another_pin_are_not_compared_with_this_one() -> None:
    car = scanned_deploy()
    assert isinstance(car.change, ImageDeploy) and car.change.build is not None
    build = car.change.build.model_copy(update={"scanner_pin_digest": "sha256:" + "0" * 64})
    assert recorded_cited_scanner_runs(car.change.model_copy(update={"build": build})) == ()


def test_a_kept_input_whose_vulnerability_findings_the_cited_files_do_not_give_is_listed() -> None:
    car = scanned_deploy()
    wrong = [{"platform_digest": PLATFORM, "platform": None, "scan_read": False, "findings": [NOT_SCANNED]}]
    problems = _problems(car, wrong)
    assert [what for _, what in problems] == [OTHER_DEPLOY_FINDINGS_PART]
    assert problems[0][0].startswith("events.") and problems[0][0].endswith(".provenance.input_digest")


def test_a_cited_file_the_stage_did_not_keep_is_listed_and_the_part_not_worked_out() -> None:
    assert _problems(scanned_deploy(), [], reports={}) == [
        (f"{CITED}.0.scans.0.report", NOT_GIVEN),
        (f"{CITED}.0.scans.1.report", NOT_GIVEN),
    ]
    assert _problems(scanned_deploy(), [], platform_manifests={})[0] == (
        f"{CITED}.0.scans.0.platform_manifest",
        NOT_GIVEN,
    )


def test_a_cited_report_of_another_scanner_is_listed() -> None:
    swapped = scans_of()
    swapped[0]["scans"][0]["report"] = cited(TRIVY)
    assert _problems(scanned_deploy(swapped), []) == [(f"{CITED}.0.scans.0.report", OTHER_SCANNER)]


def test_a_grype_database_other_than_its_report_names_is_listed() -> None:
    other = scans_of()
    other[0]["scans"][0]["databases"][0]["built"] = "2026-11-20T00:00:00Z"
    car = scanned_deploy(other)
    assert (f"{CITED}.0.scans.0.databases.0", OTHER_DATABASE) in _problems(car)


def _entries(part: list[dict[str, Any]]) -> list[tuple[str, bool, list[str], int]]:
    """Each entry of ``part``: its digest, whether a scan read it, its markers' reasons, and its findings' count."""
    return [
        (
            entry["platform_digest"],
            entry["scan_read"],
            [item["reason"] for item in entry["findings"] if "__unknown" in item],
            len([item for item in entry["findings"] if "__unknown" not in item]),
        )
        for entry in part
    ]


@pytest.mark.parametrize(
    ("car", "expected"),
    [
        (scanned_deploy(), [(PLATFORM, True, [], 4)]),
        (
            scanned_deploy(scans_of(unscanned=True)),
            [(UNSCANNED, False, ["platform_image_not_scanned"], 0), (PLATFORM, True, [], 4)],
        ),
        (
            scanned_deploy(scans_of(("trivy",)), settings([["grype"]])),
            [(PLATFORM, False, ["platform_image_not_scanned"], 0)],
        ),
        (
            scanned_deploy(scans_of(("grype",)), settings([["grype"], ["trivy"]])),
            [(PLATFORM, False, ["platform_image_not_scanned"], 4)],
        ),
        (
            scanned_deploy(reference_time="2026-12-10T00:00:00Z"),
            [(PLATFORM, True, ["vulnerability_database_older_than_limit"], 4)],
        ),
        (
            scanned_deploy(scan_settings=settings(limit=30), reference_time="2026-12-10T00:00:00Z"),
            [(PLATFORM, True, [], 4)],
        ),
    ],
    ids=[
        "tracked_deploy_with_scans",
        "build_left_a_platform_image_unscanned",
        "group_the_build_did_not_meet",
        "second_group_the_build_did_not_meet",
        "database_too_old_at_the_deploy",
        "database_within_the_environments_longer_limit",
    ],
)
def test_the_deploys_part_is_worked_out_from_the_cited_files_at_the_deploy(
    car: CAR, expected: list[tuple[str, bool, list[str], int]]
) -> None:
    _check(car)
    part = findings_of(car)
    assert _entries(part) == expected
    assert _problems(car, part) == []


def test_a_reader_gives_the_checks_each_cited_file_the_stage_kept_by_its_digest() -> None:
    car = scanned_deploy()
    kept = {digest(data): data for data, _ in FILES.values()}
    assert image_scan_files(car, kept) == {
        "reports": {digest(GRYPE): GRYPE, digest(TRIVY): TRIVY},
        "platform_manifests": {PLATFORM: MANIFEST},
        "package_counts": {digest(COUNTS): COUNTS},
    }
    assert image_scan_files(car, {}) == {"reports": {}, "platform_manifests": {}, "package_counts": {}}


def test_a_tracked_pre_deploy_stage_whose_build_cites_scans_takes_its_reference_time_from_the_server() -> None:
    car = scanned_deploy()
    stage = car.stages[Stage.PRE_DEPLOY]
    clock = stage.reference_time.model_copy(update={"source": "runner_clock"})
    stages = {**car.stages, Stage.PRE_DEPLOY: stage.model_copy(update={"reference_time": clock})}
    with pytest.raises(ValueError, match="In a tracked run, a pre_deploy stage that holds vulnerability scans takes"):
        _check(car.model_copy(update={"stages": stages}))
