"""An image whose build Iltero did not record, which an environment accepted by its repository and digest
(``AcceptedExternalImage``), the scan run it names (``ExternalImageScanRun``), the count and digest of the scan runs of
the digest (``ScanRunsOfTheImage``), and the parts that carry it: an image deploy's input, its record and its change
type."""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest
from pydantic import ValidationError

from iltero_schemas.canonical import digest_of
from iltero_schemas.change_types.image.deploy import (
    IMAGE_DEPLOY,
    ImageDeploy,
    platform_digests_of,
    running_image_status,
)
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.image.deploy import ImageChange
from iltero_schemas.models.image.external_images import AcceptedExternalImage, scan_run_ids_digest
from tests.conftest import VECTORS

MARKER = {"__unknown": True, "reason": "not_supplied_by_the_server"}
OTHER_USER = {"provider": "iltero_user_id", "id": "8f3b2c74-5e6d-5081-8c9d-1e2f3a4b5c6d"}


def _record(name: str) -> dict[str, Any]:
    record: dict[str, Any] = json.loads((VECTORS / "records" / "image" / f"{name}.json").read_text(encoding="utf-8"))
    return record


ACCEPTANCE = _record("tracked_run_deploy_accepted_by_its_digest")["change"]["accepted_external_image"]
SCANNED_ACCEPTANCE = _record("tracked_run_deploy_accepted_by_its_digest_with_a_scan")["change"][
    "accepted_external_image"
]
BUILD = _record("tracked_run_deploy_rolled_out")["change"]["build"]
OTHER = "sha256:" + "8" * 64


def _accepted(**changes: Any) -> dict[str, Any]:
    return {**copy.deepcopy(ACCEPTANCE), **changes}


def _scanned_acceptance(**changes: Any) -> dict[str, Any]:
    return {**copy.deepcopy(SCANNED_ACCEPTANCE), **changes}


def _scan(**changes: Any) -> dict[str, Any]:
    return {**copy.deepcopy(SCANNED_ACCEPTANCE["scan"]), **changes}


def _refused_document(document: dict[str, Any], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        AcceptedExternalImage.model_validate(document)


def _refused(changes: dict[str, Any], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        AcceptedExternalImage.model_validate(_accepted(**changes))


def test_an_accepted_external_image_names_its_image_two_users_and_the_times_it_holds_between() -> None:
    accepted = AcceptedExternalImage.model_validate(ACCEPTANCE)
    assert accepted.requested_by.id != accepted.approved_by.id
    assert accepted.approver_and_run_starter == "different_users"


def test_an_external_image_is_accepted_by_someone_other_than_who_asked_for_it() -> None:
    _refused(
        {"approved_by": ACCEPTANCE["requested_by"]}, "accepted by an Iltero user other than the one who asked for it"
    )


def test_an_accepted_external_image_expires_after_it_is_approved() -> None:
    message = "expires after it is approved"
    _refused({"expires_at": ACCEPTANCE["approved_at"]}, message)
    _refused({"expires_at": "2026-09-30T09:00:00Z"}, message)


def test_an_accepted_external_image_holds_at_most_as_long_as_an_exception_does() -> None:
    AcceptedExternalImage.model_validate(
        _accepted(approved_at="2026-10-01T09:00:00Z", expires_at="2027-10-01T09:00:00Z")
    )
    _refused({"expires_at": "2027-10-01T09:00:00.000000001Z"}, "holds at most 365 days from its approval")
    _refused({"expires_at": "2027-10-02T09:00:00Z"}, "holds at most 365 days from its approval")


def test_an_accepted_external_images_platform_digests_are_distinct_in_order_and_never_the_index() -> None:
    first, second = ACCEPTANCE["platform_digests"]
    AcceptedExternalImage.model_validate(_accepted(platform_digests=[], platforms=[]))
    _refused({"platform_digests": [second, first]}, "named once each, in order")
    _refused({"platform_digests": [first, first]}, "named once each, in order")
    _refused({"platform_digests": [ACCEPTANCE["digest"]]}, "never the index digest itself")


def test_an_accepted_external_image_is_read_strictly() -> None:
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        AcceptedExternalImage.model_validate({**ACCEPTANCE, "approved_for": "production"})
    with pytest.raises(ValidationError, match="Field required"):
        AcceptedExternalImage.model_validate({k: v for k, v in ACCEPTANCE.items() if k != "reason"})


def _change(**changes: Any) -> dict[str, Any]:
    """The change of an image deploy's input the server opened, naming an external image unless ``changes`` say not."""
    image = {"repository": ACCEPTANCE["repository"], "digest": ACCEPTANCE["digest"]}
    return {
        "digest": "sha256:" + "4" * 64,
        "image": image,
        "build": None,
        "accepted_external_image": ACCEPTANCE,
        "platform_digests": ACCEPTANCE["platform_digests"],
    } | changes


def test_an_evaluation_input_names_an_accepted_external_image_in_place_of_a_build() -> None:
    change = ImageChange.model_validate(_change())
    assert change.build is None and isinstance(change.accepted_external_image, AcceptedExternalImage)


def test_an_evaluation_input_never_names_an_accepted_build_and_an_accepted_external_image() -> None:
    message = "accepted build or an accepted external image, never both"
    with pytest.raises(ValidationError, match=message):
        ImageChange.model_validate(_change(build=BUILD, platform_digests=BUILD["platform_digests"]))


@pytest.mark.parametrize(
    "changes",
    [{"repository": "ghcr.io/acme/other"}, {"digest": "sha256:" + "8" * 64}],
    ids=["another repository", "another digest"],
)
def test_the_accepted_external_image_of_an_evaluation_input_is_of_the_deployed_image(changes: dict[str, Any]) -> None:
    with pytest.raises(ValidationError, match="names the repository and digest of the deployed image"):
        ImageChange.model_validate(_change(accepted_external_image=_accepted(**changes)))


def test_an_evaluation_inputs_build_and_accepted_external_image_hold_the_unknown_marker_together() -> None:
    ImageChange.model_validate(_change(build=MARKER, accepted_external_image=MARKER, platform_digests=MARKER))
    for changes in ({"build": MARKER}, {"accepted_external_image": MARKER}):
        with pytest.raises(ValidationError, match="hold the unknown marker together"):
            ImageChange.model_validate(_change(**changes))


def test_an_evaluation_inputs_platform_digests_are_those_of_what_the_server_accepted() -> None:
    message = "change.platform_digests are those of the accepted build or of the accepted external image"
    ImageChange.model_validate(_change(accepted_external_image=None, platform_digests=None))
    build: dict[str, Any] = {"build": BUILD, "accepted_external_image": None}
    ImageChange.model_validate(_change(**build, platform_digests=BUILD["platform_digests"]))
    wrong: tuple[dict[str, Any], ...] = (
        {"platform_digests": []},
        {"platform_digests": None},
        {"platform_digests": MARKER},
        {**build, "platform_digests": None},
        {"accepted_external_image": None},
    )
    for changes in wrong:
        with pytest.raises(ValidationError, match=message):
            ImageChange.model_validate(_change(**changes))


def test_an_image_deploys_record_names_one_accepted_external_image_of_its_image() -> None:
    record = _record("tracked_run_deploy_accepted_by_its_digest")
    deploy = ImageDeploy.model_validate(record["change"])
    assert deploy.build is None and deploy.vulnerability_scan_settings is not None
    assert platform_digests_of(deploy) == ACCEPTANCE["platform_digests"]


def test_an_image_deploys_record_never_names_an_accepted_build_and_an_accepted_external_image() -> None:
    change = {**_record("tracked_run_deploy_accepted_by_its_digest")["change"], "build": BUILD}
    with pytest.raises(ValidationError, match="accepted build or an accepted external image, never both"):
        ImageDeploy.model_validate(change)


def test_an_image_deploys_record_names_the_accepted_external_image_of_the_deployed_image() -> None:
    change = _record("tracked_run_deploy_accepted_by_its_digest")["change"]
    change["accepted_external_image"]["digest"] = "sha256:" + "8" * 64
    with pytest.raises(ValidationError, match="names the repository and digest of the deployed image"):
        ImageDeploy.model_validate(change)


def test_a_deploy_of_an_accepted_external_image_names_the_vulnerability_scan_settings_of_its_environment() -> None:
    record = _record("tracked_run_deploy_accepted_by_its_digest")
    record["change"]["vulnerability_scan_settings"] = None
    with pytest.raises(ValidationError, match="exactly when the server opened its run and accepted a build or an"):
        CAR.model_validate(record)


def test_a_run_the_tool_opened_names_no_accepted_external_image() -> None:
    record = _record("local_run_deploy_rolled_out")
    image = record["change"]["image"]
    record["change"]["accepted_external_image"] = _accepted(repository=image["repository"], digest=image["digest"])
    with pytest.raises(ValidationError, match="names no build and no accepted external image"):
        CAR.model_validate(record)


def test_the_platform_images_a_workload_may_run_are_those_of_the_accepted_build_or_external_image() -> None:
    deploy = ImageDeploy.model_validate(_record("tracked_run_deploy_accepted_by_its_digest")["change"])
    drift = CAR.model_validate(_record("tracked_run_deploy_accepted_by_its_digest")).change
    assert isinstance(drift, ImageDeploy) and drift.drift_check is not None
    digest = drift.image.digest
    assert running_image_status(digest, platform_digests_of(deploy), drift.drift_check) == "pass"
    assert running_image_status(digest, ACCEPTANCE["platform_digests"], drift.drift_check) == "pass"
    unlisted = ["sha256:" + "c" * 64]
    assert running_image_status("sha256:" + "d" * 64, unlisted, drift.drift_check) == "fail"


def test_a_deploy_of_an_external_image_evaluates_both_checks_of_how_the_environment_accepted_the_image() -> None:
    always = IMAGE_DEPLOY.always_evaluated
    pre_deploy = next(checks for stage, checks in always.items() if stage.value == "pre_deploy")
    assert {
        "ILT.IMAGE.CHANGE.BUILD.BUILD_ACCEPTED_FOR_ENVIRONMENT",
        "ILT.IMAGE.CHANGE.BUILD.EXTERNAL_IMAGE_ACCEPTED_FOR_ENVIRONMENT",
    } == pre_deploy


@pytest.mark.parametrize(
    ("name", "build_check", "external_check"),
    [
        ("tracked_run_deploy_accepted_by_its_digest", "not_applicable", "pass"),
        ("tracked_run_deploy_rolled_out", "pass", "not_applicable"),
    ],
    ids=["an external image", "a build"],
)
def test_one_of_the_two_checks_of_how_the_environment_accepted_the_image_applies(
    name: str, build_check: str, external_check: str
) -> None:
    car = CAR.model_validate(_record(name))
    expected = IMAGE_DEPLOY.expected_statuses(car)
    assert (
        expected["ILT.IMAGE.CHANGE.BUILD.BUILD_ACCEPTED_FOR_ENVIRONMENT"],
        expected["ILT.IMAGE.CHANGE.BUILD.EXTERNAL_IMAGE_ACCEPTED_FOR_ENVIRONMENT"],
    ) == (build_check, external_check)


def test_the_check_of_an_external_image_is_never_waived_or_decided_by_a_scanner() -> None:
    from iltero_schemas.assertions import BUILT_IN_IDS, NOT_DECIDED_BY_SCANNERS

    assert "ILT.IMAGE.CHANGE.BUILD.EXTERNAL_IMAGE_ACCEPTED_FOR_ENVIRONMENT" in BUILT_IN_IDS
    assert "ILT.IMAGE.CHANGE.BUILD.EXTERNAL_IMAGE_ACCEPTED_FOR_ENVIRONMENT" in NOT_DECIDED_BY_SCANNERS


def test_an_accepted_external_image_names_the_platform_of_each_platform_digest_in_the_same_order() -> None:
    first, second = ACCEPTANCE["platform_digests"]
    accepted = AcceptedExternalImage.model_validate(ACCEPTANCE)
    assert [entry.digest for entry in accepted.platforms] == [first, second]
    message = "platforms name the platform of each of platform_digests, once each, in the same order"
    for platforms in ([], accepted.model_dump()["platforms"][::-1], [{"digest": first, "platform": None}]):
        _refused({"platforms": platforms}, message)
    _refused({"platforms": [{"digest": first, "platform": "linux/amd64\n"}, ACCEPTANCE["platforms"][1]]}, "control")
    _refused({"platforms": [{"digest": first, "platform": "x" * 129}, ACCEPTANCE["platforms"][1]]}, "at most 128")


def test_an_acceptance_names_the_scan_run_the_server_chose_with_who_ran_it_and_when() -> None:
    accepted = AcceptedExternalImage.model_validate(SCANNED_ACCEPTANCE)
    assert accepted.scan is not None
    assert accepted.scan.verified_source.repository == "acme/app"
    assert accepted.scan.verified_source.pipeline_definition.path == ".github/workflows/build.yml"
    assert accepted.scan.scanned_at == "2026-11-26T00:18:00Z"
    assert accepted.scan_runs.count == 1


def test_the_ids_of_the_scan_runs_of_an_image_are_one_digest_that_does_not_depend_on_their_order() -> None:
    first, second = "11111111-1111-4111-8111-1111111111ab", "22222222-2222-4222-8222-2222222222ab"
    assert scan_run_ids_digest([second, first]) == scan_run_ids_digest([first, second]) == digest_of([first, second])
    assert scan_run_ids_digest([first]) != scan_run_ids_digest([first, second])
    assert SCANNED_ACCEPTANCE["scan_runs"]["run_ids_digest"] == scan_run_ids_digest(
        [SCANNED_ACCEPTANCE["scan"]["run_id"]]
    )


def test_an_acceptance_that_names_no_scan_run_counts_none_and_names_the_digest_of_the_empty_list() -> None:
    accepted = AcceptedExternalImage.model_validate(ACCEPTANCE)
    assert (accepted.scan_runs.count, accepted.scan) == (0, None)
    assert accepted.scan_runs.run_ids_digest == scan_run_ids_digest([])
    _refused_document(
        {**ACCEPTANCE, "scan_runs": {"count": 0, "run_ids_digest": OTHER}},
        "no scan run of the image holds the digest of the empty list of ids",
    )


def test_an_acceptance_counting_scan_runs_may_cite_none_of_them() -> None:
    accepted = AcceptedExternalImage.model_validate(_scanned_acceptance(scan=None))
    assert (accepted.scan_runs.count, accepted.scan) == (1, None)


def test_an_acceptance_names_a_scan_run_only_when_the_organization_ran_one() -> None:
    _refused_document(
        _scanned_acceptance(scan_runs={"count": 0, "run_ids_digest": scan_run_ids_digest([])}),
        "an accepted external image names a scan run only when the organization ran one",
    )


@pytest.mark.parametrize("field", ["repository", "digest"])
def test_the_scan_run_is_of_the_repository_and_digest_the_acceptance_names(field: str) -> None:
    other = "ghcr.io/acme/other" if field == "repository" else OTHER
    _refused_document(
        _scanned_acceptance(scan=_scan(**{field: other})),
        "the scan run an accepted external image names is of its repository and digest",
    )


def test_the_scan_run_names_each_platform_image_of_the_acceptance_once_in_order() -> None:
    first, second = "sha256:" + "a" * 64, "sha256:" + "b" * 64
    platforms = [{"digest": first, "platform": "linux/amd64"}, {"digest": second, "platform": "linux/arm64"}]
    message = "vulnerability_scans names each platform image once, sorted by digest"
    _refused_document(_scanned_acceptance(platform_digests=[first, second], platforms=platforms), message)
    _refused_document(_scanned_acceptance(scan=_scan(vulnerability_scans=[])), "at least 1 item")


def test_a_scan_run_the_pipeline_ran_without_the_iltero_cli_is_refused() -> None:
    scans = copy.deepcopy(SCANNED_ACCEPTANCE["scan"]["vulnerability_scans"])
    details = scans[0]["scans"][0]["run_details"]
    details.update(
        ran_by="pipeline", scanner_digest=None, scanner_platform=None, outbound_network=None, configuration_digest=None
    )
    _refused_document(
        _scanned_acceptance(scan=_scan(vulnerability_scans=scans)), "a cited scan is one the Iltero CLI ran"
    )


def test_an_acceptance_is_read_strictly_with_its_scan() -> None:
    _refused_document(
        {**SCANNED_ACCEPTANCE, "scan": {**SCANNED_ACCEPTANCE["scan"], "ran_by": "iltero_cli"}},
        "Extra inputs are not permitted",
    )
    _refused_document({k: v for k, v in SCANNED_ACCEPTANCE.items() if k != "scan"}, "Field required")


def test_a_scan_run_lists_no_allowed_pipeline_definitions_so_no_protected_tag_admits_its_job_definition() -> None:
    # The decision: the scan run of an image belongs to no environment, so the job definition is never admitted by a
    # protected tag and that field is null.
    source = copy.deepcopy(SCANNED_ACCEPTANCE["scan"]["verified_source"])
    assert source["job_definition_admitted_by_protected_tag"] is None
    source["job_definition"]["ref"] = "refs/tags/v1"
    source["job_definition_admitted_by_protected_tag"] = {
        "repository": source["job_definition"]["repository"],
        "path": source["job_definition"]["path"],
        "ref": "refs/heads/main",
        "commit": None,
    }
    _refused_document(_scanned_acceptance(scan=_scan(verified_source=source)), "names no allowed pipeline definition")


def test_scan_runs_of_the_image_are_never_the_digest_of_the_empty_list_of_ids() -> None:
    _refused_document(
        _scanned_acceptance(scan_runs={"count": 1, "run_ids_digest": scan_run_ids_digest([])}),
        "scan runs of the image are not the digest of the empty list of ids",
    )


def test_the_ids_of_two_or_more_scan_runs_are_digested_sorted() -> None:
    first, second, third = (f"{c * 8}-{c * 4}-4{c * 3}-8{c * 3}-{c * 12}" for c in "123")
    assert scan_run_ids_digest([third, first, second]) == digest_of([first, second, third])
    assert scan_run_ids_digest([third, first, second]) != digest_of([third, first, second])
