"""The ``external_image_scan`` activity of the ``image_release`` change type: its declaration, its record body, the
scan rules it shares with an image build, and the sample records of a local and a tracked scan."""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest
from pydantic import ValidationError

from iltero_schemas.assertions import (
    BUILD_COMMIT_MATCHES_VERIFIED_COMMIT_ID,
    SIGNED_PROVENANCE_MATCHES_RUN_ID,
)
from iltero_schemas.change_types import (
    ACTIVITIES,
    EXTERNAL_IMAGE_SCAN,
    IMAGE_BUILD,
    ExternalImageScan,
    ImageBuild,
)
from iltero_schemas.change_types.image.scan_body import ScannedImage
from iltero_schemas.models.common.assertion import Stage, TargetKind
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.checked_content import CheckedImage
from iltero_schemas.models.common.context import AssuranceContext
from iltero_schemas.models.common.verification import PropertyResult
from iltero_schemas.profiles import PROFILES, profile_for, reads_server_held_parts, roots_for
from iltero_schemas.vectors import kept_files_of
from iltero_schemas.vectors.reader_files import reader_kept_files
from iltero_schemas.verifier.record_results import record_results
from tests.conftest import VECTORS

LOCAL = "local_run_external_scan"
TRACKED = "tracked_run_external_scan"
# The two vulnerability starters the sample records evaluate.
STARTERS = {
    "ILT.IMAGE.ARTIFACT.VULNERABILITIES.EVERY_PLATFORM_IMAGE_SCANNED",
    "ILT.IMAGE.ARTIFACT.VULNERABILITIES.NO_CRITICAL_OR_HIGH",
}


def _record(name: str) -> dict[str, Any]:
    document: dict[str, Any] = json.loads((VECTORS / "records" / "image" / f"{name}.json").read_text(encoding="utf-8"))
    return document


def test_a_scan_is_a_scan_run_checked_at_its_plan_stage_only() -> None:
    assert EXTERNAL_IMAGE_SCAN.name == "external_image_scan"
    assert EXTERNAL_IMAGE_SCAN.change_type == "image_release"
    assert EXTERNAL_IMAGE_SCAN.run_type == "scan"
    assert EXTERNAL_IMAGE_SCAN.stages == (Stage.PLAN,)
    assert (
        EXTERNAL_IMAGE_SCAN.project_may_leave_out == EXTERNAL_IMAGE_SCAN.environment_policy_may_leave_out == frozenset()
    )
    assert dict(EXTERNAL_IMAGE_SCAN.server_reference_times) == {Stage.PLAN: "token_issued_at"}


def test_a_scan_evaluates_no_check_of_its_own_and_none_ties_its_evaluations_to_what_was_carried_out() -> None:
    assert EXTERNAL_IMAGE_SCAN.carried_out_matches_checked is None
    assert dict(EXTERNAL_IMAGE_SCAN.always_evaluated) == {}
    assert EXTERNAL_IMAGE_SCAN.enforced_in_advisory_mode == frozenset()


def test_a_scan_keeps_what_a_build_keeps_of_its_scans() -> None:
    for name in ("scanner_tools", "scanner_runs", "stages_that_keep_scanner_reports", "documents_a_stage_may_send"):
        assert getattr(EXTERNAL_IMAGE_SCAN, name) == getattr(IMAGE_BUILD, name)
    assert EXTERNAL_IMAGE_SCAN.vulnerability_database_settings == IMAGE_BUILD.vulnerability_database_settings
    assert dict(EXTERNAL_IMAGE_SCAN.required_documents) == {Stage.PLAN: ("record",)}


@pytest.mark.parametrize("name", [LOCAL, TRACKED])
def test_a_sample_scan_record_is_a_record_of_the_scan_activity_that_checks_the_image_it_scanned(name: str) -> None:
    car = CAR.model_validate(_record(name))
    assert isinstance(car.change, ExternalImageScan)
    assert ACTIVITIES[car.change.activity] is EXTERNAL_IMAGE_SCAN
    assert EXTERNAL_IMAGE_SCAN.checked_content(car) == CheckedImage(
        kind="container_image", repository=car.change.image.repository, digest=car.change.image.digest
    )
    assert {event.assertion.id for event in car.events_if_listed} == STARTERS
    assert car.subject.environment is None


def test_a_scan_names_no_tag_no_build_commit_no_attestation_and_no_test_report() -> None:
    document = _record(LOCAL)
    for field, value in (("build_commit", None), ("attestation", None), ("reports", [])):
        with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
            CAR.model_validate({**document, "change": {**document["change"], field: value}})
    tagged = copy.deepcopy(document)
    tagged["change"]["image"]["tag_resolution"] = None
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        CAR.model_validate(tagged)


def test_a_scan_always_names_its_vulnerability_scans() -> None:
    document = _record(LOCAL)
    document["change"]["vulnerability_scans"] = None
    with pytest.raises(ValidationError, match="VulnerabilityScans"):
        CAR.model_validate(document)


@pytest.mark.parametrize("name", [LOCAL, TRACKED])
def test_the_scan_rules_of_a_build_hold_a_scan_record_as_they_hold_a_build_of_the_same_scans(name: str) -> None:
    car = CAR.model_validate(_record(name))
    assert isinstance(car.change, ExternalImageScan)
    body: ScannedImage = car.change
    build_body = ImageBuild.model_validate(
        {
            "activity": "image_build",
            "image": {**car.change.image.model_dump(mode="json"), "tag_resolution": None},
            "platform_digests": body.platform_digests,
            "index_evidence_ref": body.index_evidence_ref,
            "reports": [],
            "build_commit": None,
            "attestation": None,
            "vulnerability_scans": car.change.vulnerability_scans.model_dump(mode="json", by_alias=True),
        }
    )
    files = reader_kept_files(_record(name), dict(kept_files_of(f"image/{name}")))
    assert EXTERNAL_IMAGE_SCAN.kept_scanner_report_problems(car, files) == []
    assert IMAGE_BUILD.recorded_scanner_runs(car.model_copy(update={"change": build_body})) == (
        EXTERNAL_IMAGE_SCAN.recorded_scanner_runs(car)
    )
    scan_settings = EXTERNAL_IMAGE_SCAN.stated_scan_settings(car, Stage.PLAN)
    assert scan_settings == IMAGE_BUILD.stated_scan_settings(car.model_copy(update={"change": build_body}), Stage.PLAN)


def test_a_scan_of_an_index_keeps_its_raw_index_and_a_scan_of_one_manifest_none() -> None:
    local, tracked = (CAR.model_validate(_record(name)) for name in (LOCAL, TRACKED))
    assert isinstance(local.change, ExternalImageScan) and isinstance(tracked.change, ExternalImageScan)
    assert local.change.platform_digests and local.change.index_evidence_ref == "plan/image-index.json"
    assert tracked.change.platform_digests == [] and tracked.change.index_evidence_ref is None
    assert dict(EXTERNAL_IMAGE_SCAN.named_documents(local)[Stage.PLAN]) == {"image_index": ("plan/image-index.json",)}
    assert "image_index" not in EXTERNAL_IMAGE_SCAN.named_documents(tracked)[Stage.PLAN]
    assert {"image_scanner_report", "platform_manifest", "package_counts"} <= set(
        EXTERNAL_IMAGE_SCAN.named_documents(tracked)[Stage.PLAN]
    )


def test_a_sample_scan_record_evaluates_neither_check_that_ties_a_build_to_its_source_and_run() -> None:
    document = _record(LOCAL)
    for assertion_id in (BUILD_COMMIT_MATCHES_VERIFIED_COMMIT_ID, SIGNED_PROVENANCE_MATCHES_RUN_ID):
        assert assertion_id not in {event["assertion"]["id"] for event in document["events"]}


def test_an_input_of_a_scan_carries_what_a_builds_does_but_the_parts_only_a_build_has() -> None:
    scan = profile_for("external_image_scan", Stage.PLAN, TargetKind.ARTIFACT)
    build = profile_for("image_build", Stage.PLAN, TargetKind.ARTIFACT)
    assert scan.roots == build.roots
    assert scan.never_carried == {"tests", "attestation_outcome"} and not build.never_carried
    assert scan.carried == build.carried - scan.never_carried
    assert build.required - scan.required == {"tests", "attestation_outcome"}
    assert reads_server_held_parts("external_image_scan", Stage.PLAN)
    assert roots_for("image_release", Stage.PLAN, TargetKind.ARTIFACT) == build.roots
    assert ("external_image_scan", Stage.PLAN, TargetKind.ARTIFACT) in PROFILES


@pytest.mark.parametrize("name", [LOCAL, TRACKED])
def test_a_verifier_shows_the_binding_check_of_a_scan_as_not_applicable_and_never_as_passed(name: str) -> None:
    car = CAR.model_validate(_record(name))
    files = reader_kept_files(_record(name), dict(kept_files_of(f"image/{name}")))
    results = record_results(car, files, finished=True)
    assert results["plan_apply_match"] == PropertyResult(state="not_assessed", reason="not_in_activity", detail=None)
    assert [key for key, result in results.items() if result.state == "verified"] == []


def _sample_input() -> dict[str, Any]:
    document = _record(LOCAL)
    event = document["events"][0]
    path = next(
        ref["path"] for ref in document["evidence_refs"] if ref["digest"] == event["provenance"]["input_digest"]
    )
    context: dict[str, Any] = json.loads(kept_files_of(f"image/{LOCAL}")[path])
    return context


def test_an_input_of_a_scan_names_no_environment() -> None:
    context = _sample_input()
    assert context["evaluation"]["activity"] == "external_image_scan"
    assert context["tests"] is None and context["attestation_outcome"] is None
    assert context["artifact"]["build_commit"] == {"__unknown": True, "reason": "not_reported_by_tool"}
    assert context["organization_scope"]["environment"] is None


@pytest.mark.parametrize(
    ("field", "message"),
    [
        ("tests", "a scan's input holds no test reports"),
        ("attestation_outcome", "a scan's input holds no attestation outcome"),
    ],
)
def test_an_input_of_a_scan_that_holds_a_part_only_a_build_has_is_refused(field: str, message: str) -> None:
    context = _sample_input()
    context[field] = json.loads((VECTORS / "contexts" / "image" / "plan_artifact.json").read_text(encoding="utf-8"))[
        field
    ]
    with pytest.raises(ValidationError, match=message):
        AssuranceContext.model_validate(context)


def test_an_input_of_a_scan_that_names_a_build_commit_is_refused() -> None:
    context = _sample_input()
    context["artifact"]["build_commit"] = "c84e7a1000000000000000000000000000000000"
    with pytest.raises(ValidationError, match="a scan's input holds no build commit"):
        AssuranceContext.model_validate(context)


def test_an_input_of_a_scan_that_names_an_environment_is_refused() -> None:
    context = _sample_input()
    context["organization_scope"]["environment"] = {
        "name": "production",
        "production": {"__unknown": True, "reason": "not_supplied_by_the_server"},
        "allowed_pipeline_definitions": {"__unknown": True, "reason": "not_supplied_by_the_server"},
    }
    with pytest.raises(ValidationError, match="a scan's input names no environment"):
        AssuranceContext.model_validate(context)
