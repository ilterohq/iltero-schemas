"""Which failed checks of an image deploy the exceptions the server served its pre-deploy stage cover, as a reader works
them out from the files the accepted build's or scan run's scans cite.

The records of builds are built in the tests from the captured kept reports of the ``wolfi_base`` image, with one of
Grype's findings rated high. The records of accepted external images are the record vectors.
"""

from __future__ import annotations

import dataclasses
import json
from typing import Any

import pytest

from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.change_types.image.deploy import ImageDeploy
from iltero_schemas.change_types.image.excepted_findings import findings_failures_covered
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.git import GitRepository
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.models.common.provenance import check_provenance
from iltero_schemas.models.common.record_files import EvidenceRef
from iltero_schemas.models.common.served_exception_problems import (
    SERVED_LEFT_OUT,
    SERVED_NOT_GIVEN,
    served_exception_problems,
)
from iltero_schemas.models.common.served_exceptions import ServedExceptions, ServedExceptionsUsed
from iltero_schemas.models.common.verdicts import excepted_failure_count, stage_scanner_requirements
from iltero_schemas.models.image.external_images import AcceptedExternalImage
from iltero_schemas.models.image.images_an_exception_covers import (
    BuildsOfASourceRepository,
    ExternalImagesOfAnImageRepository,
)
from iltero_schemas.models.image.scanner_reports.common import in_order
from iltero_schemas.models.image.vulnerability_exceptions import (
    NO_CRITICAL_OR_HIGH_AT_DEPLOY_ID,
    ExceptedFindingsFailure,
)
from iltero_schemas.vectors.vector_run_statement_cases import case_kept_files, case_record
from tests.conftest import VECTORS
from tests.image.cited_scan_records import GRYPE, PLATFORM, TRIVY, cited, deploy_files, scanned_deploy, scans_of
from tests.image.vulnerability_scan_records import entry

# The Grype finding rated high, and the kept report that rates it so.
HIGH = "CVE-2026-115819"
_REPORT = json.loads(GRYPE)
for _kept in _REPORT["findings"]:
    if _kept["vulnerability_id"] == HIGH:
        _kept["tool_severity"] = "High"
_REPORT["findings"] = in_order(_REPORT["findings"], "grype")
GRYPE_HIGH = canonical_bytes(_REPORT)
GLIBC = "pkg:apk/wolfi/glibc-2.44"
COPY_PATH = "units/root/pre_deploy/served-exceptions.json"


def _served(repository_id: str = "7001", vulnerability_id: str = HIGH) -> bytes:
    document = json.loads((VECTORS / "served_exceptions" / "pre_deploy.json").read_text(encoding="utf-8"))
    exception = document["spec"]["exceptions"][0]
    exception["scope"]["images"]["source_repository"]["repository_id"] = repository_id
    exception["scope"]["excepted_findings"] = [
        {"vulnerability_id": vulnerability_id, "package_url": GLIBC, "installed_version": "2.44-r26"}
    ]
    document["spec"]["exceptions"] = [exception]
    return canonical_bytes(document)


def _deploy(served: bytes, excepted: list[dict[str, Any]], *, unscanned: bool = False) -> CAR:
    """The scanned deploy whose Grype report rates one finding high, whose check of critical or high findings failed,
    and whose pre-deploy stage applied ``served``, naming ``excepted``."""
    scans = scans_of(unscanned=unscanned)
    for scan in scans[-1]["scans"]:
        if scan["tool"] == "grype":
            scan["report"] = cited(GRYPE_HIGH)
    car = scanned_deploy(scans)
    refs = [
        *car.evidence_refs,
        EvidenceRef.model_validate(
            {
                **entry("pre_deploy/scans/grype-high.json", GRYPE_HIGH),
                "path": "units/root/pre_deploy/scans/grype-high.json",
            }
        ),
    ]
    events = []
    for event in car.events_if_listed:
        if event.evaluation.stage is Stage.PRE_DEPLOY and event.assertion.id == NO_CRITICAL_OR_HIGH_AT_DEPLOY_ID:
            evaluation = event.evaluation.model_copy(update={"status": "fail", "status_reason": None})
            event = event.model_copy(update={"evaluation": evaluation})
        events.append(event)
    used = ServedExceptionsUsed.model_validate(
        {"digest": digest(served), "copy_path": COPY_PATH, "excepted_failures": excepted}
    )
    stage = car.stages[Stage.PRE_DEPLOY].model_copy(update={"served_exceptions": used})
    return car.model_copy(
        update={"evidence_refs": refs, "events": events, "stages": {**car.stages, Stage.PRE_DEPLOY: stage}}
    )


def _files(served: bytes) -> KeptFiles:
    return deploy_files(
        reports={digest(GRYPE_HIGH): GRYPE_HIGH, digest(TRIVY): TRIVY}, served_exceptions={digest(served): served}
    )


def _failure(exception_id: str = "exc_0101") -> dict[str, Any]:
    assertion = ServedExceptions.model_validate_json(_served()).spec.exceptions[0].scope.assertion
    key = {
        "vulnerability_id": HIGH,
        "package_url": GLIBC,
        "package_name": "glibc-2.44",
        "installed_version": "2.44-r26",
        "location": None,
    }
    return {
        "kind": "vulnerability_findings",
        "assertion": assertion.model_dump(mode="json"),
        "engine": "opa",
        "excepted_findings": [{"platform_digest": PLATFORM, "finding": key, "exception_id": exception_id}],
    }


def test_a_failed_check_whose_every_critical_or_high_finding_an_exception_covers_is_named_as_excepted() -> None:
    served = _served()
    car = _deploy(served, [_failure()])
    exceptions = ServedExceptions.model_validate_json(served).spec.exceptions
    assert isinstance(car.change, ImageDeploy)
    covered = findings_failures_covered(car, car.change, Stage.PRE_DEPLOY, exceptions, _files(served))
    assert covered == [ExceptedFindingsFailure.model_validate(_failure())]
    assert served_exception_problems(car, _files(served)) == []


def test_a_stage_whose_every_failure_is_excepted_counts_its_failed_check_as_excepted() -> None:
    car = _deploy(_served(), [_failure()])
    record = car.stages[Stage.PRE_DEPLOY]
    events = [event for event in car.events_if_listed if event.evaluation.stage is Stage.PRE_DEPLOY]
    assert record.served_exceptions is not None
    excepted = record.served_exceptions.excepted_failures
    requirements = stage_scanner_requirements(record)
    assert excepted_failure_count(events, excepted, scanner_requirements=requirements) == 1


def test_a_failed_check_the_kept_exceptions_cover_left_out_is_listed() -> None:
    served = _served()
    assert served_exception_problems(_deploy(served, []), _files(served)) == [
        ("stages.pre_deploy.served_exceptions.excepted_failures", SERVED_LEFT_OUT)
    ]


def test_a_failed_check_named_with_another_exception_is_listed() -> None:
    served = _served()
    assert served_exception_problems(_deploy(served, [_failure("exc_9999")]), _files(served)) == [
        ("stages.pre_deploy.served_exceptions.excepted_failures", SERVED_NOT_GIVEN)
    ]


def test_a_failed_check_beside_a_platform_image_no_scan_read_is_never_covered() -> None:
    served = _served()
    assert served_exception_problems(_deploy(served, [_failure()], unscanned=True), _files(served)) == [
        ("stages.pre_deploy.served_exceptions.excepted_failures", SERVED_NOT_GIVEN)
    ]
    assert served_exception_problems(_deploy(served, [], unscanned=True), _files(served)) == []


def test_an_exception_for_the_builds_of_another_source_repository_covers_nothing() -> None:
    served = _served(repository_id="7002")
    assert served_exception_problems(_deploy(served, []), _files(served)) == []


def test_an_exception_for_another_finding_covers_nothing() -> None:
    served = _served(vulnerability_id="CVE-2026-121758")
    assert served_exception_problems(_deploy(served, []), _files(served)) == []


def test_an_excepted_failure_about_findings_names_a_failed_check_of_the_stage() -> None:
    car = _deploy(_served(), [_failure()])
    check_provenance(car)
    events = [
        event.model_copy(update={"evaluation": event.evaluation.model_copy(update={"status": "unknown"})})
        if event.assertion.id == NO_CRITICAL_OR_HIGH_AT_DEPLOY_ID
        else event
        for event in car.events_if_listed
    ]
    with pytest.raises(ValueError, match="each failed check of findings a served exception covers is a failed result"):
        check_provenance(car.model_copy(update={"events": events}))


ACCEPTED_WITH_A_SCAN = "image/tracked_run_deploy_accepted_by_its_digest_with_a_scan.json"
ACCEPTED_WITH_AN_EXCEPTED_FINDING = "image/tracked_run_deploy_accepted_by_its_digest_with_an_excepted_finding.json"
ACCEPTED_WITHOUT_A_SCAN = "image/tracked_run_deploy_accepted_by_its_digest.json"


def _external(name: str) -> tuple[CAR, ImageDeploy, KeptFiles]:
    record = case_record({"record": name})
    assert isinstance(record.change, ImageDeploy)
    return record, record.change, case_kept_files({"record": name})


def _served_copy(record: CAR, files: KeptFiles) -> list[Any]:
    used = record.stages[Stage.PRE_DEPLOY].served_exceptions
    assert used is not None
    data = files.served_exceptions[used.digest]
    return ServedExceptions.model_validate_json(data).spec.exceptions


def test_an_exception_that_covers_a_failed_check_of_a_build_covers_nothing_on_an_external_image() -> None:
    served = _served()
    exceptions = ServedExceptions.model_validate_json(served).spec.exceptions
    build = _deploy(served, [_failure()])
    assert isinstance(build.change, ImageDeploy)
    assert findings_failures_covered(build, build.change, Stage.PRE_DEPLOY, exceptions, _files(served)) != []
    external, deploy, kept = _external(ACCEPTED_WITH_A_SCAN)
    assert findings_failures_covered(external, deploy, Stage.PRE_DEPLOY, exceptions, kept) == []


def test_an_exception_for_external_images_covers_the_failed_check_of_a_deploy_of_that_image_repository() -> None:
    record, deploy, kept = _external(ACCEPTED_WITH_AN_EXCEPTED_FINDING)
    exceptions = _served_copy(record, kept)
    assert exceptions[0].scope.images.kind == "external_images"
    covered = findings_failures_covered(record, deploy, Stage.PRE_DEPLOY, exceptions, kept)
    assert [entry.exception_id for failure in covered for entry in failure.excepted_findings] == ["exc_0101"]
    assert served_exception_problems(record, kept) == []


def _with_scope(exceptions: list[Any], change: dict[str, Any]) -> list[Any]:
    """``exceptions`` with the first one's scope changed by ``change``."""
    scope = exceptions[0].scope.model_copy(update=change)
    return [exceptions[0].model_copy(update={"scope": scope})]


def test_an_exception_for_the_external_images_of_another_image_repository_covers_nothing() -> None:
    record, deploy, kept = _external(ACCEPTED_WITH_AN_EXCEPTED_FINDING)
    other = ExternalImagesOfAnImageRepository(kind="external_images", image_repository="127.0.0.1:5000/acme/other")
    exceptions = _with_scope(_served_copy(record, kept), {"images": other})
    assert findings_failures_covered(record, deploy, Stage.PRE_DEPLOY, exceptions, kept) == []


def test_an_exception_for_the_builds_of_a_source_repository_covers_nothing_on_an_external_image_it_would_name() -> None:
    record, deploy, kept = _external(ACCEPTED_WITH_AN_EXCEPTED_FINDING)
    builds = BuildsOfASourceRepository(
        kind="builds", source_repository=GitRepository(host="github", instance="github.com", repository_id="7001")
    )
    exceptions = _with_scope(_served_copy(record, kept), {"images": builds})
    assert findings_failures_covered(record, deploy, Stage.PRE_DEPLOY, exceptions, kept) == []


def test_an_acceptance_that_names_no_scan_run_has_nothing_covered_by_an_exception_for_its_image_repository() -> None:
    """The check of critical or high findings failed and an exception covers the accepted image's repository, so the
    only reason nothing is covered is that the acceptance names no scan run."""
    covered, _, kept_with_exception = _external(ACCEPTED_WITH_AN_EXCEPTED_FINDING)
    nginx = ExternalImagesOfAnImageRepository(kind="external_images", image_repository="docker.io/library/nginx")
    exceptions = _with_scope(_served_copy(covered, kept_with_exception), {"images": nginx})
    record, deploy, kept = _external(ACCEPTED_WITHOUT_A_SCAN)
    assert isinstance(deploy.accepted_external_image, AcceptedExternalImage)
    assert deploy.accepted_external_image.repository == "docker.io/library/nginx"
    assert deploy.accepted_external_image.scan is None
    failed = [
        event.model_copy(update={"evaluation": event.evaluation.model_copy(update={"status": "fail"})})
        if event.assertion.id == NO_CRITICAL_OR_HIGH_AT_DEPLOY_ID
        else event
        for event in record.events_if_listed
    ]
    record = record.model_copy(update={"events": failed})
    assert findings_failures_covered(record, deploy, Stage.PRE_DEPLOY, exceptions, kept) == []


def _naming_exceptions(record: CAR, kept: KeptFiles, change: dict[str, Any]) -> tuple[CAR, KeptFiles]:
    """``record`` and ``kept`` with the stage's kept served exceptions changed by ``change`` in the first exception's
    scope, and the record naming the changed copy."""
    stage = record.stages[Stage.PRE_DEPLOY]
    assert stage.served_exceptions is not None
    document = ServedExceptions.model_validate_json(kept.served_exceptions[stage.served_exceptions.digest])
    moved = _with_scope(document.spec.exceptions, change)
    changed = document.model_copy(update={"spec": document.spec.model_copy(update={"exceptions": moved})})
    data = canonical_bytes(changed.model_dump(mode="json", by_alias=True))
    used = stage.served_exceptions.model_copy(update={"digest": digest(data)})
    car = record.model_copy(
        update={"stages": {**record.stages, Stage.PRE_DEPLOY: stage.model_copy(update={"served_exceptions": used})}}
    )
    return car, dataclasses.replace(kept, served_exceptions={digest(data): data})


def test_an_excepted_failure_naming_an_exception_for_another_image_repository_is_listed() -> None:
    record, _, kept = _external(ACCEPTED_WITH_AN_EXCEPTED_FINDING)
    other = ExternalImagesOfAnImageRepository(kind="external_images", image_repository="127.0.0.1:5000/acme/other")
    car, files = _naming_exceptions(record, kept, {"images": other})
    assert served_exception_problems(car, files) == [
        ("stages.pre_deploy.served_exceptions.excepted_failures", SERVED_NOT_GIVEN)
    ]


def test_an_excepted_failure_claimed_by_an_exception_for_the_builds_of_a_source_repository_is_listed() -> None:
    record, _, kept = _external(ACCEPTED_WITH_AN_EXCEPTED_FINDING)
    builds = BuildsOfASourceRepository(
        kind="builds", source_repository=GitRepository(host="github", instance="github.com", repository_id="7001")
    )
    car, files = _naming_exceptions(record, kept, {"images": builds})
    assert served_exception_problems(car, files) == [
        ("stages.pre_deploy.served_exceptions.excepted_failures", SERVED_NOT_GIVEN)
    ]
