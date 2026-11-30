"""Which failed checks of an image deploy the exceptions the server served its pre-deploy stage cover, as a reader works
them out from the files the accepted build's scans cite.

The records are built in the tests from the captured kept reports of the ``wolfi_base`` image, with one of Grype's
findings rated high, until the CLI writes a deploy record whose accepted build cites scans.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.change_types.image.deploy import ImageDeploy
from iltero_schemas.change_types.image.excepted_findings import findings_failures_covered
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, EvidenceRef
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.models.common.provenance import check_provenance
from iltero_schemas.models.common.served_exception_problems import (
    SERVED_LEFT_OUT,
    SERVED_NOT_GIVEN,
    served_exception_problems,
)
from iltero_schemas.models.common.served_exceptions import ServedExceptions, ServedExceptionsUsed
from iltero_schemas.models.common.verdicts import excepted_failure_count, stage_scanner_requirements
from iltero_schemas.models.image.scanner_reports.common import in_order
from iltero_schemas.models.image.vulnerability_exceptions import (
    NO_CRITICAL_OR_HIGH_AT_DEPLOY_ID,
    ExceptedFindingsFailure,
)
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
    exception["scope"]["repository"]["repository_id"] = repository_id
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
    for event in car.events:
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
    events = [event for event in car.events if event.evaluation.stage is Stage.PRE_DEPLOY]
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


def test_an_exception_for_the_builds_of_another_repository_covers_nothing() -> None:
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
        for event in car.events
    ]
    with pytest.raises(ValueError, match="each failed check of findings a served exception covers is a failed result"):
        check_provenance(car.model_copy(update={"events": events}))
