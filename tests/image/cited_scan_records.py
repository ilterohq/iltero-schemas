"""Image deploy records whose accepted build cites vulnerability scans, built in the tests from the captured kept
reports of the ``wolfi_base`` image (both scanners read it; Grype found four vulnerabilities), until the CLI writes such
records.

A record built here is read unchecked (``model_copy``), since no record written by the CLI cites such scans yet.
"""

from __future__ import annotations

import copy
import json
from typing import Any

from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.change_types import ImageDeploy
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.models.common.record_files import EvidenceRef
from iltero_schemas.models.image.package_counts import PackageCounts
from iltero_schemas.models.image.platform_manifest import PlatformManifest, platform_manifest_of
from iltero_schemas.models.image.scan_outcome import ToolScan
from iltero_schemas.models.image.scanner_reports.grype import GrypeReport
from iltero_schemas.models.image.scanner_reports.grype_embedded import decoded
from iltero_schemas.models.image.scanner_reports.trivy import TrivyReport
from iltero_schemas.models.image.vulnerability_findings_input import accepted_image_findings
from iltero_schemas.redaction.common.policy import BUILT_IN_REDACTION_POLICY
from iltero_schemas.scanners import SCANNER_PIN_DIGEST
from tests.conftest import VECTORS
from tests.image.vulnerability_scan_records import entry, run_details
from tests.server_runs import SERVED_ALLOWED_PIPELINE_DEFINITIONS

REPORTS = VECTORS / "scanner_reports" / "image"
# The deploy's reference time: a day after the captured databases were built.
REFERENCE_TIME = "2026-11-26T12:00:00Z"
AGE_LIMIT_DAYS = 7
MANIFEST_MEDIA_TYPE = "application/vnd.oci.image.manifest.v1+json"


def _canonical(name: str) -> bytes:
    return canonical_bytes(json.loads((REPORTS / name).read_bytes()))


GRYPE = _canonical("kept/wolfi_base_grype.json")
TRIVY = _canonical("kept/wolfi_base_trivy.json")
COUNTS = _canonical("kept/wolfi_base_package_counts.json")
MANIFEST = decoded(json.loads(GRYPE)["manifest"], "the kept Grype report's manifest")
PLATFORM = digest(MANIFEST)
# A platform image of the build sorted before the scanned one, which the build kept no report of.
UNSCANNED = "sha256:" + "2" * 64
TRIVY_BUILT = json.loads(_canonical("kept/trivy_database_metadata.json"))["built"]
NOT_SCANNED = {"__unknown": True, "reason": "platform_image_not_scanned"}
FILES = {
    "pre_deploy/scans/grype.json": (GRYPE, "application/json"),
    "pre_deploy/scans/trivy.json": (TRIVY, "application/json"),
    "pre_deploy/scans/packages.json": (COUNTS, "application/json"),
    "pre_deploy/scans/manifest.json": (MANIFEST, MANIFEST_MEDIA_TYPE),
}


def cited(data: bytes, media_type: str = "application/json") -> dict[str, Any]:
    return {"digest": digest(data), "media_type": media_type, "size_bytes": len(data)}


def cited_scan(tool: str) -> dict[str, Any]:
    """The tracked build's scan of the platform image by ``tool``, as the server serves it."""
    grype = json.loads(GRYPE)["database"]
    database = {
        "database": "vulnerability_database",
        "registry": "mirror.gcr.io/aquasec/trivy-db" if tool == "trivy" else "https://grype.anchore.io/databases",
        "digest": "sha256:" + ("1" if tool == "trivy" else "2") * 64,
        "size_bytes": 1_048_576,
        "schema_version": "2" if tool == "trivy" else grype["schema_version"],
        "built": TRIVY_BUILT if tool == "trivy" else grype["built"],
        "metadata_evidence_ref": None,
    }
    return {
        "tool": tool,
        "run_details": run_details(tool, True),
        "report": cited(TRIVY if tool == "trivy" else GRYPE),
        "platform_manifest": cited(MANIFEST, MANIFEST_MEDIA_TYPE),
        "package_counts": cited(COUNTS) if tool == "grype" else None,
        "databases": [database],
        "scan_read": True,
        "reasons": [],
    }


def scans_of(tools: tuple[str, ...] = ("grype", "trivy"), *, unscanned: bool = False) -> list[dict[str, Any]]:
    """The accepted build's ``vulnerability_scans``: the platform image scanned by ``tools``, and with ``unscanned`` a
    platform image the build kept no report of."""
    scanned = {"platform_digest": PLATFORM, "scans": [cited_scan(tool) for tool in tools] or NOT_SCANNED}
    return [{"platform_digest": UNSCANNED, "scans": NOT_SCANNED}, scanned] if unscanned else [scanned]


def platforms_of(digests: list[str]) -> list[dict[str, Any]]:
    """The platform each of ``digests`` is named with in an accepted build: its index's names, one for each."""
    return [{"digest": digest, "platform": f"linux/arch{number}"} for number, digest in enumerate(digests)]


def accepted_build(scans: list[dict[str, Any]] | None) -> dict[str, Any]:
    """The accepted build of the tracked deploy record, with ``scans`` as its ``vulnerability_scans``."""
    document = json.loads((VECTORS / "records" / "image" / "tracked_run_deploy_rolled_out.json").read_bytes())
    build = dict(document["change"]["build"])
    platforms = [entry["platform_digest"] for entry in scans] if scans is not None else [PLATFORM]
    pin = SCANNER_PIN_DIGEST if scans is not None else None
    return {
        **build,
        "platform_digests": platforms,
        "platforms": platforms_of(platforms),
        "vulnerability_scans": scans,
        "scanner_pin_digest": pin,
    }


def settings(groups: list[list[str]] | None = None, limit: int = AGE_LIMIT_DAYS) -> dict[str, Any]:
    """The deploy's ``vulnerability_scan_settings``: ``groups`` (one group of both scanners by default) and
    ``limit``."""
    named = [["grype", "trivy"]] if groups is None else groups
    return {
        "scanner_requirements": [{"any_of": group} for group in named],
        "vulnerability_database_age_limit_days": limit,
    }


def scanned_deploy(
    scans: list[dict[str, Any]] | None = None,
    scan_settings: dict[str, Any] | None = None,
    *,
    reference_time: str = REFERENCE_TIME,
    register: bool = True,
) -> CAR:
    """The tracked deploy record whose accepted build cites ``scans`` (``scans_of()`` by default), held to
    ``scan_settings`` (``settings()`` by default), at ``reference_time``, its register citing the files unless
    ``register`` is false. Read unchecked: its digests and counts are the base record's."""
    document = json.loads((VECTORS / "records" / "image" / "tracked_run_deploy_rolled_out.json").read_bytes())
    car = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    block = copy.deepcopy(scans if scans is not None else scans_of())
    change = car.change.model_dump(mode="json", by_alias=True)
    change.update(
        build=accepted_build(block),
        vulnerability_scan_settings=scan_settings if scan_settings is not None else settings(),
    )
    refs = list(car.evidence_refs)
    if register:
        refs += [
            EvidenceRef.model_validate(
                {
                    **entry(name, data, media_type, kept_as_given=media_type != "application/json"),
                    "path": f"units/root/{name}",
                }
            )
            for name, (data, media_type) in FILES.items()
        ]
        refs.sort(key=lambda ref: (ref.path.encode("utf-8"), ref.ref_id.encode("utf-8")))
    stage = car.stages[Stage.PRE_DEPLOY]
    # A tracked stage that holds scans takes its reference time from the server.
    time = stage.reference_time.model_copy(update={"value": reference_time, "source": "server"})
    stages = {**car.stages, Stage.PRE_DEPLOY: stage.model_copy(update={"reference_time": time})}
    return car.model_copy(
        update={"change": ImageDeploy.model_validate(change), "evidence_refs": refs, "stages": stages}
    )


def deploy_files(*, inputs: dict[str, bytes] | None = None, **changed: dict[str, bytes]) -> KeptFiles:
    """The files the scanned deploy's pre-deploy stage kept, with ``changed`` mappings in place of the kept ones."""
    kept: dict[str, Any] = {
        "scanner_check_mappings": {},
        "observations": {},
        "reports": {digest(GRYPE): GRYPE, digest(TRIVY): TRIVY},
        "plans": {},
        "assertions": {},
        "local_exceptions": {},
        "served_exceptions": {},
        "inputs": inputs or {},
        "identities": {},
        "build_metadata": {},
        "attestations": {},
        "served_bundles": {},
        "platform_manifests": {PLATFORM: MANIFEST},
        "package_counts": {digest(COUNTS): COUNTS},
        "vulnerability_database_metadata": {},
        "plan_readings": {},
        "image_indexes": {},
        "evaluation_files": {},
        "resolution_files": {},
    }
    return KeptFiles(**{**kept, **changed})


def with_kept_input(car: CAR, part: Any) -> tuple[CAR, dict[str, bytes]]:
    """``car`` with its first pre-deploy evaluation naming a kept input of its accepted build that carries ``part`` as
    its ``vulnerability_findings``, and that input's bytes by digest."""
    assert isinstance(car.change, ImageDeploy) and car.change.build is not None
    context = json.loads((VECTORS / "contexts" / "image" / "pre_deploy_change.json").read_bytes())
    context["change"]["build"] = car.change.build.model_dump(mode="json")
    context["change"]["accepted_external_image"] = None
    context["change"]["platform_digests"] = car.change.build.platform_digests
    context["organization_scope"]["environment"] = {
        "name": "production",
        "production": True,
        "allowed_pipeline_definitions": SERVED_ALLOWED_PIPELINE_DEFINITIONS,
    }
    context.update(evaluations=[], approvals=[], vulnerability_findings=part)
    data = canonical_bytes(context)
    index = next(i for i, event in enumerate(car.events_if_listed) if event.evaluation.stage is Stage.PRE_DEPLOY)
    event = car.events_if_listed[index]
    provenance = event.provenance.model_copy(update={"input_digest": digest(data)})
    events = [
        *car.events_if_listed[:index],
        event.model_copy(update={"provenance": provenance}),
        *car.events_if_listed[index + 1 :],
    ]
    return car.model_copy(update={"events": events}), {digest(data): data}


def tool_scan(tool: str) -> ToolScan:
    """The scan of the platform image by ``tool`` as ``scan_outcome`` reads it from the captured files."""
    if tool == "grype":
        counts = PackageCounts.model_validate_json(COUNTS)
        return ToolScan("grype", GrypeReport.model_validate_json(GRYPE), _manifest(), counts, None, None, False, False)
    return ToolScan("trivy", TrivyReport.model_validate_json(TRIVY), _manifest(), None, TRIVY_BUILT, None, False, False)


def _manifest() -> PlatformManifest:
    return platform_manifest_of(MANIFEST, BUILT_IN_REDACTION_POLICY, "the manifest")


def findings_of(car: CAR) -> list[dict[str, Any]]:
    """The part ``vulnerability_findings`` the captured files give ``car``'s pre-deploy stage, as JSON."""
    assert isinstance(car.change, ImageDeploy) and car.change.build is not None
    build, scan_settings = car.change.build, car.change.vulnerability_scan_settings
    assert build.vulnerability_scans is not None and scan_settings is not None
    scans = {
        entry.platform_digest: [tool_scan(scan.tool) for scan in entry.scans]
        for entry in build.vulnerability_scans
        if isinstance(entry.scans, list)
    }
    part = accepted_image_findings(
        car.change.image.digest,
        build,
        scans,
        reference_time=car.stages[Stage.PRE_DEPLOY].reference_time.value,
        age_limit_days=scan_settings.vulnerability_database_age_limit_days,
        scanner_requirements=scan_settings.scanner_requirements,
    )
    assert isinstance(part, list)
    return [entry.model_dump(mode="json") for entry in part]
