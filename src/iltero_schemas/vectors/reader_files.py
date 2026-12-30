"""The files a reader gives the checks of a record of the conformance vectors, from the files the record kept.

``reader_kept_files`` gives them for a record of ``vectors/records``, a package of one, or the record of a
``records_valid`` case read with the files it kept (``kept_files.kept_files_of_case``). A real reader reads the same
files from beside the record.
"""

from __future__ import annotations

import dataclasses
import json
from collections.abc import Mapping
from pathlib import PurePosixPath
from typing import Any

from iltero_schemas.ast.document import load_document
from iltero_schemas.canonical.common.encoding import digest_of
from iltero_schemas.change_types.iac.change import IacChange
from iltero_schemas.change_types.iac.runtime_check import IacRuntimeCheck
from iltero_schemas.change_types.image.build import ImageBuild
from iltero_schemas.change_types.image.deploy import ImageDeploy
from iltero_schemas.change_types.image.kept_build_metadata import build_metadata_reference
from iltero_schemas.change_types.image.scan import ExternalImageScan
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.kept_files import NO_EVALUATION_FILES, NO_RESOLUTION_FILES, KeptFiles
from iltero_schemas.models.iac.post_verify_identities import POST_VERIFY_IDENTITIES_REF_ID
from iltero_schemas.models.iac.runtime_record_rows import row_events
from iltero_schemas.models.image.cited_scans import cited_files
from iltero_schemas.models.image.deploy import accepted_image_scans
from iltero_schemas.vectors.kept_files import kept_served_bundles

__all__ = ["SCANNER_STAGES", "image_scan_files", "reader_kept_files"]

# The stages that read scanner reports.
SCANNER_STAGES = (Stage.PLAN, Stage.RUNTIME)


def _identities(record: CAR, by_path: Mapping[str, bytes]) -> dict[str, bytes]:
    """The resource identities document the record's post-verify stage kept, and the applied identities documents and
    the unresolved resources document a runtime check names, among the kept files ``by_path``, by the digest its
    register entry names; empty when the record keeps none."""
    change = record.change
    named = (
        {*(entry.digest for entry in change.applied_identities), change.unresolved_resources_digest}
        if isinstance(change, IacRuntimeCheck)
        else set()
    )
    return {
        ref.digest: by_path[ref.path]
        for ref in record.evidence_refs
        if (ref.ref_id == POST_VERIFY_IDENTITIES_REF_ID or ref.digest in named) and ref.path in by_path
    }


def _scanner_files(record: CAR, by_path: Mapping[str, bytes], kept: dict[str, bytes]) -> KeptFiles:
    """The scanner files a record's plan or runtime stage kept that are among the kept files ``by_path``: its scanner
    check mapping copies and observations by path, its reports and plan by digest, its exceptions file's bytes, and the
    assertion documents it kept, and every plan it kept; only its kept plans and assertion documents when no stage
    read a scanner report."""
    scanners = next((record.stages[stage].scanners for stage in SCANNER_STAGES if stage in record.stages), None)
    # The assertion documents, and the policy entry of each rule written by hand in Rego.
    documents = [
        load_document(data.decode("utf-8")) if path.endswith(".yaml") else json.loads(data)
        for path, data in by_path.items()
        if PurePosixPath(path).parent.name == "assertions" and path.endswith((".yaml", ".policy.json"))
    ]
    if scanners is None:
        # A plan stage keeps the plan whether or not it read a scanner report.
        plans = {
            ref.digest: json.loads(kept[ref.digest])
            for ref in record.evidence_refs
            if ref.collector.tool == "terraform_plan" and ref.digest in kept
        }
        return KeptFiles(
            scanner_check_mappings={},
            observations={},
            reports={},
            plans=plans,
            assertions={digest_of(document): document for document in documents},
            local_exceptions={},
            served_exceptions={},
            inputs={},
            identities=_identities(record, by_path),
            build_metadata={},
            attestations={},
            served_bundles={},
            platform_manifests={},
            package_counts={},
            vulnerability_database_metadata={},
            plan_readings={},
            image_indexes={},
            evaluation_files=NO_EVALUATION_FILES,
            resolution_files=NO_RESOLUTION_FILES,
        )
    observations = {
        report.observations: json.loads(by_path[report.observations])
        for report in scanners.reports
        if report.observations in by_path
    }
    used = scanners.local_exceptions
    return KeptFiles(
        scanner_check_mappings={
            mapping.copy_path: json.loads(by_path[mapping.copy_path])
            for mapping in scanners.scanner_check_mappings
            if mapping.copy_path in by_path
        },
        observations=observations,
        reports={
            report.report_digest: json.loads(kept[report.report_digest])
            for report in scanners.reports
            if report.report_digest in kept
        },
        plans={
            **{
                ref.digest: json.loads(kept[ref.digest])
                for ref in record.evidence_refs
                if ref.collector.tool == "terraform_plan" and ref.digest in kept
            },
            **{
                str(o["kept_plan_digest"]): json.loads(kept[str(o["kept_plan_digest"])])
                for o in observations.values()
                if str(o["kept_plan_digest"]) in kept
            },
        },
        assertions={digest_of(document): document for document in documents},
        local_exceptions={} if used is None or used.digest not in kept else {used.digest: kept[used.digest]},
        served_exceptions={},
        inputs={},
        identities={},
        build_metadata={},
        attestations={},
        served_bundles={},
        platform_manifests={},
        package_counts={},
        vulnerability_database_metadata={},
        plan_readings={},
        image_indexes={},
        evaluation_files=NO_EVALUATION_FILES,
        resolution_files=NO_RESOLUTION_FILES,
    )


def _build_metadata(record: CAR, kept: Mapping[str, bytes]) -> dict[str, bytes]:
    """The build tool's metadata file an image build kept, among the kept files ``kept`` (by register digest), by its
    digest; empty for any other record, or one that kept no such file."""
    named = build_metadata_reference(record.change) if isinstance(record.change, ImageBuild) else None
    if named is None:
        return {}
    ref = next(ref for ref in record.evidence_refs if ref.ref_id == named[1])
    return {ref.digest: kept[ref.digest]} if ref.digest in kept else {}


def _attestations(record: CAR, kept: Mapping[str, bytes]) -> dict[str, bytes]:
    """The attestation an image build kept, among the kept files ``kept`` (by register digest), by its digest; empty
    for any other record, or one that kept no such file."""
    if not isinstance(record.change, ImageBuild) or record.change.attestation is None:
        return {}
    named = record.change.attestation.evidence_ref
    ref = next(ref for ref in record.evidence_refs if ref.ref_id == named)
    return {ref.digest: kept[ref.digest]} if ref.digest in kept else {}


def image_scan_files(record: CAR, kept: Mapping[str, bytes]) -> dict[str, dict[str, bytes]]:
    """The files of the vulnerability scans an image build or an external image scan kept, and its raw index, or the
    files the scans of an image deploy's accepted build or scan run cite, among the kept files ``kept`` (by register
    digest), by their field of ``KeptFiles``, each by its register digest; none for any other record."""
    if isinstance(record.change, ImageDeploy):
        accepted = accepted_image_scans(record.change)
        scans = accepted.vulnerability_scans if accepted is not None else None
        fields = {"report": "reports", "platform_manifest": "platform_manifests", "package_counts": "package_counts"}
        found: dict[str, dict[str, bytes]] = {name: {} for name in fields.values()}
        for cited in cited_files(scans or []):
            if cited.file.digest in kept:
                found[fields[cited.field]][cited.file.digest] = kept[cited.file.digest]
        return found
    if not isinstance(record.change, ImageBuild | ExternalImageScan):
        return {}
    build_change = record.change
    named: dict[str, list[str | None]] = {"image_indexes": [build_change.index_evidence_ref], "reports": []}
    named |= {"platform_manifests": [], "package_counts": [], "vulnerability_database_metadata": []}
    for scan in build_change.vulnerability_scans.scans if build_change.vulnerability_scans is not None else []:
        named["reports"].append(scan.report_evidence_ref)
        named["platform_manifests"].append(scan.platform_manifest_evidence_ref)
        named["package_counts"].append(scan.package_counts_evidence_ref)
        named["vulnerability_database_metadata"] += [database.metadata_evidence_ref for database in scan.databases]
    digests = {ref.ref_id: ref.digest for ref in record.evidence_refs}
    return {
        name: {digests[ref_id]: kept[digests[ref_id]] for ref_id in ref_ids if ref_id and digests.get(ref_id) in kept}
        for name, ref_ids in named.items()
    }


def _plan_readings(record: CAR, kept: Mapping[str, bytes]) -> dict[str, bytes]:
    """The plan stage's reading of the plan, among the kept files ``kept`` (by register digest), by its digest; empty
    for a record of no change made with an IaC tool, or one that kept no such file."""
    named = record.change.plan.context_digest if isinstance(record.change, IacChange) else None
    return {} if named is None or named not in kept else {named: kept[named]}


def _evaluation_inputs(record: CAR) -> set[str]:
    """The digests the record's evaluations name their inputs by, of the policy evaluator only."""
    return {
        event.provenance.input_digest
        for event in [*record.events_if_listed, *row_events(record)]
        if event.provenance.input_digest is not None and event.provenance.scanner_checks is None
    }


def _evaluation_file_digests(record: CAR) -> list[str]:
    """The digests a runtime check's body lists its evaluation files by."""
    return (
        [each.digest for each in record.change.evaluations.files] if isinstance(record.change, IacRuntimeCheck) else []
    )


def _resolution_file_digests(record: CAR) -> list[str]:
    """The digests a runtime check's body lists its resolution files by."""
    return (
        [each.digest for each in record.change.resolutions.files] if isinstance(record.change, IacRuntimeCheck) else []
    )


def _served(record: CAR) -> set[str]:
    return {stage.served_exceptions.digest for stage in record.stages.values() if stage.served_exceptions is not None}


def reader_kept_files(document: Mapping[str, Any], by_path: Mapping[str, bytes]) -> KeptFiles:
    """The files a reader gives the checks of the record ``document``, from the files it kept ``by_path``: whatever
    path its register names each by, as a packaged record names them too. A file the record cites but did not keep is
    not given, so the checks that read it report it missing."""
    record = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    kept = {ref.digest: by_path[ref.path] for ref in record.evidence_refs if ref.path in by_path}
    # An image build or deploy keeps no IaC scanner report, so its kept reports are its scans'.
    return dataclasses.replace(
        _scanner_files(record, by_path, kept),
        **image_scan_files(record, kept),
        plan_readings=_plan_readings(record, kept),
        served_exceptions={served: kept[served] for served in _served(record) if served in kept},
        # Only the inputs the record keeps: a hand-made record keeps none (``paths.HAND_MADE_RECORDS``).
        inputs={named: kept[named] for named in _evaluation_inputs(record) if named in kept},
        identities=_identities(record, by_path),
        build_metadata=_build_metadata(record, kept),
        attestations=_attestations(record, kept),
        served_bundles=kept_served_bundles(document, by_path),
        evaluation_files={each: kept[each] for each in _evaluation_file_digests(record) if each in kept},
        resolution_files={each: kept[each] for each in _resolution_file_digests(record) if each in kept},
    )
