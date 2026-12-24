"""The container image scanner report vectors: every given report keeps into its kept form, every kept form reads back
within its limits, every refused file is refused with its sentence, and the folder lists the digest of every file."""

from __future__ import annotations

import json
from typing import Any

import pytest

from iltero_schemas.canonical.common.encoding import digest
from iltero_schemas.models.image.package_counts import (
    PackageCounts,
    PackageCountsError,
    check_counts_cover_report,
    package_counts_of,
    read_package_counts,
)
from iltero_schemas.models.image.platform_manifest import (
    PlatformManifestError,
    read_platform_manifest,
    staged_manifest_digest,
)
from iltero_schemas.models.image.scanner_reports.common import ReportError
from iltero_schemas.models.image.scanner_reports.grype import read_grype_image_report
from iltero_schemas.models.image.scanner_reports.readers import kept_image_report, read_kept_image_report
from iltero_schemas.models.image.scanner_reports.trivy_database import (
    kept_trivy_database_metadata,
    read_trivy_database_metadata,
)
from iltero_schemas.redaction.common.policy import BUILT_IN_REDACTION_POLICY
from iltero_schemas.vectors.scanner_report_cases import CASES, case_bytes, file_digests, kept_vectors
from tests.conftest import VECTORS

KEPT = [case for case in CASES if case["kept"] is not None]
REFUSED = [case for case in CASES if case["refused"] is not None]
MANIFESTS = [case for case in CASES if case["document"] == "platform_manifest" and case["expected"] is not None]
INDEXES = [case for case in CASES if case["document"] == "staged_layout_index" and case["expected"] is not None]
COVERED = [case for case in CASES if case["document"] == "package_counts_against_report"]


FOLDER = VECTORS / "scanner_reports" / "image"


def _ids(cases: list[dict[str, Any]]) -> list[str]:
    return [case["name"] for case in cases]


def _name(case: dict[str, Any]) -> str:
    return str(case["name"])


def _read(path: str) -> bytes:
    return (FOLDER / path).read_bytes()


def _refuse(case: dict[str, Any]) -> None:
    data = case_bytes(case)
    if case["document"] == "scanner_report":
        kept_image_report(case["tool"], data)
    elif case["document"] == "package_counts":
        package_counts_of(data)
    elif case["document"] == "platform_manifest":
        read_platform_manifest(data, size_bytes=len(data), named_digest=digest(data), policy=BUILT_IN_REDACTION_POLICY)
    elif case["document"] == "staged_layout_index":
        staged_manifest_digest(data)
    elif case["document"] == "trivy_database_metadata":
        kept_trivy_database_metadata(data)
    else:
        _cover(case)


def _cover(case: dict[str, Any]) -> None:
    counts = json.loads(case_bytes(case))
    report = read_grype_image_report(json.loads(_read(case["report"])))
    types = [finding.package_type for finding in report.findings]
    types += [entry.finding.package_type for entry in report.suppressed_findings]
    check_counts_cover_report(
        PackageCounts.model_validate(counts), manifest_digest=report.manifest_digest, package_types=types
    )


def test_no_two_cases_share_a_name() -> None:
    names = _ids(CASES)
    assert len(names) == len(set(names))


def test_every_given_file_is_read_by_a_case() -> None:
    read = {case["given"] for case in CASES}
    given = {f"given/{path.name}" for path in (FOLDER / "given").iterdir() if not path.name.startswith(".")}
    assert given == read & given


def test_the_folder_holds_its_cases_its_digests_and_the_given_and_kept_files_only() -> None:
    held = {path.relative_to(FOLDER).as_posix() for path in FOLDER.rglob("*") if path.is_file()}
    digests = json.loads(_read("digests.json"))
    assert held == {"cases.json", "digests.json", *digests}
    assert digests == file_digests(kept_vectors())


@pytest.mark.parametrize("case", KEPT, ids=_ids(KEPT))
def test_a_given_file_keeps_into_its_kept_document(case: dict[str, Any]) -> None:
    assert kept_vectors()[case["kept"]] == _read(case["kept"])


@pytest.mark.parametrize("case", [case for case in KEPT if case["document"] == "scanner_report"], ids=_name)
def test_a_kept_report_reads_back_as_a_stage_sends_it(case: dict[str, Any]) -> None:
    data = _read(case["kept"])
    report = read_kept_image_report(
        data, size_bytes=len(data), named_digest=digest(data), policy=BUILT_IN_REDACTION_POLICY
    )
    assert report.tool == case["tool"]
    assert report.model_dump(mode="json", by_alias=True) == json.loads(data)


@pytest.mark.parametrize("case", [case for case in KEPT if case["document"] == "package_counts"], ids=_name)
def test_a_kept_counts_document_reads_back_as_a_stage_sends_it(case: dict[str, Any]) -> None:
    data = _read(case["kept"])
    counts = read_package_counts(
        data, size_bytes=len(data), named_digest=digest(data), policy=BUILT_IN_REDACTION_POLICY
    )
    assert counts.model_dump(mode="json", by_alias=True) == json.loads(data)


@pytest.mark.parametrize("case", [case for case in KEPT if case["document"] == "trivy_database_metadata"], ids=_name)
def test_a_trivy_databases_kept_metadata_reads_back_as_a_stage_sends_it(case: dict[str, Any]) -> None:
    data = _read(case["kept"])
    metadata = read_trivy_database_metadata(data, size_bytes=len(data), named_digest=digest(data))
    assert metadata.model_dump(mode="json", by_alias=True) == json.loads(data)


@pytest.mark.parametrize("case", REFUSED, ids=_ids(REFUSED))
def test_a_refused_file_is_refused_with_its_sentence(case: dict[str, Any]) -> None:
    with pytest.raises((ReportError, PackageCountsError, PlatformManifestError)) as refused:
        _refuse(case)
    assert case["refused"] in str(refused.value)


@pytest.mark.parametrize("case", MANIFESTS, ids=_ids(MANIFESTS))
def test_a_platform_manifest_reads_into_its_digests(case: dict[str, Any]) -> None:
    data = case_bytes(case)
    manifest = read_platform_manifest(
        data, size_bytes=len(data), named_digest=digest(data), policy=BUILT_IN_REDACTION_POLICY
    )
    assert vars(manifest) == case["expected"]


@pytest.mark.parametrize("case", INDEXES, ids=_ids(INDEXES))
def test_a_staged_layout_index_of_one_manifest_names_its_digest(case: dict[str, Any]) -> None:
    assert staged_manifest_digest(case_bytes(case)) == case["expected"]["digest"]


@pytest.mark.parametrize("case", [case for case in COVERED if case["refused"] is None], ids=_name)
def test_counts_of_the_reports_image_cover_its_matches(case: dict[str, Any]) -> None:
    _cover(case)
