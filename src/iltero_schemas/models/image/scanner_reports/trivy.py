"""Reading a Trivy report of a container image (``trivy image --format json``) and the form a stage keeps it in.

The report names Trivy's version (``Trivy.Version``), the time it was written (``CreatedAt``), the digest of the
image's configuration (``Metadata.ImageID``, and again as ``ArtifactID``), the configuration itself
(``Metadata.ImageConfig``) with its layers (``Metadata.DiffIDs``), and the operating system Trivy detected
(``Metadata.OS``: its ``Family``, its version as ``Name``, and ``EOSL`` when it is past its end of support). It lists
``Results``: one per kind of package it read, each with its ``Class`` (``os-pkgs`` for the operating system's packages,
``lang-pkgs`` for a language's), its ``Type`` (such as ``alpine`` or ``jar``), the ``Packages`` it found (listed with
``--list-all-pkgs``, which Trivy 0.76.2 turns on by default) and the ``Vulnerabilities`` it found in them. With
``--show-suppressed``, a finding an ignore file or a VEX statement hid is listed in ``ExperimentalModifiedFindings``
with what hid it. A scan of an image layout names no manifest digest, only the configuration digest.

The kept report holds the version, the time in UTC, the configuration digest and the platform the configuration
names, the operating system, each result's class, type and number of packages (never the packages; null when Trivy
listed none), each finding, and each suppressed finding with what suppressed it. It never holds the image's
configuration, layers, package lists, licences or descriptions.
"""

from __future__ import annotations

from typing import Annotated, Any, Literal, get_args

from pydantic import Field, ValidationError, model_validator

from iltero_schemas.models.common.base import API_VERSION, StrictModel
from iltero_schemas.models.common.fields import Count, Digest, Timestamp
from iltero_schemas.models.image.scanner_reports.common import (
    KIND,
    MAX_FINDINGS,
    ImagePlatform,
    KeptFinding,
    LongTextOrEmpty,
    ReportError,
    Text,
    TextOrEmpty,
    check_findings_count,
    closed_keys,
    field,
    in_order,
    items,
    kept_form,
    obj,
    optional,
    ordered,
    platform_of,
    read_given,
    refusal,
    string,
    utc_time,
    without_qualifiers,
    words,
)

TOOL = "trivy"
# The name a refusal gives the report.
_WHAT = "the trivy report"
# The largest Trivy report a reader reads, four times the 18.4 MB Trivy wrote for the largest image captured, and the
# values it may hold, four times the 294,101 counted in that report.
MAX_GIVEN_BYTES = 80 * 1024 * 1024
MAX_GIVEN_VALUES = 1_200_000
# The report layout this reader reads, and the kind of target a scan of an image names.
SCHEMA_VERSION = 2
ARTIFACT_TYPE = "container_image"
# The keys of a report of Trivy 0.76.2, of each of its results, and of each suppressed finding; a report holding
# another is refused, as a later release may have changed what it means.
_REPORT_KEYS = frozenset(
    {"SchemaVersion", "Trivy", "ReportID", "CreatedAt", "ArtifactID", "ArtifactName", "ArtifactType", "Metadata"}
    | {"Results"}
)
_RESULT_KEYS = frozenset({"Target", "Class", "Type", "Packages", "Vulnerabilities", "ExperimentalModifiedFindings"})
_SUPPRESSED_KEYS = frozenset({"Type", "Status", "Statement", "Source", "Finding"})
# The classes of result a vulnerability scan writes: the operating system's packages, and a language's.
ResultClass = Literal["os-pkgs", "lang-pkgs"]
RESULT_CLASSES: frozenset[str] = frozenset(get_args(ResultClass))
# The class of a language's packages, whose result names the file it read as its target, and of the operating system's.
_LANGUAGE_CLASS = "lang-pkgs"
OPERATING_SYSTEM_CLASS = "os-pkgs"
# More than four times the 111 results of the largest image captured.
MAX_RESULTS = 1024
# The kind of finding Trivy writes in ``ExperimentalModifiedFindings`` for a vulnerability scan.
_SUPPRESSED_KIND = "vulnerability"
# The separator of the versions Trivy writes in one ``FixedVersion``.
_FIXED_VERSIONS_SEPARATOR = ","


class TrivyOperatingSystem(StrictModel):
    """The operating system Trivy detected: its family (``none`` when Trivy knows the files but not the system), its
    version, and whether Trivy says it is past its end of support."""

    family: TextOrEmpty
    name: TextOrEmpty
    end_of_support: bool


class TrivyResult(StrictModel):
    """One result of the report: its class, its type, and how many packages Trivy listed for it, null when it listed
    none, as without ``--list-all-pkgs``: then the report cannot show whether Trivy read any package."""

    result_class: ResultClass
    type: Text
    package_count: Count | None


class TrivySuppressedFinding(StrictModel):
    """A finding Trivy hid, with what hid it: its status (``ignored`` for an ignore file, ``not_affected`` for a VEX
    statement), the statement given with it, and the file it came from, as Trivy names it."""

    finding: KeptFinding
    status: Text
    statement: LongTextOrEmpty
    source: LongTextOrEmpty


class TrivyReport(StrictModel):
    """A Trivy report of one platform image, as a stage keeps it."""

    api_version: Literal["iltero.com/v1"] = Field(alias="apiVersion")
    kind: Literal["ImageScannerReport"]
    tool: Literal["trivy"]
    tool_version: Text
    # When Trivy says it wrote the report, in UTC.
    report_time: Timestamp
    # The digest of the image's configuration the report names (``Metadata.ImageID``), and the platform it names.
    configuration_digest: Digest
    platform: ImagePlatform
    # Null when Trivy detected no operating system.
    operating_system: TrivyOperatingSystem | None
    # Each in the order of its canonical JSON.
    results: Annotated[list[TrivyResult], Field(max_length=MAX_RESULTS)]
    findings: Annotated[list[KeptFinding], Field(max_length=MAX_FINDINGS)]
    suppressed_findings: Annotated[list[TrivySuppressedFinding], Field(max_length=MAX_FINDINGS)]

    @model_validator(mode="after")
    def _consistent(self) -> TrivyReport:
        if len(self.findings) + len(self.suppressed_findings) > MAX_FINDINGS:
            raise ValueError(f"a kept report lists at most {MAX_FINDINGS} findings, found and suppressed together")
        if not (ordered(self.results) and ordered(self.findings) and ordered(self.suppressed_findings)):
            raise ValueError("a kept report lists its results and findings in the order of their canonical JSON")
        return self


def _finding(entry: object, package_type: str, target: str | None, what: str) -> dict[str, Any]:
    vulnerability = obj(entry, what)
    identifier = optional(vulnerability, "PkgIdentifier", what)
    purl = optional(identifier, "PURL", f"{what} PkgIdentifier") if identifier is not None else None
    status = optional(vulnerability, "Status", what)
    if status is None:
        raise ReportError(f"{what} names no Status: Trivy writes one for every finding")
    fixed = string(optional(vulnerability, "FixedVersion", what) or "", f"{what} FixedVersion")
    path = optional(vulnerability, "PkgPath", what) or target or None
    return {
        "vulnerability_id": field(vulnerability, "VulnerabilityID", what),
        "related_ids": words(optional(vulnerability, "VendorIDs", what), f"{what} VendorIDs"),
        "package_type": package_type,
        "package_name": field(vulnerability, "PkgName", what),
        "package_url": without_qualifiers(purl, f"{what} PURL"),
        "installed_version": field(vulnerability, "InstalledVersion", what),
        "fixed_versions": sorted({part.strip() for part in fixed.split(_FIXED_VERSIONS_SEPARATOR) if part.strip()}),
        "tool_status": status,
        "tool_severity": field(vulnerability, "Severity", what),
        "severity_source": optional(vulnerability, "SeveritySource", what),
        "locations": [] if path is None else [path],
    }


def _suppressed(entry: object, package_type: str, target: str | None, what: str) -> dict[str, Any]:
    modified = obj(entry, what)
    closed_keys(modified, _SUPPRESSED_KEYS, what)
    if field(modified, "Type", what) != _SUPPRESSED_KIND:
        raise ReportError(f"{what} is not a vulnerability")
    return {
        "finding": _finding(field(modified, "Finding", what), package_type, target, f"{what} Finding"),
        "status": field(modified, "Status", what),
        "statement": field(modified, "Statement", what),
        "source": field(modified, "Source", what),
    }


def _operating_system(metadata: dict[str, Any]) -> dict[str, Any] | None:
    found = optional(metadata, "OS", "the report's Metadata")
    if found is None:
        return None
    system = obj(found, "the report's operating system")
    end_of_support = optional(system, "EOSL", "the report's operating system")
    if end_of_support is not None and not isinstance(end_of_support, bool):
        raise ReportError("the report's operating system EOSL is not true or false")
    return {
        "family": field(system, "Family", "the report's operating system"),
        "name": field(system, "Name", "the report's operating system"),
        "end_of_support": end_of_support is True,
    }


def _image(report: dict[str, Any], metadata: dict[str, Any]) -> dict[str, Any]:
    """The configuration digest and platform the report names, each checked against the report's other copies: the
    target's id and the layers the configuration lists."""
    configuration_digest = field(metadata, "ImageID", "the report's Metadata")
    if optional(report, "ArtifactID", "the trivy report") != configuration_digest:
        raise ReportError("the trivy report's ArtifactID is not the configuration its ImageID names")
    configuration = obj(field(metadata, "ImageConfig", "the report's Metadata"), "the image's configuration")
    rootfs = obj(field(configuration, "rootfs", "the image's configuration"), "the configuration's rootfs")
    if field(rootfs, "diff_ids", "the configuration's rootfs") != optional(
        metadata, "DiffIDs", "the report's Metadata"
    ):
        raise ReportError("the layers the trivy report names are not the layers of its image's configuration")
    return {"configuration_digest": configuration_digest, "platform": platform_of(configuration, "the configuration")}


def kept_trivy_image_report(data: bytes) -> dict[str, Any]:
    """The kept form of ``data``, a Trivy report of one platform image as Trivy wrote it. Raises ``ReportError`` for a
    report this reader cannot read whole."""
    report = obj(read_given(data, _WHAT, max_bytes=MAX_GIVEN_BYTES, max_values=MAX_GIVEN_VALUES), "the trivy report")
    closed_keys(report, _REPORT_KEYS, "the trivy report")
    if field(report, "SchemaVersion", "the trivy report") != SCHEMA_VERSION:
        raise ReportError(f"the trivy report is not of schema version {SCHEMA_VERSION}")
    if field(report, "ArtifactType", "the trivy report") != ARTIFACT_TYPE:
        raise ReportError("the trivy report is not of a container image")
    metadata = obj(field(report, "Metadata", "the trivy report"), "the report's Metadata")
    results: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    suppressed: list[dict[str, Any]] = []
    for number, entry in enumerate(items(optional(report, "Results", "the trivy report"), "the report's Results")):
        what = f"result {number}"
        result = obj(entry, what)
        closed_keys(result, _RESULT_KEYS, what)
        result_class = field(result, "Class", what)
        if result_class not in RESULT_CLASSES:
            raise ReportError(f"{what} is not of the operating system's packages or a language's")
        package_type = string(field(result, "Type", what), f"{what} Type")
        target = string(field(result, "Target", what), f"{what} Target") if result_class == _LANGUAGE_CLASS else None
        listed = "Packages" in result
        packages = items(optional(result, "Packages", what), f"{what} Packages")
        results.append(
            {"result_class": result_class, "type": package_type, "package_count": len(packages) if listed else None}
        )
        for index, finding in enumerate(items(optional(result, "Vulnerabilities", what), f"{what} Vulnerabilities")):
            findings.append(_finding(finding, package_type, target, f"{what} vulnerability {index}"))
        modified = items(optional(result, "ExperimentalModifiedFindings", what), f"{what} suppressed findings")
        for index, finding in enumerate(modified):
            suppressed.append(_suppressed(finding, package_type, target, f"{what} suppressed finding {index}"))
        check_findings_count(len(findings) + len(suppressed), TOOL)
    tool = obj(field(report, "Trivy", "the trivy report"), "the report's Trivy")
    kept = {
        "apiVersion": API_VERSION,
        "kind": KIND,
        "tool": TOOL,
        "tool_version": field(tool, "Version", "the report's Trivy"),
        "report_time": utc_time(field(report, "CreatedAt", "the trivy report"), "the report's CreatedAt"),
        **_image(report, metadata),
        "operating_system": _operating_system(metadata),
        "results": in_order(results, TOOL),
        "findings": in_order(findings, TOOL),
        "suppressed_findings": in_order(suppressed, TOOL),
    }
    return kept_form(TrivyReport, _WHAT, kept)


def read_trivy_image_report(document: object) -> TrivyReport:
    """``document``, a kept Trivy report, validated. Raises ``ReportError`` otherwise."""
    try:
        return TrivyReport.model_validate(document)
    except ValidationError as error:
        raise refusal(_WHAT, error) from None
