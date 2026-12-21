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
    in_order,
    kept_form,
    optional_field,
    ordered,
    platform_of,
    read_given,
    refusal,
    require_field,
    require_list_or_empty,
    require_object,
    require_string,
    sorted_unique_strings,
    utc_time,
    without_qualifiers,
)

__all__ = [
    "ARTIFACT_TYPE",
    "MAX_GIVEN_BYTES",
    "MAX_GIVEN_VALUES",
    "MAX_RESULTS",
    "OPERATING_SYSTEM_CLASS",
    "RESULT_CLASSES",
    "ResultClass",
    "SCHEMA_VERSION",
    "TOOL",
    "TrivyOperatingSystem",
    "TrivyReport",
    "TrivyResult",
    "TrivySuppressedFinding",
    "kept_trivy_image_report",
    "read_trivy_image_report",
]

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
    """The operating system family Trivy detected, such as ``alpine``; ``none`` when Trivy knows the files but not the
    system, and empty when it wrote none."""
    name: TextOrEmpty
    """The operating system version Trivy detected; empty when it wrote none."""
    end_of_support: bool
    """Whether Trivy says the operating system is past its end of support (its ``EOSL``)."""


class TrivyResult(StrictModel):
    """One result of the report: its class, its type, and how many packages Trivy listed for it, null when it listed
    none, as without ``--list-all-pkgs``: then the report cannot show whether Trivy read any package."""

    result_class: ResultClass
    """Whether the result is about the operating system's packages (``os-pkgs``) or a language's packages
    (``lang-pkgs``)."""
    type: Text
    """Trivy's word for the kind of package the result covers, such as ``alpine`` or ``jar``."""
    package_count: Count | None
    """How many packages Trivy listed for the result; null when the result holds no package list."""


class TrivySuppressedFinding(StrictModel):
    """A finding Trivy hid, with what hid it: its status (``ignored`` for an ignore file, ``not_affected`` for a
    Vulnerability Exploitability eXchange (VEX) statement), the statement given with it, and the file it came from, as
    Trivy names it."""

    finding: KeptFinding
    """The finding that Trivy hid."""
    status: Text
    """Why Trivy hid the finding, in its own word, such as ``ignored`` for an ignore file or ``not_affected`` for a
    Vulnerability Exploitability eXchange (VEX) statement, a vendor's statement that a product is not affected."""
    statement: LongTextOrEmpty
    """The statement given with the suppression; empty when none was written."""
    source: LongTextOrEmpty
    """The file the suppression came from, as Trivy names it; empty when none was written."""


class TrivyReport(StrictModel):
    """A Trivy report of one platform image, as a stage keeps it."""

    api_version: Literal["iltero.com/v1"] = Field(alias="apiVersion")
    """The version of the document format; always ``iltero.com/v1``."""
    kind: Literal["ImageScannerReport"]
    """Always ``ImageScannerReport``, which names this kind of document."""
    tool: Literal["trivy"]
    """Always ``trivy``, the scanner that wrote the report."""
    tool_version: Text
    """The version of Trivy that wrote the report."""
    report_time: Timestamp
    """When Trivy says it wrote the report, in UTC."""
    configuration_digest: Digest
    """The digest of the image configuration the report names (Trivy's ``Metadata.ImageID``)."""
    platform: ImagePlatform
    """The platform the image's configuration names."""
    operating_system: TrivyOperatingSystem | None
    """The operating system Trivy detected; null when it detected none."""
    results: Annotated[list[TrivyResult], Field(max_length=MAX_RESULTS)]
    """One entry for each kind of package Trivy read, with its class, type and number of packages, in the order of their
    canonical JSON."""
    findings: Annotated[list[KeptFinding], Field(max_length=MAX_FINDINGS)]
    """The vulnerabilities Trivy found, in the order of their canonical JSON."""
    suppressed_findings: Annotated[list[TrivySuppressedFinding], Field(max_length=MAX_FINDINGS)]
    """The findings Trivy hid, each with what hid it, in the order of their canonical JSON."""

    @model_validator(mode="after")
    def _consistent(self) -> TrivyReport:
        if len(self.findings) + len(self.suppressed_findings) > MAX_FINDINGS:
            raise ReportError(
                f"a kept report lists at most {MAX_FINDINGS} findings, found and suppressed together", "over_its_limits"
            )
        if not (ordered(self.results) and ordered(self.findings) and ordered(self.suppressed_findings)):
            raise ValueError("a kept report lists its results and findings in the order of their canonical JSON")
        return self


def _finding(entry: object, package_type: str, target: str | None, what: str) -> dict[str, Any]:
    vulnerability = require_object(entry, what)
    identifier = optional_field(vulnerability, "PkgIdentifier", what)
    purl = optional_field(identifier, "PURL", f"{what} PkgIdentifier") if identifier is not None else None
    status = optional_field(vulnerability, "Status", what)
    if status is None:
        raise ReportError(f"{what} names no Status: Trivy writes one for every finding")
    fixed = require_string(optional_field(vulnerability, "FixedVersion", what) or "", f"{what} FixedVersion")
    path = optional_field(vulnerability, "PkgPath", what) or target or None
    return {
        "vulnerability_id": require_field(vulnerability, "VulnerabilityID", what),
        "related_ids": sorted_unique_strings(optional_field(vulnerability, "VendorIDs", what), f"{what} VendorIDs"),
        "package_type": package_type,
        "package_name": require_field(vulnerability, "PkgName", what),
        "package_url": without_qualifiers(purl, f"{what} PURL"),
        "installed_version": require_field(vulnerability, "InstalledVersion", what),
        "fixed_versions": sorted({part.strip() for part in fixed.split(_FIXED_VERSIONS_SEPARATOR) if part.strip()}),
        "tool_status": status,
        "tool_severity": require_field(vulnerability, "Severity", what),
        "severity_source": optional_field(vulnerability, "SeveritySource", what),
        "locations": [] if path is None else [path],
    }


def _suppressed(entry: object, package_type: str, target: str | None, what: str) -> dict[str, Any]:
    modified = require_object(entry, what)
    closed_keys(modified, _SUPPRESSED_KEYS, what)
    if require_field(modified, "Type", what) != _SUPPRESSED_KIND:
        raise ReportError(f"{what} is not a vulnerability")
    return {
        "finding": _finding(require_field(modified, "Finding", what), package_type, target, f"{what} Finding"),
        "status": require_field(modified, "Status", what),
        "statement": require_field(modified, "Statement", what),
        "source": require_field(modified, "Source", what),
    }


def _operating_system(metadata: dict[str, Any]) -> dict[str, Any] | None:
    found = optional_field(metadata, "OS", "the report's Metadata")
    if found is None:
        return None
    system = require_object(found, "the report's operating system")
    end_of_support = optional_field(system, "EOSL", "the report's operating system")
    if end_of_support is not None and not isinstance(end_of_support, bool):
        raise ReportError("the report's operating system EOSL is not true or false")
    return {
        "family": require_field(system, "Family", "the report's operating system"),
        "name": require_field(system, "Name", "the report's operating system"),
        "end_of_support": end_of_support is True,
    }


def _image(report: dict[str, Any], metadata: dict[str, Any]) -> dict[str, Any]:
    """The configuration digest and platform the report names, each checked against the report's other copies: the
    target's id and the layers the configuration lists."""
    configuration_digest = require_field(metadata, "ImageID", "the report's Metadata")
    if optional_field(report, "ArtifactID", "the trivy report") != configuration_digest:
        raise ReportError("the trivy report's ArtifactID is not the configuration its ImageID names")
    configuration = require_object(
        require_field(metadata, "ImageConfig", "the report's Metadata"), "the image's configuration"
    )
    rootfs = require_object(
        require_field(configuration, "rootfs", "the image's configuration"), "the configuration's rootfs"
    )
    if require_field(rootfs, "diff_ids", "the configuration's rootfs") != optional_field(
        metadata, "DiffIDs", "the report's Metadata"
    ):
        raise ReportError("the layers the trivy report names are not the layers of its image's configuration")
    return {"configuration_digest": configuration_digest, "platform": platform_of(configuration, "the configuration")}


def kept_trivy_image_report(data: bytes) -> dict[str, Any]:
    """The kept form of ``data``, a Trivy report of one platform image as Trivy wrote it. Raises ``ReportError`` for a
    report this reader cannot read whole."""
    report = require_object(
        read_given(data, _WHAT, max_bytes=MAX_GIVEN_BYTES, max_values=MAX_GIVEN_VALUES), "the trivy report"
    )
    closed_keys(report, _REPORT_KEYS, "the trivy report")
    if require_field(report, "SchemaVersion", "the trivy report") != SCHEMA_VERSION:
        raise ReportError(f"the trivy report is not of schema version {SCHEMA_VERSION}")
    if require_field(report, "ArtifactType", "the trivy report") != ARTIFACT_TYPE:
        raise ReportError("the trivy report is not of a container image")
    metadata = require_object(require_field(report, "Metadata", "the trivy report"), "the report's Metadata")
    results: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    suppressed: list[dict[str, Any]] = []
    for number, entry in enumerate(
        require_list_or_empty(optional_field(report, "Results", "the trivy report"), "the report's Results")
    ):
        what = f"result {number}"
        result = require_object(entry, what)
        closed_keys(result, _RESULT_KEYS, what)
        result_class = require_field(result, "Class", what)
        if not isinstance(result_class, str) or result_class not in RESULT_CLASSES:
            raise ReportError(f"{what} is not of the operating system's packages or a language's")
        package_type = require_string(require_field(result, "Type", what), f"{what} Type")
        target = (
            require_string(require_field(result, "Target", what), f"{what} Target")
            if result_class == _LANGUAGE_CLASS
            else None
        )
        listed = "Packages" in result
        packages = require_list_or_empty(optional_field(result, "Packages", what), f"{what} Packages")
        results.append(
            {"result_class": result_class, "type": package_type, "package_count": len(packages) if listed else None}
        )
        for index, finding in enumerate(
            require_list_or_empty(optional_field(result, "Vulnerabilities", what), f"{what} Vulnerabilities")
        ):
            findings.append(_finding(finding, package_type, target, f"{what} vulnerability {index}"))
        modified = require_list_or_empty(
            optional_field(result, "ExperimentalModifiedFindings", what), f"{what} suppressed findings"
        )
        for index, finding in enumerate(modified):
            suppressed.append(_suppressed(finding, package_type, target, f"{what} suppressed finding {index}"))
        check_findings_count(len(findings) + len(suppressed), TOOL)
    tool = require_object(require_field(report, "Trivy", "the trivy report"), "the report's Trivy")
    kept = {
        "apiVersion": API_VERSION,
        "kind": KIND,
        "tool": TOOL,
        "tool_version": require_field(tool, "Version", "the report's Trivy"),
        "report_time": utc_time(require_field(report, "CreatedAt", "the trivy report"), "the report's CreatedAt"),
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
