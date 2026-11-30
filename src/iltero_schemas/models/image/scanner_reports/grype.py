"""Reading a Grype report of a container image (``grype -o json``) and the form a stage keeps it in.

The report lists ``matches``, each a vulnerability Grype found in a package (``artifact``), and ``ignoredMatches``,
those an ignore rule hid, each with the rules it matched (``appliedIgnoreRules``). It names the image it read
(``source.target``): the manifest and configuration it read, each embedded as base64, the manifest's digest
(``manifestDigest``), the configuration's (``imageID``), and the image's layers by their uncompressed digests. It names
the distribution Grype detected (``distro``), its end-of-life warnings (``alertsByPackage``), Grype's version and the
time it wrote the report (``descriptor``), the database it matched against (``descriptor.db``) and every setting it
ran with (``descriptor.configuration``). Grype's report lists no packages: the CycloneDX output of the same run does
(``models.image.package_counts``).

The reader checks what the report embeds before it keeps anything: the manifest hashes to ``manifestDigest`` and names
the configuration, the configuration hashes to ``imageID``, and the configuration's layers are the report's. The kept
report holds the manifest as Grype embedded it, byte for byte, and its digest, but never the configuration, which can
hold the build's environment. It holds the platform the configuration names, the distribution, the distinct
end-of-life warnings, the database's schema version, build time and providers (never its path on the runner), a closed
list of the settings (``grype_configuration``), each finding and each suppressed finding with the rules that hid it.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Annotated, Any, Literal, get_args

from pydantic import Field, ValidationError, model_validator

from iltero_schemas.canonical.common.encoding import digest
from iltero_schemas.models.common.base import API_VERSION, StrictModel, sorted_unique
from iltero_schemas.models.common.fields import BoundedObject, Digest, Timestamp
from iltero_schemas.models.image.package_counts import GRYPE_PACKAGE_URL_TYPES
from iltero_schemas.models.image.scanner_reports.common import (
    KIND,
    MAX_FINDINGS,
    MAX_LOCATIONS,
    ImagePlatform,
    KeptFinding,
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
    read_given,
    refusal,
    string,
    utc_time,
    without_qualifiers,
    words,
)
from iltero_schemas.models.image.scanner_reports.grype_configuration import (
    check_kept_configuration,
    check_source,
    kept_configuration,
)
from iltero_schemas.models.image.scanner_reports.grype_embedded import (
    MAX_EMBEDDED_MANIFEST_LENGTH,
    decoded,
    embedded_image,
    manifest_configuration,
)

TOOL = "grype"
# The name a refusal gives the report.
_WHAT = "the grype report"
# The largest Grype report a reader reads, four times the 11.9 MB Grype wrote for the largest image captured, and the
# values it may hold, four times the 407,716 counted in that report.
MAX_GIVEN_BYTES = 48 * 1024 * 1024
MAX_GIVEN_VALUES = 1_700_000
# The keys of a report of Grype 0.122.1, and of each match; an ignored match also names the rules that hid it. A report
# holding another is refused, as a later release may have changed what it means.
_REPORT_KEYS = frozenset({"matches", "ignoredMatches", "alertsByPackage", "source", "distro", "descriptor"})
_MATCH_KEYS = frozenset({"vulnerability", "relatedVulnerabilities", "matchDetails", "artifact"})
_IGNORED_MATCH_KEYS = _MATCH_KEYS | {"appliedIgnoreRules"}
# The kind of source Grype names for an image, and the program a report names as its writer.
_IMAGE_SOURCE = "image"
_PROGRAM = "grype"
# The kinds of alert Grype writes: an end-of-life warning for a package of a distribution past its end of life. A
# report holding another kind is refused, as a later release may say something the reader does not read.
AlertKind = Literal["distro-eol"]
DISTRIBUTION_END_OF_LIFE_ALERT = "distro-eol"
ALERT_KINDS: frozenset[str] = frozenset(get_args(AlertKind))
# More distinct alerts than a report gives: one image has one distribution.
MAX_ALERTS = 64
# More rules than hide one finding.
MAX_APPLIED_IGNORE_RULES = 64
# More distributions than one names itself like: the captured ones name at most two.
MAX_LIKE_DISTRIBUTIONS = 32
# More providers than a database holds data of: 27 in the database captured.
MAX_PROVIDERS = 256
# More settings than a release adds that this reader does not know.
MAX_UNKNOWN_SETTINGS = 256


class GrypeDistribution(StrictModel):
    """The distribution Grype detected: its name and version, empty when it detected none, and the distributions it
    says this one is like (``ID_LIKE``), null when it detected none."""

    name: TextOrEmpty
    version: TextOrEmpty
    id_like: Annotated[list[Text], Field(max_length=MAX_LIKE_DISTRIBUTIONS)] | None


class GrypeAlert(StrictModel):
    """One kind of alert Grype gave, with the distribution it names; a report lists each once, without its packages."""

    type: AlertKind
    name: TextOrEmpty
    version: TextOrEmpty


class GrypeProvider(StrictModel):
    """One provider whose data the database holds, and when the database's build captured that data, in UTC."""

    name: Text
    captured: Timestamp


class GrypeDatabase(StrictModel):
    """The vulnerability database Grype matched against: its schema version and build time as its status names them,
    where Grype says it was loaded from (``manual import`` for a database Grype imported from an archive), and the
    providers whose data it holds, sorted by name. The database's age is its build time's; each provider's captured
    time says how old that provider's data was when it was built. Grype reads only a valid database, so a kept report
    names only one."""

    schema_version: Text
    built: Timestamp
    valid: Literal[True]
    loaded_from: Text
    providers: Annotated[list[GrypeProvider], Field(max_length=MAX_PROVIDERS)]

    @model_validator(mode="after")
    def _sorted(self) -> GrypeDatabase:
        if not sorted_unique([provider.name for provider in self.providers]):
            raise ValueError("a database names its providers sorted, each once")
        return self


class GrypeSuppressedFinding(StrictModel):
    """A finding an ignore rule hid, with the rules Grype says it matched, as Grype wrote them."""

    finding: KeptFinding
    applied_ignore_rules: Annotated[list[BoundedObject], Field(min_length=1, max_length=MAX_APPLIED_IGNORE_RULES)]


class GrypeReport(StrictModel):
    """A Grype report of one platform image, as a stage keeps it."""

    api_version: Literal["iltero.com/v1"] = Field(alias="apiVersion")
    kind: Literal["ImageScannerReport"]
    tool: Literal["grype"]
    tool_version: Text
    # When Grype says it wrote the report, in UTC.
    report_time: Timestamp
    # The manifest Grype read, as Grype embedded it (base64 of its bytes), and its digest; the digest of the image's
    # configuration the manifest names, and the platform the configuration names.
    manifest: Annotated[str, Field(min_length=1, max_length=MAX_EMBEDDED_MANIFEST_LENGTH)]
    manifest_digest: Digest
    configuration_digest: Digest
    platform: ImagePlatform
    distribution: GrypeDistribution
    alerts: Annotated[list[GrypeAlert], Field(max_length=MAX_ALERTS)]
    database: GrypeDatabase
    # The settings Grype ran with that a kept report holds, in Grype's spelling, and the names of those it does not
    # know, sorted (``grype_configuration``).
    configuration: BoundedObject
    unknown_configuration_keys: Annotated[list[Text], Field(max_length=MAX_UNKNOWN_SETTINGS)]
    # Each in the order of its canonical JSON.
    findings: Annotated[list[KeptFinding], Field(max_length=MAX_FINDINGS)]
    suppressed_findings: Annotated[list[GrypeSuppressedFinding], Field(max_length=MAX_FINDINGS)]

    @model_validator(mode="after")
    def _consistent(self) -> GrypeReport:
        check_kept_configuration(self.configuration)
        try:
            check_source(self.configuration.get("from"))
        except ReportError as error:
            raise ValueError(str(error)) from None
        if not sorted_unique(self.unknown_configuration_keys):
            raise ValueError("a kept report names the settings it does not know sorted, each once")
        if len(self.findings) + len(self.suppressed_findings) > MAX_FINDINGS:
            raise ValueError(f"a kept report lists at most {MAX_FINDINGS} findings, found and suppressed together")
        if not (ordered(self.alerts) and ordered(self.findings) and ordered(self.suppressed_findings)):
            raise ValueError("a kept report lists its alerts and findings in the order of their canonical JSON")
        if len({(alert.type, alert.name, alert.version) for alert in self.alerts}) != len(self.alerts):
            raise ValueError("a kept report names each alert once")
        found = [entry.finding for entry in self.suppressed_findings] + list(self.findings)
        if any(finding.package_type not in GRYPE_PACKAGE_URL_TYPES for finding in found):
            raise ValueError("a kept report names each package by a type this reader knows")
        manifest = decoded(self.manifest, "the kept report's manifest")
        if digest(manifest) != self.manifest_digest:
            raise ValueError("a kept report's manifest digest is the digest of the manifest it holds")
        if manifest_configuration(manifest) != self.configuration_digest:
            raise ValueError("a kept report's configuration digest is the one its manifest names")
        return self


def _finding(match: object, keys: frozenset[str], what: str) -> dict[str, Any]:
    entry = obj(match, what)
    closed_keys(entry, keys, what)
    vulnerability = obj(field(entry, "vulnerability", what), f"{what} vulnerability")
    package = obj(field(entry, "artifact", what), f"{what} artifact")
    fix = obj(field(vulnerability, "fix", f"{what} vulnerability"), f"{what} fix")
    package_type = string(field(package, "type", f"{what} artifact"), f"{what} artifact type")
    if package_type not in GRYPE_PACKAGE_URL_TYPES:
        raise ReportError(f"{what} names a kind of package this reader does not know")
    locations = items(optional(package, "locations", f"{what} artifact"), f"{what} locations")
    if len(locations) > MAX_LOCATIONS:
        raise ReportError(f"{what} names more than {MAX_LOCATIONS} places it found the package at")
    paths = [field(obj(location, f"{what} location"), "path", f"{what} location") for location in locations]
    related = [
        field(obj(other, f"{what} related vulnerability"), "id", f"{what} related vulnerability")
        for other in items(optional(entry, "relatedVulnerabilities", what), f"{what} related vulnerabilities")
    ]
    return {
        "vulnerability_id": field(vulnerability, "id", f"{what} vulnerability"),
        "related_ids": words(related, f"{what} related vulnerability ids"),
        "package_type": package_type,
        "package_name": field(package, "name", f"{what} artifact"),
        "package_url": without_qualifiers(optional(package, "purl", f"{what} artifact"), f"{what} purl"),
        "installed_version": field(package, "version", f"{what} artifact"),
        "fixed_versions": words(optional(fix, "versions", f"{what} fix"), f"{what} fix versions"),
        "tool_status": field(fix, "state", f"{what} fix"),
        "tool_severity": field(vulnerability, "severity", f"{what} vulnerability"),
        # Under ``--by-cve`` the severity stays that of the advisory the match came from, which the namespace names.
        "severity_source": field(vulnerability, "namespace", f"{what} vulnerability"),
        "locations": words([path for path in paths if path != ""], f"{what} location paths"),
    }


def _suppressed(match: object, what: str) -> dict[str, Any]:
    rules = items(field(match, "appliedIgnoreRules", what), f"{what} applied ignore rules")
    return {
        "finding": _finding(match, _IGNORED_MATCH_KEYS, what),
        "applied_ignore_rules": [obj(rule, f"{what} rule") for rule in rules],
    }


def _database(descriptor: Mapping[str, Any]) -> dict[str, Any]:
    database = obj(field(descriptor, "db", "the report's descriptor"), "the report's database")
    status = obj(field(database, "status", "the report's database"), "the database's status")
    if field(status, "valid", "the database's status") is not True:
        raise ReportError("the grype report names a database Grype did not find valid")
    providers = obj(field(database, "providers", "the report's database"), "the database's providers")
    return {
        "schema_version": field(status, "schemaVersion", "the database's status"),
        "built": utc_time(field(status, "built", "the database's status"), "the database's build time"),
        "valid": True,
        "loaded_from": field(status, "from", "the database's status"),
        "providers": [
            {
                "name": name,
                "captured": utc_time(
                    field(obj(providers[name], "a database provider"), "captured", "a database provider"),
                    "a database provider's captured time",
                ),
            }
            for name in sorted(providers)
        ],
    }


def _alerts(report: Mapping[str, Any]) -> list[dict[str, Any]]:
    distinct: dict[tuple[str, str, str], dict[str, Any]] = {}
    for number, entry in enumerate(items(optional(report, "alertsByPackage", _WHAT), "the alerts")):
        for alert in items(field(entry, "alerts", f"alert entry {number}"), f"alert entry {number} alerts"):
            kind = field(alert, "type", f"an alert of entry {number}")
            if kind not in ALERT_KINDS:
                raise ReportError("the grype report holds a kind of alert this reader does not know")
            metadata = obj(field(alert, "metadata", f"an alert of entry {number}"), f"an alert of entry {number}")
            kept = {
                "type": kind,
                "name": field(metadata, "name", "an alert's metadata"),
                "version": field(metadata, "version", "an alert's metadata"),
            }
            distinct[(str(kind), str(kept["name"]), str(kept["version"]))] = kept
    return in_order(list(distinct.values()), TOOL)


def kept_grype_image_report(data: bytes) -> dict[str, Any]:
    """The kept form of ``data``, a Grype report of one platform image as Grype wrote it. Raises ``ReportError`` for a
    report this reader cannot read whole."""
    report = obj(read_given(data, _WHAT, max_bytes=MAX_GIVEN_BYTES, max_values=MAX_GIVEN_VALUES), _WHAT)
    closed_keys(report, _REPORT_KEYS, _WHAT)
    source = obj(field(report, "source", _WHAT), "the report's source")
    if field(source, "type", "the report's source") != _IMAGE_SOURCE:
        raise ReportError("the grype report is not of a container image")
    descriptor = obj(field(report, "descriptor", _WHAT), "the report's descriptor")
    if field(descriptor, "name", "the report's descriptor") != _PROGRAM:
        raise ReportError("the grype report does not name Grype as its writer")
    echo = obj(field(descriptor, "configuration", "the report's descriptor"), "the report's configuration")
    check_source(echo.get("from"))
    matches = items(field(report, "matches", _WHAT), "the report's matches")
    ignored = items(optional(report, "ignoredMatches", _WHAT), "the report's ignored matches")
    check_findings_count(len(matches) + len(ignored), TOOL)
    configuration, unknown = kept_configuration(echo)
    distribution = obj(field(report, "distro", _WHAT), "the report's distribution")
    id_like = optional(distribution, "idLike", "the report's distribution")
    kept = {
        "apiVersion": API_VERSION,
        "kind": KIND,
        "tool": TOOL,
        "tool_version": field(descriptor, "version", "the report's descriptor"),
        "report_time": utc_time(field(descriptor, "timestamp", "the report's descriptor"), "the report's timestamp"),
        **embedded_image(obj(field(source, "target", "the report's source"), "the report's image")),
        "distribution": {
            "name": field(distribution, "name", "the report's distribution"),
            "version": field(distribution, "version", "the report's distribution"),
            "id_like": None if id_like is None else words(id_like, "the distribution's idLike"),
        },
        "alerts": _alerts(report),
        "database": _database(descriptor),
        "configuration": configuration,
        "unknown_configuration_keys": unknown,
        "findings": in_order(
            [_finding(match, _MATCH_KEYS, f"match {number}") for number, match in enumerate(matches)], TOOL
        ),
        "suppressed_findings": in_order(
            [_suppressed(match, f"ignored match {number}") for number, match in enumerate(ignored)], TOOL
        ),
    }
    return kept_form(GrypeReport, _WHAT, kept)


def read_grype_image_report(document: object) -> GrypeReport:
    """``document``, a kept Grype report, validated. Raises ``ReportError`` otherwise."""
    try:
        return GrypeReport.model_validate(document)
    except ValidationError as error:
        raise refusal(_WHAT, error) from None
