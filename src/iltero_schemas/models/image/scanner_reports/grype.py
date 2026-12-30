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

Beside a match's vulnerability and its related vulnerabilities, Grype can list exploit data: the entries of CISA's
Known Exploited Vulnerabilities catalog (``knownExploited``) and the Exploit Prediction Scoring System scores
(``epss``) its database holds, each naming a CVE id. An entry can name a CVE id that the match names nowhere else, so a
finding keeps those ids (``other_cve_ids``). The entries themselves, their dates and their scores are not kept.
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
    in_order,
    kept_form,
    optional_field,
    ordered,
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

__all__ = [
    "ALERT_KINDS",
    "AlertKind",
    "DISTRIBUTION_END_OF_LIFE_ALERT",
    "GrypeAlert",
    "GrypeDatabase",
    "GrypeDistribution",
    "GrypeFinding",
    "GrypeProvider",
    "GrypeReport",
    "GrypeSuppressedFinding",
    "MAX_ALERTS",
    "MAX_APPLIED_IGNORE_RULES",
    "MAX_GIVEN_BYTES",
    "MAX_GIVEN_VALUES",
    "MAX_LIKE_DISTRIBUTIONS",
    "MAX_OTHER_CVE_IDS",
    "MAX_PROVIDERS",
    "MAX_UNKNOWN_SETTINGS",
    "TOOL",
    "kept_grype_image_report",
    "read_grype_image_report",
]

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
# More other CVE ids than one finding's exploit data names: one advisory can cover many CVE ids. Captured findings name
# at most three.
MAX_OTHER_CVE_IDS = 1_024
# The lists of exploit data Grype writes beside a match; each entry names a CVE id.
_EXPLOIT_DATA_FIELDS = ("epss", "knownExploited")
# More settings than a release adds that this reader does not know.
MAX_UNKNOWN_SETTINGS = 256


class GrypeDistribution(StrictModel):
    """The distribution Grype detected: its name and version, empty when it detected none, and the distributions it says
    this one is like (its report's ``idLike`` list), null when Grype gave no such list."""

    name: TextOrEmpty
    """The name of the distribution Grype detected; empty when it detected none."""
    version: TextOrEmpty
    """The version of the distribution Grype detected; empty when it detected none."""
    id_like: Annotated[list[Text], Field(max_length=MAX_LIKE_DISTRIBUTIONS)] | None
    """The names of the distributions Grype says this one is like, from its report's ``idLike`` list, sorted, each
    once; null when Grype gave no such list."""


class GrypeAlert(StrictModel):
    """One kind of alert Grype gave, with the distribution it names; a report lists each once, without its packages."""

    type: AlertKind
    """The kind of alert: always ``distro-eol``, a warning that the distribution is past its end of life; a report with
    another kind is refused."""
    name: TextOrEmpty
    """The name of the distribution the alert is about."""
    version: TextOrEmpty
    """The version of the distribution the alert is about."""


class GrypeProvider(StrictModel):
    """One provider whose data the database holds, and when the database's build captured that data, in UTC."""

    name: Text
    """The name of the provider whose vulnerability data the database holds."""
    captured: Timestamp
    """When the database's build captured this provider's data, in UTC."""


class GrypeDatabase(StrictModel):
    """The vulnerability database Grype matched against: its schema version and build time as its status names them,
    where Grype says it was loaded from (``manual import`` for a database Grype imported from an archive), and the
    providers whose data it holds, sorted by name. The database's age is its build time's; each provider's captured
    time says how old that provider's data was when it was built. Grype reads only a valid database, so a kept report
    names only one."""

    schema_version: Text
    """The schema version of the vulnerability database, as Grype's status names it."""
    built: Timestamp
    """When the database was built, in UTC."""
    valid: Literal[True]
    """Always true: Grype found the database valid, and a report that names a database Grype did not find valid is
    refused."""
    loaded_from: Text
    """Where Grype says the database was loaded from, such as ``manual import`` for one imported from an archive."""
    providers: Annotated[list[GrypeProvider], Field(max_length=MAX_PROVIDERS)]
    """The providers whose data the database holds, sorted by name, each once."""

    @model_validator(mode="after")
    def _sorted(self) -> GrypeDatabase:
        if not sorted_unique([provider.name for provider in self.providers]):
            raise ValueError("a database names its providers sorted, each once")
        return self


class GrypeFinding(KeptFinding):
    """One vulnerability Grype found in one package, as a kept report holds it."""

    other_cve_ids: Annotated[list[Text], Field(max_length=MAX_OTHER_CVE_IDS)]
    """The CVE ids, as Grype wrote them, that only its exploit data for the finding names (the ``knownExploited`` and
    ``epss`` entries of the vulnerability and of its related vulnerabilities): each is neither the finding's own id nor
    one of its related ids. Sorted, each once, and empty when there is none. An id here can be another vulnerability
    that the same advisory covers: it is not another name of this finding's vulnerability, and an exception that names
    it does not cover the finding. An id here does not say that a vulnerability is known to be exploited, and an empty
    list does not say that none is."""

    @model_validator(mode="after")
    def _other_ids_only(self) -> GrypeFinding:
        if not sorted_unique(self.other_cve_ids):
            raise ValueError("a finding lists its other CVE ids sorted, each once")
        if {self.vulnerability_id, *self.related_ids} & set(self.other_cve_ids):
            raise ValueError("a finding's other CVE ids are neither its own id nor its related ids")
        return self


class GrypeSuppressedFinding(StrictModel):
    """A finding an ignore rule hid, with the rules Grype says it matched, as Grype wrote them."""

    finding: GrypeFinding
    """The finding that an ignore rule hid."""
    applied_ignore_rules: Annotated[list[BoundedObject], Field(min_length=1, max_length=MAX_APPLIED_IGNORE_RULES)]
    """The ignore rules Grype says matched the finding, as Grype wrote them; at least one."""


class GrypeReport(StrictModel):
    """A Grype report of one platform image, as a stage keeps it."""

    api_version: Literal["iltero.com/v1"] = Field(alias="apiVersion")
    """The version of the document format; always ``iltero.com/v1``."""
    kind: Literal["ImageScannerReport"]
    """Always ``ImageScannerReport``, which names this kind of document."""
    tool: Literal["grype"]
    """Always ``grype``, the scanner that wrote the report."""
    tool_version: Text
    """The version of Grype that wrote the report."""
    report_time: Timestamp
    """When Grype says it wrote the report, in UTC."""
    manifest: Annotated[str, Field(min_length=1, max_length=MAX_EMBEDDED_MANIFEST_LENGTH)]
    """The image manifest Grype read, as Grype embedded it (base64 of its bytes)."""
    manifest_digest: Digest
    """The digest of the image manifest Grype read."""
    configuration_digest: Digest
    """The digest of the image configuration that the manifest names."""
    platform: ImagePlatform
    """The platform the image's configuration names."""
    distribution: GrypeDistribution
    """The distribution Grype detected in the image."""
    alerts: Annotated[list[GrypeAlert], Field(max_length=MAX_ALERTS)]
    """The distinct alerts Grype gave, without the packages they were about; each once, in the order of their canonical
    JSON."""
    database: GrypeDatabase
    """The vulnerability database Grype matched against."""
    configuration: BoundedObject
    """The values of the settings Grype ran with that can change what it matches, reports, hides or reads, such as
    ``only-fixed``, ``ignore``, ``vex-documents`` and ``from``, in Grype's spelling, as the report's configuration
    gives them. Settings that change none of these, such as how Grype prints or where it keeps its database, are
    not kept."""
    unknown_configuration_keys: Annotated[list[Text], Field(max_length=MAX_UNKNOWN_SETTINGS)]
    """The names of the settings in the report's configuration that the contract package does not know; sorted, each
    once."""
    findings: Annotated[list[GrypeFinding], Field(max_length=MAX_FINDINGS)]
    """The vulnerabilities Grype found, each in one package, in the order of their canonical JSON."""
    suppressed_findings: Annotated[list[GrypeSuppressedFinding], Field(max_length=MAX_FINDINGS)]
    """The findings an ignore rule hid, each with the rules that hid it, in the order of their canonical JSON."""

    @model_validator(mode="after")
    def _consistent(self) -> GrypeReport:
        check_kept_configuration(self.configuration)
        check_source(self.configuration.get("from"))
        if not sorted_unique(self.unknown_configuration_keys):
            raise ValueError("a kept report names the settings it does not know sorted, each once")
        if len(self.findings) + len(self.suppressed_findings) > MAX_FINDINGS:
            raise ReportError(
                f"a kept report lists at most {MAX_FINDINGS} findings, found and suppressed together", "over_its_limits"
            )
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


def _exploit_data_ids(vulnerabilities: list[dict[str, Any]], what: str) -> list[str]:
    """The CVE ids the exploit data of ``vulnerabilities``, those of one match, names, sorted, each once."""
    named = [
        require_field(entry, "cve", f"{what} exploit data entry in {field}")
        for vulnerability in vulnerabilities
        for field in _EXPLOIT_DATA_FIELDS
        for entry in require_list_or_empty(
            optional_field(vulnerability, field, what), f"{what} exploit data list {field}"
        )
    ]
    return sorted_unique_strings(named, f"{what} exploit data CVE ids")


def _finding(match: object, keys: frozenset[str], what: str) -> dict[str, Any]:
    entry = require_object(match, what)
    closed_keys(entry, keys, what)
    vulnerability = require_object(require_field(entry, "vulnerability", what), f"{what} vulnerability")
    package = require_object(require_field(entry, "artifact", what), f"{what} artifact")
    fix = require_object(require_field(vulnerability, "fix", f"{what} vulnerability"), f"{what} fix")
    package_type = require_string(require_field(package, "type", f"{what} artifact"), f"{what} artifact type")
    if package_type not in GRYPE_PACKAGE_URL_TYPES:
        raise ReportError(f"{what} names a kind of package this reader does not know")
    locations = require_list_or_empty(optional_field(package, "locations", f"{what} artifact"), f"{what} locations")
    if len(locations) > MAX_LOCATIONS:
        raise ReportError(f"{what} names more than {MAX_LOCATIONS} places it found the package at", "over_its_limits")
    paths = [
        require_field(require_object(location, f"{what} location"), "path", f"{what} location")
        for location in locations
    ]
    related = [
        require_object(other, f"{what} related vulnerability")
        for other in require_list_or_empty(
            optional_field(entry, "relatedVulnerabilities", what), f"{what} related vulnerabilities"
        )
    ]
    identifier = require_field(vulnerability, "id", f"{what} vulnerability")
    related_ids = sorted_unique_strings(
        [require_field(other, "id", f"{what} related vulnerability") for other in related],
        f"{what} related vulnerability ids",
    )
    return {
        "vulnerability_id": identifier,
        "related_ids": related_ids,
        "other_cve_ids": [
            cve
            for cve in _exploit_data_ids([vulnerability, *related], what)
            if cve != identifier and cve not in related_ids
        ],
        "package_type": package_type,
        "package_name": require_field(package, "name", f"{what} artifact"),
        "package_url": without_qualifiers(optional_field(package, "purl", f"{what} artifact"), f"{what} purl"),
        "installed_version": require_field(package, "version", f"{what} artifact"),
        "fixed_versions": sorted_unique_strings(optional_field(fix, "versions", f"{what} fix"), f"{what} fix versions"),
        "tool_status": require_field(fix, "state", f"{what} fix"),
        "tool_severity": require_field(vulnerability, "severity", f"{what} vulnerability"),
        # Under ``--by-cve`` the severity stays that of the advisory the match came from, which the namespace names.
        "severity_source": require_field(vulnerability, "namespace", f"{what} vulnerability"),
        "locations": sorted_unique_strings([path for path in paths if path != ""], f"{what} location paths"),
    }


def _suppressed(match: object, what: str) -> dict[str, Any]:
    rules = require_list_or_empty(require_field(match, "appliedIgnoreRules", what), f"{what} applied ignore rules")
    return {
        "finding": _finding(match, _IGNORED_MATCH_KEYS, what),
        "applied_ignore_rules": [require_object(rule, f"{what} rule") for rule in rules],
    }


def _database(descriptor: Mapping[str, Any]) -> dict[str, Any]:
    database = require_object(require_field(descriptor, "db", "the report's descriptor"), "the report's database")
    status = require_object(require_field(database, "status", "the report's database"), "the database's status")
    if require_field(status, "valid", "the database's status") is not True:
        raise ReportError("the grype report names a database Grype did not find valid")
    providers = require_object(
        require_field(database, "providers", "the report's database"), "the database's providers"
    )
    return {
        "schema_version": require_field(status, "schemaVersion", "the database's status"),
        "built": utc_time(require_field(status, "built", "the database's status"), "the database's build time"),
        "valid": True,
        "loaded_from": require_field(status, "from", "the database's status"),
        "providers": [
            {
                "name": name,
                "captured": utc_time(
                    require_field(
                        require_object(providers[name], "a database provider"), "captured", "a database provider"
                    ),
                    "a database provider's captured time",
                ),
            }
            for name in sorted(providers)
        ],
    }


def _alerts(report: Mapping[str, Any]) -> list[dict[str, Any]]:
    distinct: dict[tuple[str, str, str], dict[str, Any]] = {}
    for number, entry in enumerate(
        require_list_or_empty(optional_field(report, "alertsByPackage", _WHAT), "the alerts")
    ):
        for alert in require_list_or_empty(
            require_field(entry, "alerts", f"alert entry {number}"), f"alert entry {number} alerts"
        ):
            kind = require_field(alert, "type", f"an alert of entry {number}")
            if not isinstance(kind, str) or kind not in ALERT_KINDS:
                raise ReportError("the grype report holds a kind of alert this reader does not know")
            metadata = require_object(
                require_field(alert, "metadata", f"an alert of entry {number}"), f"an alert of entry {number}"
            )
            kept = {
                "type": kind,
                "name": require_field(metadata, "name", "an alert's metadata"),
                "version": require_field(metadata, "version", "an alert's metadata"),
            }
            distinct[(str(kind), str(kept["name"]), str(kept["version"]))] = kept
    return in_order(list(distinct.values()), TOOL)


def kept_grype_image_report(data: bytes) -> dict[str, Any]:
    """The kept form of ``data``, a Grype report of one platform image as Grype wrote it. Raises ``ReportError`` for a
    report this reader cannot read whole."""
    report = require_object(read_given(data, _WHAT, max_bytes=MAX_GIVEN_BYTES, max_values=MAX_GIVEN_VALUES), _WHAT)
    closed_keys(report, _REPORT_KEYS, _WHAT)
    source = require_object(require_field(report, "source", _WHAT), "the report's source")
    if require_field(source, "type", "the report's source") != _IMAGE_SOURCE:
        raise ReportError("the grype report is not of a container image")
    descriptor = require_object(require_field(report, "descriptor", _WHAT), "the report's descriptor")
    if require_field(descriptor, "name", "the report's descriptor") != _PROGRAM:
        raise ReportError("the grype report does not name Grype as its writer")
    echo = require_object(
        require_field(descriptor, "configuration", "the report's descriptor"), "the report's configuration"
    )
    check_source(echo.get("from"))
    matches = require_list_or_empty(require_field(report, "matches", _WHAT), "the report's matches")
    ignored = require_list_or_empty(optional_field(report, "ignoredMatches", _WHAT), "the report's ignored matches")
    check_findings_count(len(matches) + len(ignored), TOOL)
    configuration, unknown = kept_configuration(echo)
    distribution = require_object(require_field(report, "distro", _WHAT), "the report's distribution")
    id_like = optional_field(distribution, "idLike", "the report's distribution")
    kept = {
        "apiVersion": API_VERSION,
        "kind": KIND,
        "tool": TOOL,
        "tool_version": require_field(descriptor, "version", "the report's descriptor"),
        "report_time": utc_time(
            require_field(descriptor, "timestamp", "the report's descriptor"), "the report's timestamp"
        ),
        **embedded_image(require_object(require_field(source, "target", "the report's source"), "the report's image")),
        "distribution": {
            "name": require_field(distribution, "name", "the report's distribution"),
            "version": require_field(distribution, "version", "the report's distribution"),
            "id_like": None if id_like is None else sorted_unique_strings(id_like, "the distribution's idLike"),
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
