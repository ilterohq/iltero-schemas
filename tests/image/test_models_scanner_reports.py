"""The read-time rules of the container image scanner report readers that a vector of the folder does not show alone:
the limits, the field caps, the kept form's own checks, the reader table, and the tables the rules read."""

from __future__ import annotations

import base64
import json
from typing import Annotated, Any, cast

import pytest
from pydantic import BaseModel, Field, ValidationError

from iltero_schemas.canonical.common.encoding import canonical_bytes, digest
from iltero_schemas.compiler.limits import OBSERVATIONS_MAX_BYTES, OBSERVATIONS_MAX_DEPTH
from iltero_schemas.models.image.distributions import DISTRIBUTIONS
from iltero_schemas.models.image.package_counts import GRYPE_PACKAGE_URL_TYPES, LANGUAGE_PACKAGE_TYPES, PackageCounts
from iltero_schemas.models.image.scanner_reports import grype, trivy
from iltero_schemas.models.image.scanner_reports.common import (
    MAX_FINDINGS,
    MAX_FIXED_VERSIONS,
    MAX_LOCATIONS,
    MAX_RELATED_IDS,
    ReportError,
    read_given,
    refusal,
    utc_time,
    without_qualifiers,
)
from iltero_schemas.models.image.scanner_reports.grype import (
    MAX_OTHER_CVE_IDS,
    read_grype_image_report,
)
from iltero_schemas.models.image.scanner_reports.grype_configuration import check_kept_configuration, kept_configuration
from iltero_schemas.models.image.scanner_reports.grype_embedded import MAX_EMBEDDED_MANIFEST_LENGTH
from iltero_schemas.models.image.scanner_reports.readers import (
    IMAGE_SCANNER_REPORT_READERS,
    kept_image_report,
    read_kept_image_report,
)
from iltero_schemas.models.image.scanner_reports.trivy import read_trivy_image_report
from iltero_schemas.models.image.scanner_reports.trivy_database import read_trivy_database_metadata
from iltero_schemas.models.image.scanner_tools import IMAGE_SCANNER_TOOLS
from iltero_schemas.models.image.sent_document_limits import KEPT_SCANNER_REPORT_LIMITS
from iltero_schemas.models.image.vulnerability_findings import finding_in_contract_words
from iltero_schemas.redaction.common.paths import parse_path
from iltero_schemas.redaction.common.policy import BUILT_IN_REDACTION_POLICY, RedactionPolicy
from tests.conftest import VECTORS

# The sizes measured on the largest image captured, which every cap is at least four times.
MEASURED_TRIVY_BYTES, MEASURED_TRIVY_VALUES = 18_380_223, 294_101
MEASURED_GRYPE_BYTES, MEASURED_GRYPE_VALUES = 11_900_318, 407_716
MEASURED_FINDINGS = 3_035
MEASURED_KEPT_BYTES, MEASURED_KEPT_VALUES = 1_648_669, 65_587


FOLDER = VECTORS / "scanner_reports" / "image"


def _given(name: str) -> Any:
    return json.loads((FOLDER / "given" / name).read_bytes())


def _kept(name: str) -> Any:
    return json.loads((FOLDER / "kept" / name).read_bytes())


def _bytes(document: Any) -> bytes:
    return json.dumps(document).encode("utf-8")


def test_every_scanner_of_a_container_image_has_a_report_reader() -> None:
    assert set(IMAGE_SCANNER_REPORT_READERS) == set(IMAGE_SCANNER_TOOLS)


def test_every_cap_is_at_least_four_times_the_largest_capture() -> None:
    assert trivy.MAX_GIVEN_BYTES >= 4 * MEASURED_TRIVY_BYTES and trivy.MAX_GIVEN_VALUES >= 4 * MEASURED_TRIVY_VALUES
    assert grype.MAX_GIVEN_BYTES >= 4 * MEASURED_GRYPE_BYTES and grype.MAX_GIVEN_VALUES >= 4 * MEASURED_GRYPE_VALUES
    assert MAX_FINDINGS >= 4 * MEASURED_FINDINGS
    assert KEPT_SCANNER_REPORT_LIMITS.max_bytes >= 4 * MEASURED_KEPT_BYTES
    assert KEPT_SCANNER_REPORT_LIMITS.max_values >= 4 * MEASURED_KEPT_VALUES


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"{}" + b" " * 256, "larger than documents of its kind may be"),
        (b"[" + b"1," * 40 + b"1]", "holds more values than documents of its kind may"),
        (b'{"a": 1}{"a": 1}', "not strict JSON with one value and nothing after it"),
    ],
    ids=["over the byte cap", "over the value cap", "two documents"],
)
def test_a_given_report_over_a_cap_or_with_data_after_it_is_refused_whole(data: bytes, message: str) -> None:
    with pytest.raises(ReportError, match=message):
        read_given(data, "trivy", max_bytes=256, max_values=32)


def _trivy_with(vulnerabilities: list[dict[str, Any]]) -> bytes:
    report = _given("osrelease_only_trivy.json")
    report["Results"] = [{"Class": "os-pkgs", "Type": "debian", "Vulnerabilities": vulnerabilities}]
    return _bytes(report)


def _vulnerability(**changes: Any) -> dict[str, Any]:
    entry = {
        "VulnerabilityID": "CVE-2026-0001",
        "PkgName": "openssl",
        "InstalledVersion": "1.0",
        "Status": "affected",
        "Severity": "HIGH",
    }
    return entry | changes


def test_a_trivy_report_of_more_findings_than_the_maximum_is_refused_whole() -> None:
    at_the_maximum = [_vulnerability(VulnerabilityID=f"CVE-2026-{number}") for number in range(MAX_FINDINGS)]
    assert len(trivy.kept_trivy_image_report(_trivy_with(at_the_maximum))["findings"]) == MAX_FINDINGS
    with pytest.raises(ReportError, match=f"lists more than {MAX_FINDINGS} findings") as refused:
        trivy.kept_trivy_image_report(_trivy_with([*at_the_maximum, _vulnerability()]))
    assert refused.value.reason == "over_its_limits"


def test_a_grype_report_of_more_findings_than_the_maximum_is_refused_before_it_is_read() -> None:
    report = _given("osrelease_only_grype.json")
    report["matches"] = [{}] * MAX_FINDINGS
    report["ignoredMatches"] = [{}]
    with pytest.raises(ReportError, match=f"lists more than {MAX_FINDINGS} findings") as refused:
        grype.kept_grype_image_report(_bytes(report))
    assert refused.value.reason == "over_its_limits"


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"VendorIDs": [f"GHSA-{number}" for number in range(MAX_RELATED_IDS + 1)]}, "related_ids lists more items"),
        ({"FixedVersion": ", ".join(str(number) for number in range(MAX_FIXED_VERSIONS + 1))}, "fixed_versions lists"),
        ({"PkgPath": "a" * 2049}, "locations.0 is longer than a kept report holds"),
        ({"SeveritySource": "nvd‮"}, "severity_source must not contain control characters"),
    ],
    ids=["related ids", "fixed versions", "location", "bidirectional character"],
)
def test_a_trivy_finding_over_a_field_cap_or_with_a_control_character_refuses_the_report(
    changes: dict[str, Any], message: str
) -> None:
    with pytest.raises(ReportError, match=message) as refused:
        trivy.kept_trivy_image_report(_trivy_with([_vulnerability(**changes)]))
    # A list longer than a kept report holds is over its limits; a text that is too long or has a control character is
    # not a document of its kind.
    assert refused.value.reason == ("over_its_limits" if "lists" in message else "not_a_document_of_its_kind")


def test_a_grype_match_found_at_more_places_than_a_report_holds_refuses_it() -> None:
    report = _given("alpine310_grype.json")
    report["matches"][0]["artifact"]["locations"] = [{"path": "/lib"}] * (MAX_LOCATIONS + 1)
    with pytest.raises(ReportError, match=f"more than {MAX_LOCATIONS} places") as refused:
        grype.kept_grype_image_report(_bytes(report))
    assert refused.value.reason == "over_its_limits"


def test_trivys_fixed_versions_are_split_sorted_and_named_once() -> None:
    kept = trivy.kept_trivy_image_report(_trivy_with([_vulnerability(FixedVersion="3.1.0, 2.0.1, 3.1.0")]))
    assert kept["findings"][0]["fixed_versions"] == ["2.0.1", "3.1.0"]


def test_a_finding_with_no_severity_source_or_path_keeps_null() -> None:
    (finding,) = trivy.kept_trivy_image_report(_trivy_with([_vulnerability()]))["findings"]
    assert (finding["severity_source"], finding["locations"], finding["package_url"]) == (None, [], None)


@pytest.mark.parametrize(
    ("written", "kept"),
    [
        ("2026-11-25T19:18:12.281723-05:00", "2026-11-26T00:18:12.281723Z"),
        ("2026-11-25T06:22:21Z", "2026-11-25T06:22:21Z"),
        ("2026-11-25T23:30:00+02:00", "2026-11-25T21:30:00Z"),
        ("2026-11-25T06:22:21.123456789Z", "2026-11-25T06:22:21.123456789Z"),
    ],
)
def test_a_time_a_scanner_writes_is_kept_in_utc_with_its_fraction_as_written(written: str, kept: str) -> None:
    assert utc_time(written, "a time") == kept


@pytest.mark.parametrize("written", ["2026-11-25T19:18:12", "2026-02-30T00:00:00Z", 1764000000])
def test_a_time_with_no_offset_or_no_real_date_is_refused(written: object) -> None:
    with pytest.raises(ReportError, match="a time"):
        utc_time(written, "a time")


def test_a_package_url_is_kept_without_its_qualifiers_and_with_its_subpath() -> None:
    assert without_qualifiers("pkg:apk/alpine/musl@1.2?arch=x86_64&distro=3.10", "x") == "pkg:apk/alpine/musl@1.2"
    assert without_qualifiers("pkg:golang/a/b@v1?type=module#sub/path", "x") == "pkg:golang/a/b@v1#sub/path"
    assert without_qualifiers("", "x") is None


def test_a_trivy_operating_system_with_no_end_of_support_flag_is_not_past_its_end_of_support() -> None:
    assert _kept("wolfi_base_trivy.json")["operating_system"]["end_of_support"] is False
    assert _kept("alpine310_trivy.json")["operating_system"]["end_of_support"] is True


def test_a_kept_grype_report_keeps_the_manifest_grype_embedded_byte_for_byte() -> None:
    given, kept = _given("osrelease_only_grype.json"), _kept("osrelease_only_grype.json")
    assert kept["manifest"] == given["source"]["target"]["manifest"]
    assert digest(base64.b64decode(kept["manifest"])) == kept["manifest_digest"]
    assert "config" not in json.dumps(kept["platform"]) and "cache-dir" not in json.dumps(kept)


@pytest.mark.parametrize(
    ("pointer", "value", "message"),
    [
        ("manifest_digest", "sha256:" + "0" * 64, "manifest digest is the digest of the manifest it holds"),
        ("configuration_digest", "sha256:" + "0" * 64, "configuration digest is the one its manifest names"),
        ("manifest", "not base64!", "manifest is not base64"),
        ("manifest", "é", "manifest is not base64"),
        ("unknown_configuration_keys", ["z", "a"], "sorted, each once"),
    ],
)
def test_a_kept_grype_report_whose_own_values_disagree_is_refused(pointer: str, value: Any, message: str) -> None:
    kept = _kept("osrelease_only_grype.json") | {pointer: value}
    with pytest.raises(ReportError, match=message):
        read_grype_image_report(kept)


def test_a_kept_grype_report_of_a_container_engine_or_with_another_setting_kept_is_refused() -> None:
    kept = _kept("osrelease_only_grype.json")
    with pytest.raises(ReportError, match="a container engine holds"):
        read_grype_image_report(kept | {"configuration": kept["configuration"] | {"from": ["docker"]}})
    with pytest.raises(ReportError, match="only the settings its list names"):
        read_grype_image_report(kept | {"configuration": kept["configuration"] | {"pretty": True}})


def test_the_echo_keeps_only_its_listed_settings_and_names_the_settings_it_does_not_know() -> None:
    echo = _given("osrelease_only_grype.json")["descriptor"]["configuration"]
    kept, unknown = kept_configuration(echo | {"later-filter": True, "db": echo["db"] | {"later-check": False}})
    assert unknown == ["db.later-check", "later-filter"]
    assert kept["db"] == {"auto-update": False, "validate-by-hash-on-start": True}
    assert "cache-dir" not in json.dumps(kept)
    check_kept_configuration(kept)
    with pytest.raises(ValueError, match="only the listed keys of each section"):
        check_kept_configuration(kept | {"db": {"cache-dir": "/runner"}})


def test_a_report_read_back_is_refused_when_it_is_not_the_entry_or_over_the_limit() -> None:
    data = (FOLDER / "kept" / "wolfi_base_trivy.json").read_bytes()
    with pytest.raises(ReportError, match="not the file its register entry names"):
        read_kept_image_report(
            data, size_bytes=len(data), named_digest="sha256:" + "0" * 64, policy=BUILT_IN_REDACTION_POLICY
        )
    large = b" " * (KEPT_SCANNER_REPORT_LIMITS.max_bytes + 1)
    with pytest.raises(ReportError, match="larger than documents of its kind may be"):
        read_kept_image_report(
            large, size_bytes=len(large), named_digest=digest(large), policy=BUILT_IN_REDACTION_POLICY
        )


def test_a_document_of_no_image_scanner_is_not_a_kept_report() -> None:
    data = canonical_bytes(_kept("wolfi_base_trivy.json") | {"tool": "checkov"})
    with pytest.raises(ReportError, match="not a kept report of a scanner of a container image"):
        read_kept_image_report(data, size_bytes=len(data), named_digest=digest(data), policy=BUILT_IN_REDACTION_POLICY)


@pytest.mark.parametrize(
    ("name", "path", "message"),
    [
        ("wolfi_base_trivy.json", "tool_version", "the kept report holds a value or a key the record's redaction"),
        ("osrelease_only_grype.json", "schemaVersion", "the manifest the kept Grype report holds holds a value"),
    ],
    ids=["the kept report", "the manifest a grype report holds"],
)
def test_a_kept_report_the_records_redaction_policy_would_hide_anything_in_is_refused(
    name: str, path: str, message: str
) -> None:
    data = (FOLDER / "kept" / name).read_bytes()
    policy = RedactionPolicy((parse_path(path),), ())
    with pytest.raises(ReportError, match=message):
        read_kept_image_report(data, size_bytes=len(data), named_digest=digest(data), policy=policy)


def test_a_kept_trivy_report_lists_its_entries_in_canonical_order() -> None:
    kept = _kept("distroless_static_trivy.json")
    with pytest.raises(ReportError, match="in the order of their canonical JSON"):
        read_trivy_image_report(kept | {"findings": list(reversed(kept["findings"]))})


def test_each_kind_of_package_grype_matched_in_the_vectors_maps_to_the_package_url_type_it_names() -> None:
    for path in sorted((FOLDER / "kept").glob("*_grype.json")):
        for finding in json.loads(path.read_bytes())["findings"]:
            assert finding["package_url"].startswith(f"pkg:{GRYPE_PACKAGE_URL_TYPES[finding['package_type']]}/")


def test_the_operating_system_package_types_are_never_a_languages() -> None:
    assert not {"alpm", "apk", "deb", "generic", "rpm"} & LANGUAGE_PACKAGE_TYPES


def test_every_distribution_of_the_table_has_data_in_the_database_captured() -> None:
    providers = {provider["name"] for provider in _kept("alpine310_grype.json")["database"]["providers"]}
    assert {row.grype_provider for row in DISTRIBUTIONS.values()} <= providers
    assert {"eol"} <= providers


def test_kept_report_gives_the_canonical_bytes_of_the_kept_form() -> None:
    given = (FOLDER / "given" / "mageia9_trivy.json").read_bytes()
    assert kept_image_report("trivy", given) == (FOLDER / "kept" / "mageia9_trivy.json").read_bytes()


def test_a_distributions_own_package_type_is_an_operating_systems() -> None:
    assert {row.package_url_type for row in DISTRIBUTIONS.values()} == {"alpm", "apk", "deb"}
    assert not {row.package_url_type for row in DISTRIBUTIONS.values()} & LANGUAGE_PACKAGE_TYPES


def test_an_os_release_with_only_generic_packages_counts_none_of_its_distributions_own_type() -> None:
    counts = PackageCounts.model_validate(_kept("only_generic_packages_package_counts.json"))
    assert counts.operating_system is not None and counts.operating_system.id == "debian"
    assert counts.count_of(DISTRIBUTIONS["debian"].package_url_type) == 0
    assert counts.count_of("generic") == 1 and "generic" not in LANGUAGE_PACKAGE_TYPES


def test_a_trivy_result_that_lists_no_packages_keeps_no_count_rather_than_zero() -> None:
    not_listed = _kept("packages_not_listed_trivy.json")
    assert not_listed["results"][0]["package_count"] is None and len(not_listed["findings"]) == 1
    assert _kept("wolfi_base_trivy.json")["results"][0]["package_count"] == 19
    assert _kept("osrelease_only_trivy.json")["results"] == []


def test_a_language_package_with_no_path_of_its_own_is_found_at_its_results_target() -> None:
    report = _given("osrelease_only_trivy.json")
    report["Results"] = [{"Target": "usr/bin/app", "Class": "lang-pkgs", "Type": "gobinary", "Packages": []}]
    report["Results"][0]["Vulnerabilities"] = [_vulnerability(), _vulnerability(VulnerabilityID="CVE-2", PkgPath="b")]
    findings = trivy.kept_trivy_image_report(_bytes(report))["findings"]
    assert sorted(finding["locations"] for finding in findings) == [["b"], ["usr/bin/app"]]


def test_every_place_grype_found_a_package_at_is_kept_sorted_each_once() -> None:
    report = _given("alpine310_grype.json")
    report["matches"][0]["artifact"]["locations"] = [{"path": "/b"}, {"path": "/a"}, {"path": "/b"}]
    findings = grype.kept_grype_image_report(_bytes(report))["findings"]
    assert ["/a", "/b"] in [finding["locations"] for finding in findings]


def _with_exploit_data(related: dict[str, Any] | None = None, /, **lists: Any) -> dict[str, Any]:
    """The first match of the Wolfi sample as Grype wrote it, its exploit data replaced by ``lists`` and that of its one
    related vulnerability by ``related``, kept as the one finding of its report."""
    report = _given("wolfi_base_grype.json")
    match = report["matches"][0]
    match["vulnerability"] = {
        key: value for key, value in match["vulnerability"].items() if key not in ("epss", "knownExploited")
    } | lists
    match["relatedVulnerabilities"] = [{"id": "CVE-2026-0002"} | (related or {})]
    report["matches"] = [match]
    (finding,) = grype.kept_grype_image_report(_bytes(report))["findings"]
    return cast(dict[str, Any], finding)


def _entries(*ids: str) -> list[dict[str, str]]:
    return [{"cve": cve} for cve in ids]


def test_a_cve_id_only_grypes_exploit_data_names_is_kept_sorted_each_once() -> None:
    finding = _with_exploit_data(
        epss=_entries("CVE-2026-0004", "CVE-2026-0003"), knownExploited=_entries("CVE-2026-0004", "CVE-2026-0005")
    )
    assert finding["other_cve_ids"] == ["CVE-2026-0003", "CVE-2026-0004", "CVE-2026-0005"]


def test_a_cve_id_the_match_names_itself_or_as_related_is_not_kept_twice() -> None:
    own = _given("wolfi_base_grype.json")["matches"][0]["vulnerability"]["id"]
    finding = _with_exploit_data(epss=_entries(own, "CVE-2026-0002", "CVE-2026-0003"))
    assert finding["vulnerability_id"] == own and finding["related_ids"] == ["CVE-2026-0002"]
    assert finding["other_cve_ids"] == ["CVE-2026-0003"]


@pytest.mark.parametrize("field", ["epss", "knownExploited"])
def test_a_cve_id_only_the_exploit_data_of_a_related_vulnerability_names_is_kept(field: str) -> None:
    related: dict[str, Any] = {field: _entries("CVE-2026-0002", "CVE-2026-0006")}
    finding = _with_exploit_data(related)
    assert finding["related_ids"] == ["CVE-2026-0002"] and finding["other_cve_ids"] == ["CVE-2026-0006"]


@pytest.mark.parametrize("lists", [{}, {"epss": None, "knownExploited": None}, {"epss": [], "knownExploited": []}])
def test_a_match_with_no_exploit_data_keeps_no_other_cve_id(lists: dict[str, Any]) -> None:
    assert _with_exploit_data(**lists)["other_cve_ids"] == []


@pytest.mark.parametrize("field", ["epss", "knownExploited"])
def test_an_exploit_data_entry_that_names_no_cve_refuses_the_report(field: str) -> None:
    with pytest.raises(ReportError, match=f"match 0 exploit data entry in {field} has no cve"):
        _with_exploit_data(**{field: [{"date": "2026-11-24"}]})


def test_a_finding_naming_more_other_cve_ids_than_a_report_holds_is_over_its_limits() -> None:
    ids = [f"CVE-2026-{number:05}" for number in range(10_000, 10_000 + MAX_OTHER_CVE_IDS + 1)]
    assert len(_with_exploit_data(epss=_entries(*ids[1:]))["other_cve_ids"]) == MAX_OTHER_CVE_IDS
    with pytest.raises(ReportError, match="other_cve_ids lists more items") as refused:
        _with_exploit_data(epss=_entries(*ids))
    assert refused.value.reason == "over_its_limits"


@pytest.mark.parametrize(
    ("other", "message"),
    [
        (["CVE-2026-0004", "CVE-2026-0003"], "lists its other CVE ids sorted, each once"),
        (["CVE-2026-0003", "CVE-2026-0003"], "lists its other CVE ids sorted, each once"),
        (["own id"], "are neither its own id nor its related ids"),
        (["related id"], "are neither its own id nor its related ids"),
    ],
    ids=["not sorted", "twice", "its own id", "a related id"],
)
def test_a_kept_grype_finding_whose_other_cve_ids_break_their_rule_is_refused(other: list[str], message: str) -> None:
    kept = _kept("whoami_scratch_grype.json")
    finding = kept["findings"][0]
    finding["related_ids"] = ["GHSA-related"]
    named = {"own id": finding["vulnerability_id"], "related id": "GHSA-related"}
    finding["other_cve_ids"] = [named.get(cve, cve) for cve in other]
    with pytest.raises(ReportError, match=message):
        read_grype_image_report(kept)


def test_each_grype_database_provider_keeps_the_time_its_data_was_captured_in_utc() -> None:
    providers = _kept("alpine310_grype.json")["database"]["providers"]
    assert {"name": "alpine", "captured": "2026-11-25T00:22:07Z"} in providers
    assert [provider["name"] for provider in providers] == sorted(provider["name"] for provider in providers)


def test_an_empty_fix_state_grype_wrote_is_kept_empty() -> None:
    kept = _kept("home_config_ignore_rules_grype.json")
    found = [entry["finding"] for entry in kept["suppressed_findings"]]
    busybox = [finding for finding in found if finding["package_name"] == "busybox"]
    assert busybox and all(finding["tool_status"] == "" for finding in busybox)


def test_the_settings_that_change_what_grype_matches_or_hides_are_kept_with_their_captured_values() -> None:
    configuration = _kept("osrelease_only_grype.json")["configuration"]
    assert configuration["exp"] == {} and configuration["dev"] == {"db": {"debug": False}}
    assert configuration["match-upstream-kernel-headers"] is False
    assert configuration["add-cpes-if-none"] is False and configuration["include-matcher-suppressions"] is False
    assert set(configuration["fix-channel"]) == {"redhat-eus", "ubuntu-esm"}


def test_a_kept_grype_manifest_not_in_its_one_base64_spelling_is_refused() -> None:
    kept = _kept("osrelease_only_grype.json")
    head = kept["manifest"].rstrip("=")
    other = head[:-1] + chr(ord(head[-1]) + 1) + kept["manifest"][len(head) :]
    with pytest.raises(ReportError, match="not base64 in its one spelling"):
        read_grype_image_report(kept | {"manifest": other})


# A value no refusal may repeat.
REFUSED_VALUE = "REFUSEDVALUE7"


@pytest.mark.parametrize(
    ("name", "pointer", "value"),
    [
        ("wolfi_base_trivy.json", ("tool_version",), REFUSED_VALUE + "\u0007"),
        ("wolfi_base_trivy.json", ("operating_system", "name"), REFUSED_VALUE + "x" * 300),
        ("wolfi_base_trivy.json", ("configuration_digest",), REFUSED_VALUE),
        ("wolfi_base_trivy.json", ("report_time",), REFUSED_VALUE),
        ("wolfi_base_trivy.json", ("operating_system", "end_of_support"), REFUSED_VALUE),
        ("wolfi_base_trivy.json", ("results", 0, "package_count"), REFUSED_VALUE),
        ("wolfi_base_trivy.json", ("results", 0, "result_class"), REFUSED_VALUE),
        ("whoami_scratch_grype.json", ("findings", 0, "locations"), [REFUSED_VALUE + "x" * 3000]),
        ("whoami_scratch_grype.json", ("findings", 0, "related_ids"), [REFUSED_VALUE] * (MAX_RELATED_IDS + 1)),
        ("whoami_scratch_grype.json", ("database", "valid"), REFUSED_VALUE),
    ],
    ids=["text", "text or empty", "digest", "timestamp", "truth", "count", "class", "long text", "list", "literal"],
)
def test_a_refused_value_of_each_type_is_never_repeated_in_the_refusal(
    name: str, pointer: tuple[str | int, ...], value: Any
) -> None:
    kept = _kept(name)
    holder = kept
    for key in pointer[:-1]:
        holder = holder[key]
    holder[pointer[-1]] = value
    reader = read_trivy_image_report if kept["tool"] == "trivy" else read_grype_image_report
    with pytest.raises(ReportError) as refused:
        reader(kept)
    assert REFUSED_VALUE not in str(refused.value)


# A key no document of the contract holds, and the words of a key that names a credential, each joined at run time.
MARKER_KEY = "_".join(("marker", "key", "zq"))


def test_a_trivy_databases_kept_metadata_with_a_field_it_does_not_have_is_refused_without_naming_the_field() -> None:
    document = json.loads(
        (VECTORS / "scanner_reports" / "image" / "kept" / "trivy_database_metadata.json").read_bytes()
    )
    data = canonical_bytes({**document, MARKER_KEY: 1})
    with pytest.raises(
        ReportError, match="the metadata file holds a field that a kept metadata file does not have"
    ) as refused:
        read_trivy_database_metadata(data, size_bytes=len(data), named_digest=digest(data))
    assert MARKER_KEY not in str(refused.value) and refused.value.reason == "not_a_document_of_its_kind"


def test_a_kept_report_with_a_field_it_does_not_have_in_its_findings_names_only_where_the_finding_is() -> None:
    document = json.loads((VECTORS / "scanner_reports" / "image" / "kept" / "alpine310_trivy.json").read_bytes())
    document["findings"][0][MARKER_KEY] = 1
    with pytest.raises(ReportError, match=r"findings\.0 holds a field that a kept report does not have") as refused:
        trivy.read_trivy_image_report(document)
    assert MARKER_KEY not in str(refused.value)


ODD_NOT_TEXT = [[], [[]], [{}], {}, {"a": 1}, None, 1, True]


def _given_bytes(name: str, *changes: tuple[tuple[str | int, ...], Any]) -> bytes:
    document = _given(name)
    for pointer, value in changes:
        holder = document
        for key in pointer[:-1]:
            holder = holder[key]
        holder[pointer[-1]] = value
    return _bytes(document)


@pytest.mark.parametrize("source", [[[]], [{}], [["oci-dir"]], {}, {"a": 1}, [[], []], None, 1], ids=repr)
def test_a_grype_report_whose_source_is_not_a_name_is_refused_as_not_read_from_a_layout_or_a_registry(
    source: Any,
) -> None:
    data = _given_bytes("osrelease_only_grype.json", (("descriptor", "configuration", "from"), source))
    with pytest.raises(ReportError, match="is not of an image read from an image layout"):
        grype.kept_grype_image_report(data)
    kept = _kept("osrelease_only_grype.json")
    kept["configuration"]["from"] = source
    with pytest.raises(ReportError, match="is not of an image read from an image layout"):
        read_grype_image_report(kept)


@pytest.mark.parametrize("kind", ODD_NOT_TEXT, ids=repr)
def test_a_grype_alert_whose_kind_is_not_text_is_refused_as_a_kind_this_reader_does_not_know(kind: Any) -> None:
    alert = {"type": kind, "message": "", "metadata": {"name": "debian", "version": "12"}}
    data = _given_bytes("osrelease_only_grype.json", (("alertsByPackage",), [{"package": {}, "alerts": [alert]}]))
    with pytest.raises(ReportError, match="a kind of alert this reader does not know"):
        grype.kept_grype_image_report(data)


@pytest.mark.parametrize("result_class", ODD_NOT_TEXT, ids=repr)
def test_a_trivy_result_whose_class_is_not_text_is_refused_as_not_of_packages(result_class: Any) -> None:
    data = _given_bytes("alpine310_trivy.json", (("Results", 0, "Class"), result_class))
    with pytest.raises(ReportError, match="result 0 is not of the operating system's packages or a language's"):
        trivy.kept_trivy_image_report(data)


@pytest.mark.parametrize("name", ["alpine310_trivy.json", "alpine310_grype.json"])
@pytest.mark.parametrize("package_url", ["@1", "a", "pkg", "PKG:apk/a", " pkg:apk/a"])
def test_a_kept_finding_whose_package_url_does_not_start_with_pkg_is_refused_at_the_package_url(
    name: str, package_url: str
) -> None:
    kept = _kept(name)
    kept["findings"][0]["package_url"] = package_url
    reader = read_trivy_image_report if kept["tool"] == "trivy" else read_grype_image_report
    with pytest.raises(ReportError, match=r"findings\.0\.package_url is not in the form a kept report holds"):
        reader(kept)


@pytest.mark.parametrize("package_url", ["pkg:", "pkg:@1", "pkg:apk/a@1#b", "pkg:a/b@"])
def test_a_kept_finding_whose_package_url_starts_with_pkg_goes_into_the_contracts_words(package_url: str) -> None:
    kept = _kept("alpine310_trivy.json")
    kept["findings"][0]["package_url"] = package_url
    report = read_trivy_image_report(kept)
    assert finding_in_contract_words(report.findings[0], report.tool).package_url


@pytest.mark.parametrize(
    ("model", "finding"), [(trivy.TrivyReport, "KeptFinding"), (grype.GrypeReport, "GrypeFinding")]
)
def test_the_json_schema_of_a_kept_report_says_a_package_url_starts_with_pkg(
    model: type[BaseModel], finding: str
) -> None:
    package_url = model.model_json_schema()["$defs"][finding]["properties"]["package_url"]
    assert [form["pattern"] for form in package_url["anyOf"] if form["type"] == "string"] == [r"^pkg:[\s\S]*$"]


def test_a_time_near_the_first_year_with_an_offset_is_refused_as_not_a_real_date_and_time() -> None:
    with pytest.raises(ReportError, match="is not a real date and time"):
        utc_time("0001-01-01T00:00:00+01:00", "the time")
    assert utc_time("0001-01-01T00:00:00+00:00", "the time") == "0001-01-01T00:00:00Z"


def test_a_report_with_text_that_has_no_utf_8_form_is_refused_as_that_and_not_as_a_number() -> None:
    data = _given_bytes("alpine310_trivy.json", (("Results", 0, "Vulnerabilities", 0, "PkgName"), "\ud800"))
    with pytest.raises(ReportError, match="the trivy report holds text that has no UTF-8 form") as refused:
        trivy.kept_trivy_image_report(data)
    assert "number" not in str(refused.value)


class _Model(BaseModel):
    even: Annotated[int, Field(multiple_of=2)]
    count: Annotated[int, Field(ge=1)]


@pytest.mark.parametrize(
    ("document", "words"),
    [
        ({"even": 3, "count": 1}, "even is not a value a kept report holds"),
        ({"even": 2, "count": 0}, "count is not a value a kept report holds"),
        ({"even": 2, "count": "a"}, "count is not a whole number"),
        ({"even": 2, "count": None}, "count is not a whole number"),
    ],
)
def test_a_kind_of_problem_the_model_finds_is_told_in_our_words_and_the_models_own_words_never_pass_through(
    document: dict[str, Any], words: str
) -> None:
    with pytest.raises(ValidationError) as found:
        _Model.model_validate(document)
    refused = refusal("the file", found.value)
    assert str(refused) == f"the file cannot be kept: {words}"


def test_a_manifest_longer_than_a_kept_grype_report_may_hold_is_over_its_limits() -> None:
    kept = _kept("osrelease_only_grype.json")
    kept["manifest"] = "A" * (MAX_EMBEDDED_MANIFEST_LENGTH + 1)
    with pytest.raises(ReportError) as refused:
        read_grype_image_report(kept)
    assert refused.value.reason == "over_its_limits"


def test_a_text_longer_than_a_kept_report_holds_is_not_over_its_limits() -> None:
    kept = _kept("alpine310_trivy.json")
    kept["findings"][0]["package_name"] = "a" * 100_000
    with pytest.raises(ReportError, match="is longer than a kept report holds") as refused:
        read_trivy_image_report(kept)
    assert refused.value.reason == "not_a_document_of_its_kind"


def test_a_setting_nested_deeper_than_a_free_form_object_may_be_is_over_its_limits() -> None:
    kept = _kept("osrelease_only_grype.json")
    nested: Any = "x"
    for _ in range(OBSERVATIONS_MAX_DEPTH + 1):
        nested = {"a": nested}
    kept["configuration"] = {"ignore": nested}
    with pytest.raises(ReportError, match="configuration must not nest deeper than") as refused:
        read_grype_image_report(kept)
    assert refused.value.reason == "over_its_limits"
    kept["configuration"] = {"from": ["oci-dir"], "ignore": "a" * OBSERVATIONS_MAX_BYTES}
    with pytest.raises(ReportError, match="configuration must be at most") as refused:
        read_grype_image_report(kept)
    assert refused.value.reason == "over_its_limits"
