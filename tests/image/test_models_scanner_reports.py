"""The read-time rules of the container image scanner report readers that a vector of the folder does not show alone:
the limits, the field caps, the kept form's own checks, the reader table, and the tables the rules read."""

from __future__ import annotations

import base64
import json
from typing import Any

import pytest

from iltero_schemas.canonical.common.encoding import canonical_bytes, digest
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
    utc_time,
    without_qualifiers,
)
from iltero_schemas.models.image.scanner_reports.grype import read_grype_image_report
from iltero_schemas.models.image.scanner_reports.grype_configuration import check_kept_configuration, kept_configuration
from iltero_schemas.models.image.scanner_reports.readers import (
    IMAGE_SCANNER_REPORT_READERS,
    kept_image_report,
    read_kept_image_report,
)
from iltero_schemas.models.image.scanner_reports.trivy import read_trivy_image_report
from iltero_schemas.models.image.scanner_tools import IMAGE_SCANNER_TOOLS
from iltero_schemas.models.image.sent_document_limits import KEPT_SCANNER_REPORT_LIMITS
from iltero_schemas.redaction.common.paths import parse_path
from iltero_schemas.redaction.common.policy import BUILT_IN_REDACTION_POLICY, RedactionPolicy
from tests.conftest import VECTORS

# The sizes measured on the largest image captured, which every cap is at least four times.
MEASURED_TRIVY_BYTES, MEASURED_TRIVY_VALUES = 18_380_223, 294_101
MEASURED_GRYPE_BYTES, MEASURED_GRYPE_VALUES = 11_900_318, 407_716
MEASURED_FINDINGS = 3_035
MEASURED_KEPT_BYTES, MEASURED_KEPT_VALUES = 1_265_903, 49_078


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
    with pytest.raises(ReportError, match=f"lists more than {MAX_FINDINGS} findings"):
        trivy.kept_trivy_image_report(_trivy_with([*at_the_maximum, _vulnerability()]))


def test_a_grype_report_of_more_findings_than_the_maximum_is_refused_before_it_is_read() -> None:
    report = _given("osrelease_only_grype.json")
    report["matches"] = [{}] * MAX_FINDINGS
    report["ignoredMatches"] = [{}]
    with pytest.raises(ReportError, match=f"lists more than {MAX_FINDINGS} findings"):
        grype.kept_grype_image_report(_bytes(report))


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
    with pytest.raises(ReportError, match=message):
        trivy.kept_trivy_image_report(_trivy_with([_vulnerability(**changes)]))


def test_a_grype_match_found_at_more_places_than_a_report_holds_refuses_it() -> None:
    report = _given("alpine310_grype.json")
    report["matches"][0]["artifact"]["locations"] = [{"path": "/lib"}] * (MAX_LOCATIONS + 1)
    with pytest.raises(ReportError, match=f"more than {MAX_LOCATIONS} places"):
        grype.kept_grype_image_report(_bytes(report))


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
