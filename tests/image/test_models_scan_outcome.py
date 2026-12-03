"""The scan outcome rules, one test per row and per shadowing case, over the kept vectors of
``scanner_reports/image``."""

from __future__ import annotations

from typing import Any

import pytest

from iltero_schemas.models.image.package_counts import PackageCounts
from iltero_schemas.models.image.scan_outcome import ScanOutcome, ToolScan, scan_outcome
from iltero_schemas.models.image.scanner_reports.grype import GrypeReport
from iltero_schemas.vectors.vulnerability_findings_cases import case_scan

ALPINE = "sha256:e515aad2ed234a5072c4d2ef86a1cb77d5bfe4b11aa865d9214875734c4eeb3c"
DISTROLESS = "sha256:52dcfbabb7457ea47c82f6e13af8c8a4a1d9f7b0145142b3ecab20f2b888411d"
IGNORE_RULES_IMAGE = "sha256:9db2934886712d877c932e07249c75a59e6ca27adfbccc05261987a17bef2d63"
OS_RELEASE_ONLY = "sha256:d70cadc10146255503759bf06dd42b08fb0c96d33f01e9c2fddb3b251f78b0db"
TUMBLEWEED = "sha256:dec2870fd7749b85fceb10fc2878021d1a33643b90f1520c83d6a86e3d64fa5c"
WHOAMI = "sha256:02d8fe035f170f91cbb5e458a57f4cefab747436f8244a0eb2d66785fe5e565f"
WOLFI = "sha256:3a0e3986bfbde3f84ba4a15d040b5036038e341a5b735500736d429d0f924807"
REFERENCE_TIME = "2026-11-26T12:00:00.000Z"
VULNERABILITY_DATABASE = "kept/trivy_database_metadata.json"
JAVA_DATABASE = "kept/trivy_java_database_metadata.json"
JAVA_RESULT = {"/Results/-": {"Target": "app.jar", "Class": "lang-pkgs", "Type": "jar", "Packages": [{"Name": "a"}]}}


def _file(path: str, **edits: Any) -> dict[str, Any]:
    return {"file": path, **edits}


def trivy(
    report: dict[str, Any] | None, manifest: dict[str, Any] | None, *, refused: bool = False, **databases: Any
) -> ToolScan:
    return case_scan(
        {
            "tool": "trivy",
            "report": report,
            "manifest": manifest,
            "package_counts": None,
            "vulnerability_database": databases.get("vulnerability_database", VULNERABILITY_DATABASE),
            "java_database": databases.get("java_database"),
            "report_refused": refused,
            "package_counts_refused": False,
        }
    )


def grype(
    report: dict[str, Any] | None,
    counts: dict[str, Any] | None,
    *,
    report_refused: bool = False,
    counts_refused: bool = False,
) -> ToolScan:
    return case_scan(
        {
            "tool": "grype",
            "report": report,
            "manifest": None,
            "package_counts": counts,
            "vulnerability_database": None,
            "java_database": None,
            "report_refused": report_refused,
            "package_counts_refused": counts_refused,
        }
    )


def wolfi_trivy(**edits: Any) -> ToolScan:
    report = _file("given/wolfi_base_trivy.json", **edits) if edits else _file("kept/wolfi_base_trivy.json")
    return trivy(report, {"embedded_in": "kept/wolfi_base_grype.json"})


def wolfi_grype(counts: dict[str, Any] | None = None, **edits: Any) -> ToolScan:
    return grype(_file("kept/wolfi_base_grype.json", **edits), counts or _file("kept/wolfi_base_package_counts.json"))


def counts_of(counts: dict[str, Any]) -> PackageCounts:
    found = grype(None, counts).package_counts
    assert found is not None
    return found


def outcome(
    scan: ToolScan,
    digest: str,
    *,
    group_counts: PackageCounts | None = None,
    reference_time: str = REFERENCE_TIME,
    after_the_scans: bool = True,
    limit: int | None = 7,
) -> ScanOutcome:
    return scan_outcome(
        scan,
        digest,
        group_counts=group_counts,
        reference_time=reference_time,
        reference_time_after_the_scans=after_the_scans,
        age_limit_days=limit,
    )


def test_row_1_no_report_is_not_scanned() -> None:
    result = outcome(trivy(None, None), ALPINE)
    assert (result.scan_read, result.reasons, result.findings) == (False, ("platform_image_not_scanned",), ())


def test_row_1_a_report_the_reader_refused_is_not_read_for_its_own_reason() -> None:
    for scan in (trivy(None, None, refused=True), grype(None, None, report_refused=True)):
        result = outcome(scan, ALPINE)
        assert (result.scan_read, result.reasons, result.findings) == (False, ("scanner_report_refused",), ())


def test_row_4_a_package_list_the_reader_refused_keeps_the_findings() -> None:
    scan = grype(_file("kept/wolfi_base_grype.json"), None, counts_refused=True)
    result = outcome(scan, WOLFI)
    assert (result.scan_read, result.reasons) == (False, ("package_list_refused",))
    assert result.findings == outcome(grype(_file("kept/wolfi_base_grype.json"), None), WOLFI).findings != ()


def test_row_2_a_package_list_of_another_image_is_of_another_image() -> None:
    scan = grype(_file("kept/whoami_scratch_grype.json"), _file("kept/wolfi_base_package_counts.json"))
    result = outcome(scan, WHOAMI)
    assert (result.scan_read, result.reasons, result.findings) == (False, ("scan_names_another_image",), ())


def test_row_4_a_package_list_with_no_package_of_a_kind_the_report_matched_keeps_the_findings() -> None:
    counts = _file("kept/wolfi_base_package_counts.json", set={"/counts": [{"count": 3, "package_url_type": "golang"}]})
    result = outcome(wolfi_grype(counts), WOLFI)
    assert (result.scan_read, result.reasons, len(result.findings)) == (
        False,
        ("package_list_does_not_match_report",),
        4,
    )


def test_row_2_a_report_of_another_image_shadows_every_later_row() -> None:
    scan = trivy(_file("kept/alpine310_trivy.json"), {"file": "given/osrelease_only_manifest.json"})
    result = outcome(scan, ALPINE)
    assert (result.scan_read, result.reasons, result.findings) == (False, ("scan_names_another_image",), ())
    assert outcome(wolfi_grype(), ALPINE).reasons == ("scan_names_another_image",)


def test_row_3_a_trivy_report_without_a_manifest_shadows_every_later_row() -> None:
    result = outcome(trivy(_file("kept/alpine310_trivy.json"), None), ALPINE)
    assert (result.scan_read, result.reasons, result.findings) == (False, ("scanned_image_not_confirmed",), ())


def test_row_4_grype_without_counts_keeps_its_findings_and_shadows_the_later_rows() -> None:
    result = outcome(grype(_file("kept/home_config_ignore_rules_grype.json"), None), IGNORE_RULES_IMAGE, limit=None)
    assert (result.scan_read, result.reasons, len(result.findings)) == (False, ("package_list_not_supplied",), 24)


def test_row_5_trivy_end_of_support() -> None:
    result = outcome(trivy(_file("kept/alpine310_trivy.json"), {"file": "given/alpine310_manifest.json"}), ALPINE)
    assert (result.scan_read, result.reasons) == (True, ("operating_system_end_of_life",))


def test_row_6_grype_end_of_life_alert() -> None:
    counts = _file(
        "kept/wolfi_base_package_counts.json",
        set={"/subject": ALPINE, "/operating_system": {"id": "alpine", "version_id": "3.10.9"}},
    )
    result = outcome(grype(_file("kept/alpine310_grype.json"), counts), ALPINE)
    assert (result.scan_read, result.reasons) == (True, ("operating_system_end_of_life",))


def test_row_7_end_of_life_alerts_off() -> None:
    scan = wolfi_grype(set={"/configuration/alerts/enable-eol-distro-warnings": False})
    assert outcome(scan, WOLFI).reasons == (
        "operating_system_end_of_life_not_checked",
        "scanner_run_with_other_settings",
    )


def test_row_7_a_database_with_no_end_of_life_data() -> None:
    assert outcome(wolfi_grype(remove=["/database/providers/10"]), WOLFI).reasons == (
        "operating_system_end_of_life_not_checked",
    )


def test_row_8_trivy_reads_another_distribution_than_the_table_gives() -> None:
    counts = counts_of(_file("kept/wolfi_base_package_counts.json", set={"/operating_system/id": "alpine"}))
    assert outcome(wolfi_trivy(), WOLFI, group_counts=counts).reasons == (
        "operating_system_read_as_another_distribution",
    )


def test_row_8_a_family_trivy_names_for_a_distribution_the_table_gives_it_none_for() -> None:
    arch = counts_of(_file("kept/wolfi_base_package_counts.json", set={"/operating_system/id": "arch"}))
    assert outcome(wolfi_trivy(), WOLFI, group_counts=arch).reasons == (
        "operating_system_read_as_another_distribution",
    )


def test_row_8_does_not_apply_when_trivy_names_no_family_or_the_table_holds_no_row() -> None:
    outside = counts_of(_file("kept/wolfi_base_package_counts.json", set={"/operating_system/id": "mageia"}))
    assert outcome(wolfi_trivy(), WOLFI, group_counts=outside).reasons == ()
    alpine = counts_of(_file("kept/wolfi_base_package_counts.json", set={"/operating_system/id": "alpine"}))
    assert (
        "operating_system_read_as_another_distribution"
        not in outcome(wolfi_trivy(set={"/Metadata/OS/Family": "none"}), WOLFI, group_counts=alpine).reasons
    )


def test_row_9_a_java_result_without_a_java_database_build_time() -> None:
    assert outcome(wolfi_trivy(set=JAVA_RESULT), WOLFI).reasons == ("java_packages_not_checked",)
    stated = trivy(
        _file("given/wolfi_base_trivy.json", set=JAVA_RESULT),
        {"embedded_in": "kept/wolfi_base_grype.json"},
        java_database=JAVA_DATABASE,
    )
    assert outcome(stated, WOLFI).reasons == ()


def test_row_10_no_java_result_while_the_grype_counts_list_java_packages() -> None:
    counts = counts_of(
        _file("kept/wolfi_base_package_counts.json", set={"/counts/-": {"count": 2, "package_url_type": "maven"}})
    )
    assert outcome(wolfi_trivy(), WOLFI, group_counts=counts).reasons == ("java_packages_not_checked",)


def test_row_11_trivy_suppressed_findings() -> None:
    scan = trivy(_file("kept/ignore_file_trivy.json"), {"embedded_in": "kept/home_config_ignore_rules_grype.json"})
    assert outcome(scan, IGNORE_RULES_IMAGE).reasons == ("findings_hidden_by_scanner_ignore_rules",)


def test_row_11_grype_ignore_rules_of_the_project() -> None:
    counts = _file(
        "kept/wolfi_base_package_counts.json",
        set={"/subject": IGNORE_RULES_IMAGE, "/operating_system": {"id": "alpine", "version_id": "3.22.8"}},
    )
    result = outcome(grype(_file("kept/home_config_ignore_rules_grype.json"), counts), IGNORE_RULES_IMAGE)
    assert result.reasons == ("findings_hidden_by_scanner_ignore_rules", "scanner_run_with_other_settings")


def test_row_12_a_setting_off_its_reviewed_value_or_unknown() -> None:
    assert outcome(wolfi_grype(set={"/configuration/only-fixed": True}), WOLFI).reasons == (
        "scanner_run_with_other_settings",
    )
    unknown = grype(_file("kept/unknown_settings_grype.json"), _file("kept/only_generic_packages_package_counts.json"))
    assert "scanner_run_with_other_settings" in outcome(unknown, OS_RELEASE_ONLY).reasons


def test_row_13_a_database_build_time_not_stated() -> None:
    scan = trivy(
        _file("kept/wolfi_base_trivy.json"), {"embedded_in": "kept/wolfi_base_grype.json"}, vulnerability_database=None
    )
    assert outcome(scan, WOLFI).reasons == ("vulnerability_database_build_time_not_stated",)


def test_row_14_a_database_whose_build_time_is_after_the_reference_time() -> None:
    # The Trivy report was written at 2026-11-26T00:18:56.144434Z, long after this reference time: row 15 also gives.
    found = outcome(wolfi_trivy(), WOLFI, reference_time="2026-11-25T12:00:00.000Z")
    assert found.reasons == (
        "vulnerability_database_build_time_after_reference_time",
        "scanner_report_time_after_reference_time",
    )


def test_row_14_a_database_newer_than_a_reference_time_taken_before_the_scans_is_no_gap() -> None:
    # A server's time is taken when the stage's token is issued: a database rebuilt before the scan is not a gap.
    before = "2026-11-25T12:00:00.000Z"
    assert outcome(wolfi_trivy(), WOLFI, reference_time=before, after_the_scans=False).reasons == ()
    assert outcome(wolfi_grype(), WOLFI, reference_time=before, after_the_scans=False).reasons == ()


def test_row_14_a_database_newer_than_the_report_is_still_a_gap_before_the_scans_ran() -> None:
    later = "kept/trivy_database_metadata_newer_than_the_wolfi_report.json"
    scan = trivy(
        _file("kept/wolfi_base_trivy.json"), {"embedded_in": "kept/wolfi_base_grype.json"}, vulnerability_database=later
    )
    found = outcome(scan, WOLFI, reference_time="2026-11-25T12:00:00.000Z", after_the_scans=False)
    assert found.reasons == ("vulnerability_database_build_time_after_report_time",)


# The Trivy report of the wolfi image was written at 2026-11-26T00:18:56.144434Z; the clock allowance is 300 seconds.
@pytest.mark.parametrize(
    ("reference_time", "gives"),
    [
        ("2026-11-26T00:13:56.144434Z", False),
        ("2026-11-26T00:13:56.144433Z", True),
        ("2026-11-26T00:18:56.144434Z", False),
        ("2026-11-26T00:00:00.000Z", True),
    ],
    ids=["exactly the allowance", "a microsecond more", "equal times", "well past"],
)
def test_row_15_a_report_time_more_than_the_allowance_after_the_reference_time(
    reference_time: str, gives: bool
) -> None:
    expected = ("scanner_report_time_after_reference_time",) if gives else ()
    assert outcome(wolfi_trivy(), WOLFI, reference_time=reference_time).reasons == expected


def test_row_15_a_grype_report_time_after_the_reference_time() -> None:
    assert outcome(wolfi_grype(), WOLFI, reference_time="2026-11-26T00:00:00.000Z").reasons == (
        "scanner_report_time_after_reference_time",
    )


def test_row_15_does_not_apply_to_a_reference_time_taken_before_the_scans() -> None:
    assert outcome(wolfi_trivy(), WOLFI, reference_time="2026-11-26T00:00:00.000Z", after_the_scans=False).reasons == ()


def _trivy_built(path: str) -> ToolScan:
    manifest = {"embedded_in": "kept/wolfi_base_grype.json"}
    return trivy(_file("kept/wolfi_base_trivy.json"), manifest, vulnerability_database=path)


@pytest.mark.parametrize(
    ("database", "gives"),
    [
        ("kept/trivy_database_metadata.json", False),
        ("kept/trivy_database_metadata_the_clock_allowance_newer_than_the_wolfi_report.json", False),
        ("kept/trivy_database_metadata_a_microsecond_past_the_clock_allowance_newer_than_the_wolfi_report.json", True),
        ("kept/trivy_database_metadata_newer_than_the_wolfi_report.json", True),
    ],
    ids=["before the report", "exactly the allowance", "a microsecond more", "well past"],
)
def test_row_16_a_database_whose_build_time_is_more_than_the_allowance_after_the_report_time(
    database: str, gives: bool
) -> None:
    expected = ("vulnerability_database_build_time_after_report_time",) if gives else ()
    assert outcome(_trivy_built(database), WOLFI).reasons == expected


def test_row_16_a_grype_database_newer_than_its_report() -> None:
    later = grype(
        _file("kept/wolfi_base_grype_database_newer_than_its_report.json"),
        _file("kept/wolfi_base_package_counts.json"),
    )
    assert outcome(later, WOLFI).reasons == ("vulnerability_database_build_time_after_report_time",)


def test_row_16_the_java_database_counts_only_with_java_packages() -> None:
    manifest = {"embedded_in": "kept/wolfi_base_grype.json"}
    newer = "kept/trivy_java_database_metadata_newer_than_the_wolfi_report.json"
    without = trivy(_file("kept/wolfi_base_trivy.json"), manifest, java_database=newer)
    with_java = trivy(_file("given/wolfi_base_trivy.json", set=JAVA_RESULT), manifest, java_database=newer)
    assert outcome(without, WOLFI).reasons == ()
    assert outcome(with_java, WOLFI).reasons == ("vulnerability_database_build_time_after_report_time",)


def test_row_16_a_database_whose_build_time_is_not_stated_is_not_compared_with_the_report_time() -> None:
    scan = trivy(
        _file("kept/wolfi_base_trivy.json"), {"embedded_in": "kept/wolfi_base_grype.json"}, vulnerability_database=None
    )
    assert outcome(scan, WOLFI).reasons == ("vulnerability_database_build_time_not_stated",)


def test_row_17_no_age_limit_set() -> None:
    assert outcome(wolfi_grype(), WOLFI, limit=None).reasons == ("vulnerability_database_age_limit_not_set",)


def test_row_18_the_java_database_counts_only_with_java_packages() -> None:
    manifest = {"embedded_in": "kept/wolfi_base_grype.json"}
    without = trivy(_file("kept/wolfi_base_trivy.json"), manifest, java_database=JAVA_DATABASE)
    with_java = trivy(_file("given/wolfi_base_trivy.json", set=JAVA_RESULT), manifest, java_database=JAVA_DATABASE)
    assert outcome(without, WOLFI, reference_time="2026-11-27T12:00:00.000Z", limit=1).reasons == ()
    assert outcome(with_java, WOLFI, reference_time="2026-11-27T12:00:00.000Z", limit=1).reasons == (
        "vulnerability_database_older_than_limit",
    )


def test_row_19_finding_markers_stand_in_the_findings_not_the_reasons() -> None:
    result = outcome(
        trivy(_file("kept/distroless_static_trivy.json"), {"embedded_in": "kept/distroless_static_grype.json"}),
        DISTROLESS,
    )
    assert result.reasons == ()
    assert all(not isinstance(finding.severity, str) for finding in result.findings)


def test_row_20_no_packages_read_by_either_scanner() -> None:
    trivy_result = outcome(
        trivy(_file("kept/osrelease_only_trivy.json"), {"file": "given/osrelease_only_manifest.json"}), OS_RELEASE_ONLY
    )
    grype_result = outcome(
        grype(_file("kept/osrelease_only_grype.json"), _file("kept/osrelease_only_package_counts.json")),
        OS_RELEASE_ONLY,
    )
    for result in (trivy_result, grype_result):
        assert (result.scan_read, result.reasons, result.operating_system_read) == (False, ("no_packages_read",), False)


def test_row_20_a_trivy_report_with_a_finding_has_read_a_package_though_it_listed_none() -> None:
    scan = trivy(_file("kept/packages_not_listed_trivy.json"), {"file": "given/alpine310_manifest.json"})
    result = outcome(scan, ALPINE)
    assert (result.scan_read, result.operating_system_read) == (True, True)


@pytest.mark.parametrize(
    "edits", [{"remove": ["/Metadata/OS"]}, {"set": {"/Metadata/OS/Family": "none"}}], ids=["no_system", "none"]
)
def test_row_21_trivy_names_no_operating_system(edits: dict[str, Any]) -> None:
    result = outcome(wolfi_trivy(**edits), WOLFI)
    assert (result.scan_read, result.reasons, result.operating_system_read) == (
        True,
        ("operating_system_packages_not_read",),
        False,
    )


def test_row_22_grype_counts_name_no_package_of_the_distribution() -> None:
    scan = grype(_file("kept/osrelease_only_grype.json"), _file("kept/only_generic_packages_package_counts.json"))
    result = outcome(scan, OS_RELEASE_ONLY)
    assert (result.scan_read, result.reasons) == (True, ("operating_system_packages_not_read",))


@pytest.mark.parametrize(
    "edits",
    [{"/operating_system/id": "opensuse-tumbleweed"}, {"/operating_system/id": "debian"}],
    ids=["not_in_the_table", "another_name"],
)
def test_row_22_grype_names_a_distribution_outside_the_table_or_by_another_name(edits: dict[str, Any]) -> None:
    counts = _file("kept/wolfi_base_package_counts.json", set=edits)
    assert outcome(wolfi_grype(counts), WOLFI).reasons == ("operating_system_packages_not_read",)


def test_row_22_grype_database_without_the_distributions_provider() -> None:
    report = wolfi_grype().report
    assert isinstance(report, GrypeReport)
    index = [provider.name for provider in report.database.providers].index("wolfi")
    assert outcome(wolfi_grype(remove=[f"/database/providers/{index}"]), WOLFI).reasons == (
        "operating_system_packages_not_read",
    )


def test_row_23_read_by_both_and_grype_with_nothing_to_read() -> None:
    for result in (outcome(wolfi_trivy(), WOLFI), outcome(wolfi_grype(), WOLFI)):
        assert (result.scan_read, result.reasons, result.operating_system_read) == (True, (), True)
    scratch = grype(_file("kept/whoami_scratch_grype.json"), _file("kept/whoami_scratch_package_counts.json"))
    assert outcome(scratch, WHOAMI).operating_system_read


def test_tumbleweed_grype_without_counts_is_not_read() -> None:
    assert outcome(grype(_file("kept/tumbleweed_grype.json"), None), TUMBLEWEED).reasons == (
        "package_list_not_supplied",
    )


def test_a_scan_states_only_what_its_scanner_gives() -> None:
    report = wolfi_grype().report
    with pytest.raises(ValueError, match="a report of the scan's own scanner"):
        ToolScan("trivy", report, None, None, None, None, False, False)
    with pytest.raises(ValueError, match="a Grype scan states no database build time"):
        ToolScan("grype", report, None, None, "2026-11-25T00:00:00Z", None, False, False)
    with pytest.raises(ValueError, match="only a Grype scan has a package list"):
        ToolScan("trivy", None, None, wolfi_grype().package_counts, None, None, False, False)


def test_a_refused_file_stands_only_where_no_file_was_kept() -> None:
    kept = wolfi_grype()
    with pytest.raises(ValueError, match="a scan whose report the reader refused has no report"):
        ToolScan("grype", kept.report, None, None, None, None, True, False)
    with pytest.raises(ValueError, match="only a Grype scan with a report and no package list had its package list"):
        ToolScan("grype", kept.report, None, kept.package_counts, None, None, False, True)
    with pytest.raises(ValueError, match="only a Grype scan with a report and no package list had its package list"):
        ToolScan("grype", None, None, None, None, None, False, True)
    with pytest.raises(ValueError, match="only a Grype scan with a report and no package list had its package list"):
        ToolScan("trivy", wolfi_trivy().report, None, None, None, None, False, True)
