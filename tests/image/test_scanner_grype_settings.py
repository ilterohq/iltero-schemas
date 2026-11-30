"""The Grype settings of the Iltero CLI's run: taken from the run where the run sets them, and compared where they can
change a match, a fix state or the findings shown."""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest

from iltero_schemas.models.image.scanner_reports.grype_configuration import KEPT_SECTION_KEYS, KEPT_TOP_LEVEL_KEYS
from iltero_schemas.scanners.image.grype_settings import (
    BUILT_IN_IGNORE_RULES,
    REVIEWED_GRYPE_SETTINGS,
    holds_an_ignore_rule_of_its_own,
    runs_with_the_cli_settings,
)
from iltero_schemas.scanners.image.runs import IMAGE_SCANNER_RUNS, REQUIRED_SCANNER_SETTINGS
from tests.conftest import VECTORS

CAPTURED: dict[str, Any] = json.loads(
    (VECTORS / "scanner_reports" / "image" / "kept" / "osrelease_only_grype.json").read_text(encoding="utf-8")
)["configuration"]


def test_the_reviewed_settings_are_exactly_the_kept_list() -> None:
    assert set(REVIEWED_GRYPE_SETTINGS) == KEPT_TOP_LEVEL_KEYS | set(KEPT_SECTION_KEYS)
    for section, keys in KEPT_SECTION_KEYS.items():
        assert set(REVIEWED_GRYPE_SETTINGS[section]) == keys


def test_the_settings_the_run_sets_take_the_runs_values() -> None:
    variables = REQUIRED_SCANNER_SETTINGS["grype"]["container_image"]
    arguments = IMAGE_SCANNER_RUNS["grype"]["container_image"].arguments
    assert REVIEWED_GRYPE_SETTINGS["alerts"] == {
        "enable-eol-distro-warnings": variables["GRYPE_ALERTS_ENABLE_EOL_DISTRO_WARNINGS"] == "true"
    }
    assert REVIEWED_GRYPE_SETTINGS["db"] == {
        "auto-update": variables["GRYPE_DB_AUTO_UPDATE"] == "true",
        "validate-by-hash-on-start": variables["GRYPE_DB_VALIDATE_BY_HASH_ON_START"] == "true",
    }
    assert REVIEWED_GRYPE_SETTINGS["externalSources"] == {
        "enable": variables["GRYPE_EXTERNAL_SOURCES_ENABLE"] == "true"
    }
    assert REVIEWED_GRYPE_SETTINGS["by-cve"] is ("--by-cve" in arguments)
    assert REVIEWED_GRYPE_SETTINGS["from"] == [arguments[arguments.index("--from") + 1]]
    assert REVIEWED_GRYPE_SETTINGS["output"] == [
        value for name, value in zip(arguments, arguments[1:], strict=False) if name == "-o"
    ]


def test_the_captured_settings_of_the_pinned_run_are_the_clis() -> None:
    assert runs_with_the_cli_settings(CAPTURED, [])


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("only-fixed", True),
        ("by-cve", False),
        ("exclude", ["/usr/**"]),
        ("by-cve", 1),
        ("output", ["json"]),
        ("output", ["json", "table"]),
        ("output", ["json", "cyclonedx-json=a.json", "cyclonedx-json=b.json"]),
        ("output", ["json", "cyclonedx-json="]),
    ],
)
def test_a_setting_other_than_the_clis_is_found(key: str, value: Any) -> None:
    assert not runs_with_the_cli_settings({**CAPTURED, key: value}, [])


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("output", ["cyclonedx-json=sbom.json", "json"]),
        ("dev", {"db": {"debug": True}}),
        ("default-image-pull-source", "docker"),
        ("db", {"auto-update": True, "validate-by-hash-on-start": True}),
        ("vex-documents", ["vex.json"]),
    ],
)
def test_a_setting_that_changes_no_match_or_that_another_reason_reads_is_not_compared(key: str, value: Any) -> None:
    assert runs_with_the_cli_settings({**CAPTURED, key: value}, [])


def test_one_ignore_rule_of_the_projects_gives_only_its_own_reason() -> None:
    rule = copy.deepcopy(CAPTURED["ignore"][0]) | {"vulnerability": "CVE-2026-0001"}
    with_rule = {**CAPTURED, "ignore": [*CAPTURED["ignore"], rule]}
    assert runs_with_the_cli_settings(with_rule, [])
    assert holds_an_ignore_rule_of_its_own(with_rule)


def test_a_missing_or_unknown_setting_is_not_reviewed() -> None:
    missing = {key: value for key, value in CAPTURED.items() if key != "only-notfixed"}
    assert not runs_with_the_cli_settings(missing, [])
    assert not runs_with_the_cli_settings(CAPTURED, ["new-filter"])


def test_grypes_own_kernel_header_rules_are_no_ignore_rule_of_the_projects() -> None:
    assert len(BUILT_IN_IGNORE_RULES) == 4
    assert not holds_an_ignore_rule_of_its_own(CAPTURED)


def test_an_ignore_rule_or_a_vex_document_of_the_projects_is_its_own() -> None:
    rule = copy.deepcopy(CAPTURED["ignore"][0]) | {"vulnerability": "CVE-2026-0001"}
    assert holds_an_ignore_rule_of_its_own({**CAPTURED, "ignore": [*CAPTURED["ignore"], rule]})
    assert holds_an_ignore_rule_of_its_own({**CAPTURED, "vex-documents": ["vex.json"]})
