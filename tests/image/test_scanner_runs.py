"""The reviewed runs of each pinned scanner over a container image and its databases, their configuration digests,
their closed environments, the registry a served database repository names and what loading the runs refuses."""

from __future__ import annotations

import copy
from importlib import resources
from typing import Any

import pytest

from iltero_schemas.canonical import digest_of
from iltero_schemas.models.common.strict_json import strict_json
from iltero_schemas.models.image.scanner_tools import IMAGE_SCANNER_TOOLS
from iltero_schemas.scanners.image.runs import (
    BASE_ENVIRONMENT,
    IMAGE_SCANNER_RUNS,
    REQUIRED_SCANNER_SETTINGS,
    image_scanner_configuration_digest,
    parse_image_scanner_runs,
)

RAW: dict[str, Any] = strict_json(
    resources.files("iltero_schemas.scanners.image").joinpath("RUNS.json").read_bytes(), "RUNS.json"
)
# Each run's configuration digest: a change to a run changes its digest, and this list with it.
CONFIGURATION_DIGESTS = {
    ("grype", "container_image"): "2857891fc2a9a489992a0673a7b65f0765a10f354d761a4b29fe83f9e4d2d3a0",
    ("grype", "vulnerability_database_import"): "bd84d606d2951f232b298ddbc07e2ae0511a6eab997bdcbd21c2b14b68c689bc",
    ("trivy", "container_image"): "31719cf44c4e898972cd15b824a07fdc7a3e8d4d61e3bb94a3e8dd159b1988ac",
    ("trivy", "java_database_download"): "3de377de32f4e0c101a1f2ee6e8df4ac0d27ff6ddd5d2badeecac45b65b33ab3",
    ("trivy", "vulnerability_database_download"): "eb87bd6a776b14845afe53f0600cd8b0727d3832e42a6d0fea8a51250d5896e3",
}
ALL_RUNS = sorted((tool, kind) for tool, runs in REQUIRED_SCANNER_SETTINGS.items() for kind in runs)


def test_every_scanner_an_image_build_or_deploy_may_name_has_exactly_the_reviewed_runs() -> None:
    assert set(IMAGE_SCANNER_RUNS) == set(IMAGE_SCANNER_TOOLS)
    assert {tool: set(runs) for tool, runs in IMAGE_SCANNER_RUNS.items()} == {
        tool: set(kinds) for tool, kinds in REQUIRED_SCANNER_SETTINGS.items()
    }


def test_each_image_run_s_configuration_digest_is_the_digest_of_its_entry() -> None:
    for tool, runs in RAW.items():
        for kind, run in runs.items():
            assert image_scanner_configuration_digest(tool, kind) == digest_of(run)
            assert "sha256:" + CONFIGURATION_DIGESTS[(tool, kind)] == digest_of(run)


@pytest.mark.parametrize(("tool", "kind"), ALL_RUNS)
def test_the_environment_is_exactly_the_base_and_every_setting_the_run_relies_on(tool: str, kind: str) -> None:
    environment = dict(IMAGE_SCANNER_RUNS[tool][kind].environment_on(windows=False))
    assert environment == {**BASE_ENVIRONMENT, **REQUIRED_SCANNER_SETTINGS[tool][kind]}
    assert environment["HOME"] == environment["XDG_CONFIG_HOME"] == "{home_folder}"


def test_grype_checks_its_database_hash_raises_end_of_life_alerts_and_never_updates_or_looks_outside() -> None:
    scan = REQUIRED_SCANNER_SETTINGS["grype"]["container_image"]
    imported = REQUIRED_SCANNER_SETTINGS["grype"]["vulnerability_database_import"]
    assert scan["GRYPE_DB_VALIDATE_BY_HASH_ON_START"] == imported["GRYPE_DB_VALIDATE_BY_HASH_ON_START"] == "true"
    assert scan["GRYPE_ALERTS_ENABLE_EOL_DISTRO_WARNINGS"] == "true"
    for name in ("GRYPE_DB_AUTO_UPDATE", "GRYPE_CHECK_FOR_APP_UPDATE", "GRYPE_DB_VALIDATE_AGE"):
        assert scan[name] == imported[name] == "false"
    assert scan["GRYPE_EXTERNAL_SOURCES_ENABLE"] == "false"
    assert (scan["GRYPE_DB_CACHE_DIR"], imported["GRYPE_DB_CACHE_DIR"]) == (
        "{database_folder}",
        "{database_stage_folder}",
    )


def test_no_image_run_is_started_with_its_network_blocked() -> None:
    assert {IMAGE_SCANNER_RUNS[tool][kind].network for tool, kind in ALL_RUNS} == {"not_blocked"}


def test_each_database_run_lists_the_files_its_stage_folder_holds_afterwards_and_no_scan_lists_any() -> None:
    files = {(tool, kind): IMAGE_SCANNER_RUNS[tool][kind].database_files for tool, kind in ALL_RUNS}
    assert files == {
        ("grype", "container_image"): (),
        ("grype", "vulnerability_database_import"): ("6/import.json", "6/vulnerability.db"),
        ("trivy", "container_image"): (),
        ("trivy", "java_database_download"): ("java-db/metadata.json", "java-db/trivy-java.db"),
        ("trivy", "vulnerability_database_download"): ("db/metadata.json", "db/trivy.db"),
    }


def _argument_after(tool: str, kind: str, flag: str) -> str:
    arguments = IMAGE_SCANNER_RUNS[tool][kind].arguments
    return arguments[arguments.index(flag) + 1]


def test_the_grype_scan_reads_the_staged_layout_with_an_empty_configuration_and_writes_a_second_report() -> None:
    run = IMAGE_SCANNER_RUNS["grype"]["container_image"]
    assert run.arguments[:3] == ("layout", "--from", "oci-dir")
    assert _argument_after("grype", "container_image", "-c") == "{config_file}"
    assert run.output_files == ("packages.json",) and "cyclonedx-json=packages.json" in run.arguments
    assert dict(run.files) == {"config_file": ""} and run.standard_output == "json_report"


def test_the_trivy_scan_keeps_no_cache_names_its_ignore_file_by_a_fixed_name_and_reads_the_staged_layout() -> None:
    run = IMAGE_SCANNER_RUNS["trivy"]["container_image"]
    assert _argument_after("trivy", "container_image", "--input") == "layout"
    assert _argument_after("trivy", "container_image", "--cache-backend") == "memory"
    assert _argument_after("trivy", "container_image", "--cache-dir") == "{database_folder}"
    assert _argument_after("trivy", "container_image", "--ignorefile") == "empty-ignore"
    assert dict(run.working_folder_files) == {"empty-ignore": ""}
    for flag in ("--skip-db-update", "--skip-java-db-update", "--offline-scan", "--list-all-pkgs", "--show-suppressed"):
        assert flag in run.arguments
    assert "--platform" not in run.arguments


def test_every_trivy_run_may_take_an_hour_instead_of_the_five_minutes_trivy_stops_itself_after() -> None:
    kinds = [kind for tool, kind in ALL_RUNS if tool == "trivy"]
    assert len(kinds) == 3
    assert {_argument_after("trivy", kind, "--timeout") for kind in kinds} == {"60m"}


def test_the_database_runs_fill_the_stage_folder_by_digest_and_write_text_that_is_never_read() -> None:
    assert _argument_after("trivy", "vulnerability_database_download", "--db-repository") == "{database_repository}"
    assert _argument_after("trivy", "java_database_download", "--java-db-repository") == "{java_database_repository}"
    assert "--download-java-db-only" in IMAGE_SCANNER_RUNS["trivy"]["java_database_download"].arguments
    assert IMAGE_SCANNER_RUNS["grype"]["vulnerability_database_import"].arguments[-3:] == (
        "db",
        "import",
        "{database_archive}",
    )
    for tool, kind in (
        ("trivy", "vulnerability_database_download"),
        ("trivy", "java_database_download"),
        ("grype", "vulnerability_database_import"),
    ):
        run = IMAGE_SCANNER_RUNS[tool][kind]
        assert run.standard_output == "text"
        assert any("{database_stage_folder}" in text for text in [*run.arguments, *run.environment.values()])


def _changed(tool: str, kind: str, change: Any) -> dict[str, Any]:
    raw = copy.deepcopy(RAW)
    change(raw[tool][kind])
    return raw


ENVIRONMENT = "sets exactly HOME, XDG_CONFIG_HOME, TMPDIR, PATH and the scanner settings the rules rely on"


@pytest.mark.parametrize(
    ("raw", "message"),
    [
        ({"grype": RAW["grype"]}, "holds the runs of each scanner a container image build or deploy may name"),
        ({**RAW, "checkov": RAW["trivy"]}, "holds the runs of each scanner a container image build or deploy"),
        ({**RAW, "grype": {"container_image": RAW["grype"]["container_image"]}}, "exactly the runs the contract"),
        ({**RAW, "trivy": {**RAW["trivy"], "plan": RAW["trivy"]["container_image"]}}, "exactly the runs the contract"),
        (
            _changed("trivy", "container_image", lambda run: run["windows_environment"].update(PATH="C:\\x")),
            "names no Windows environment: image scans run on Linux and macOS only",
        ),
        (
            _changed("grype", "container_image", lambda run: run["environment"].update(GRYPE_OUTPUT="table")),
            ENVIRONMENT,
        ),
        (
            _changed("trivy", "container_image", lambda run: run["environment"].update(TRIVY_SEVERITY="CRITICAL")),
            ENVIRONMENT,
        ),
        (
            _changed("grype", "container_image", lambda run: run["posix_environment"].update(SYFT_EXCLUDE="./x")),
            ENVIRONMENT,
        ),
        (
            _changed(
                "grype", "container_image", lambda run: run["environment"].pop("GRYPE_DB_VALIDATE_BY_HASH_ON_START")
            ),
            ENVIRONMENT,
        ),
        (
            _changed(
                "grype",
                "container_image",
                lambda run: run["environment"].update(GRYPE_ALERTS_ENABLE_EOL_DISTRO_WARNINGS="false"),
            ),
            ENVIRONMENT,
        ),
        (
            _changed(
                "grype", "vulnerability_database_import", lambda run: run["environment"].pop("GRYPE_DB_VALIDATE_AGE")
            ),
            ENVIRONMENT,
        ),
        (
            _changed("grype", "container_image", lambda run: run["environment"].update(XDG_CONFIG_HOME="/h")),
            ENVIRONMENT,
        ),
        (_changed("trivy", "container_image", lambda run: run["environment"].pop("XDG_CONFIG_HOME")), ENVIRONMENT),
        (_changed("trivy", "container_image", lambda run: run["environment"].pop("TMPDIR")), ENVIRONMENT),
        (
            _changed("trivy", "container_image", lambda run: run["posix_environment"].update(PATH="/opt/bin")),
            ENVIRONMENT,
        ),
        (_changed("trivy", "container_image", lambda run: run["environment"].update(LD_PRELOAD="/x.so")), ENVIRONMENT),
        (
            _changed("grype", "container_image", lambda run: run["environment"].update(DYLD_INSERT_LIBRARIES="/x")),
            ENVIRONMENT,
        ),
        (
            _changed("trivy", "container_image", lambda run: run["environment"].update(GODEBUG="x509sha1=1")),
            ENVIRONMENT,
        ),
        (_changed("trivy", "container_image", lambda run: run["environment"].update(SSL_CERT_FILE="/ca")), ENVIRONMENT),
        (
            _changed(
                "trivy", "vulnerability_database_download", lambda run: run["environment"].update(HTTPS_PROXY="h")
            ),
            "names each environment variable once on each system",
        ),
        (_changed("trivy", "container_image", lambda run: run["environment"].update(DOCKER_CONFIG="/d")), ENVIRONMENT),
        (_changed("grype", "container_image", lambda run: run["environment"].update(XDG_CACHE_HOME="/c")), ENVIRONMENT),
        (
            _changed("grype", "container_image", lambda run: run["files"].update(config_file="fail-on-severity: low")),
            "writes each configuration file empty",
        ),
        (
            _changed("trivy", "container_image", lambda run: run["working_folder_files"].update({"empty-ignore": "x"})),
            "writes each configuration file empty",
        ),
        (
            _changed("trivy", "vulnerability_database_download", lambda run: run.update(database_files=[])),
            "lists the files it writes exactly when it fills {database_stage_folder}",
        ),
        (
            _changed("trivy", "container_image", lambda run: run.update(database_files=["db/trivy.db"])),
            "lists the files it writes exactly when it fills {database_stage_folder}",
        ),
        (
            _changed("trivy", "java_database_download", lambda run: run.update(network="blocked")),
            "downloads from a repository, so it states network not_blocked",
        ),
        (
            _changed(
                "trivy",
                "container_image",
                lambda run: run.update(optional_environment={"HTTPS_PROXY": "{https_proxy}"}),
            ),
            "takes proxy settings only when it downloads from a repository",
        ),
        (
            _changed(
                "trivy",
                "vulnerability_database_download",
                lambda run: run["optional_environment"].update(HTTPS_PROXY="{proxy}"),
            ),
            "passes on from the job exactly the proxy and certificate settings a download may take",
        ),
        (
            _changed("trivy", "java_database_download", lambda run: run["optional_environment"].pop("NO_PROXY")),
            "passes on from the job exactly the proxy and certificate settings a download may take",
        ),
        (
            _changed(
                "trivy",
                "vulnerability_database_download",
                lambda run: run["optional_environment"].update(ALL_PROXY="{all_proxy}"),
            ),
            "passes on from the job exactly the proxy and certificate settings a download may take",
        ),
        (_changed("trivy", "container_image", lambda run: run.update(network="open")), "network is one of"),
        (_changed("trivy", "container_image", lambda run: run.pop("network")), "holds exactly"),
    ],
    ids=[
        "a scanner missing",
        "a scanner of another change type",
        "a run missing",
        "a run kind the contract does not review",
        "a Windows environment",
        "an outside Grype variable",
        "an outside Trivy variable",
        "an outside Syft variable",
        "a setting the rules rely on missing",
        "a setting at another value",
        "the import's age check left on",
        "a configuration folder outside the run",
        "no configuration folder variable",
        "no temporary folder variable",
        "another program search path",
        "a preloaded library",
        "a macOS inserted library",
        "a Go runtime setting",
        "another certificate file",
        "a proxy",
        "a Docker configuration",
        "a cache folder",
        "a configuration file that is not empty",
        "an ignore file that is not empty",
        "a download listing no files",
        "a scan listing database files",
        "a download blocked from the network",
        "proxy settings on a scan",
        "a proxy setting under another placeholder",
        "a proxy setting missing",
        "an ALL_PROXY variable",
        "an unknown network",
        "no network field",
    ],
)
def test_an_image_runs_document_that_is_not_one_is_refused(raw: dict[str, Any], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        parse_image_scanner_runs(raw)
