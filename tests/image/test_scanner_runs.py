"""The reviewed runs of each pinned scanner over a container image and its databases, their configuration digests,
their closed environments, how they are filled and what loading the runs refuses."""

from __future__ import annotations

import copy
import dataclasses
from importlib import resources
from typing import Any

import pytest

from iltero_schemas.canonical import digest_of
from iltero_schemas.models.common.strict_json import strict_json
from iltero_schemas.models.image.scanner_tools import IMAGE_SCANNER_TOOLS
from iltero_schemas.scanners.common.pin import SCANNER_PIN
from iltero_schemas.scanners.image import runs as image_runs
from iltero_schemas.scanners.image.runs import (
    BASE_ENVIRONMENT,
    IMAGE_SCANNER_RUNS,
    REQUIRED_SCANNER_SETTINGS,
    filled_image_scanner_run,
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
    ("trivy", "container_image"): "6a288d82cf4e2d46ec8c7205d60f1c74737f44e67926e1bf61828ca48c438ed2",
    ("trivy", "java_database_download"): "342f0ecc0c26aad75fdc0aed70e5de9d63d6437a0d5310351cac85007afaf204",
    ("trivy", "vulnerability_database_download"): "4c310e033a6ad4f85a8835ae3948c408eb1e68641e4bcaf1c900b9c8050be1ab",
}
VALUES = {
    "working_folder": "/w/run",
    "home_folder": "/w/home",
    "temporary_folder": "/w/tmp",
    "config_file": "/w/own/config.yaml",
    "database_folder": "/w/stage/databases",
    "database_stage_folder": "/w/stage/new-databases",
    "database_repository": "ghcr.io/aquasecurity/trivy-db@sha256:" + "a" * 64,
    "java_database_repository": "ghcr.io/aquasecurity/trivy-java-db@sha256:" + "b" * 64,
    "database_archive": "/w/stage/vulnerability-db.tar.zst",
}
ALL_RUNS = sorted((tool, kind) for tool, runs in REQUIRED_SCANNER_SETTINGS.items() for kind in runs)


@pytest.fixture(autouse=True)
def _grype_pinned(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fill runs as the pin will once it holds Grype, so these tests hold before and after its release is pinned."""
    programs = {"grype": SCANNER_PIN.programs["trivy"], **SCANNER_PIN.programs}
    monkeypatch.setattr(image_runs, "SCANNER_PIN", dataclasses.replace(SCANNER_PIN, programs=programs))


def _values(tool: str, kind: str, **changed: str) -> dict[str, str]:
    needed = IMAGE_SCANNER_RUNS[tool][kind].placeholders(windows=False)
    return {name: value for name, value in {**VALUES, **changed}.items() if name in needed}


def _fill(tool: str, kind: str, platform: str = "linux-x86_64", **changed: str) -> Any:
    return filled_image_scanner_run(tool, kind, _values(tool, kind, **changed), platform, {})


def _fill_passing_on(kind: str, optional: dict[str, str]) -> Any:
    """The Trivy run ``kind`` filled with the job's ``optional`` settings passed on."""
    return filled_image_scanner_run("trivy", kind, _values("trivy", kind), "linux-x86_64", optional)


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


def test_the_grype_scan_reads_the_staged_layout_with_its_configuration_and_writes_a_second_report() -> None:
    run = _fill("grype", "container_image")
    assert run.arguments[:3] == ("layout", "--from", "oci-dir")
    assert run.arguments[run.arguments.index("-c") + 1] == "/w/own/config.yaml"
    assert run.output_files == ("packages.json",) and "cyclonedx-json=packages.json" in run.arguments
    assert dict(run.files) == {"/w/own/config.yaml": ""}
    assert run.environment["GRYPE_DB_CACHE_DIR"] == "/w/stage/databases" and run.network == "not_blocked"
    assert IMAGE_SCANNER_RUNS["grype"]["container_image"].standard_output == "json_report"


def test_the_trivy_scan_keeps_no_cache_names_its_ignore_file_by_a_fixed_name_and_reads_the_staged_layout() -> None:
    arguments = _fill("trivy", "container_image", "darwin-aarch64").arguments
    assert arguments[arguments.index("--input") + 1] == "layout"
    assert arguments[arguments.index("--cache-backend") + 1] == "memory"
    assert arguments[arguments.index("--cache-dir") + 1] == "/w/stage/databases"
    assert arguments[arguments.index("--ignorefile") + 1] == "empty-ignore"
    assert dict(_fill("trivy", "container_image").working_folder_files) == {"empty-ignore": ""}
    for flag in ("--skip-db-update", "--skip-java-db-update", "--offline-scan", "--list-all-pkgs", "--show-suppressed"):
        assert flag in arguments
    assert "--platform" not in arguments


def test_the_database_runs_fill_the_stage_folder_by_digest_and_import_once_writing_text_that_is_never_read() -> None:
    download = _fill("trivy", "vulnerability_database_download")
    assert download.arguments[download.arguments.index("--db-repository") + 1].endswith("@sha256:" + "a" * 64)
    assert download.arguments[download.arguments.index("--cache-dir") + 1] == "/w/stage/new-databases"
    assert "--download-java-db-only" in _fill("trivy", "java_database_download").arguments
    imported = _fill("grype", "vulnerability_database_import", "linux-aarch64")
    assert imported.arguments[-3:] == ("db", "import", "/w/stage/vulnerability-db.tar.zst")
    assert imported.environment["GRYPE_DB_CACHE_DIR"] == "/w/stage/new-databases"
    for tool, kind in (("trivy", "vulnerability_database_download"), ("trivy", "java_database_download"),
                       ("grype", "vulnerability_database_import")):  # fmt: skip
        assert IMAGE_SCANNER_RUNS[tool][kind].standard_output == "text"


@pytest.mark.parametrize(
    "reference",
    [
        "ghcr.io/aquasecurity/trivy-db@sha256:" + "a" * 64 + ",mirror.gcr.io/aquasec/trivy-db:2",
        "ghcr.io/aquasecurity/trivy-db:2",
        "ghcr.io/aquasecurity/trivy-db:2@sha256:" + "a" * 64,
        "ghcr.io/aquasecurity/trivy-db",
        "ghcr.io/aquasecurity/trivy-db@sha256:" + "a" * 63,
        "https://ghcr.io/aquasecurity/trivy-db@sha256:" + "a" * 64,
    ],
    ids=["a comma", "a tag", "a tag beside the digest", "no digest", "a short digest", "a URL"],
)
def test_a_repository_reference_that_is_not_exactly_one_by_digest_is_refused(reference: str) -> None:
    for name, kind in (("database_repository", "vulnerability_database_download"),
                       ("java_database_repository", "java_database_download")):  # fmt: skip
        with pytest.raises(ValueError, match=f"{name} is exactly one repository reference by digest"):
            _fill("trivy", kind, **{name: reference})


@pytest.mark.parametrize(
    "registry",
    [
        "aquasecurity",
        "localhost",
        "localhost" + ":5000",
        "10.0.0.5",
        "10.0.0.5:5000",
        "[fe80::1]:5000",
        "mirror.local",
        "registry.localhost",
    ],
)
def test_a_served_database_repository_names_its_registry_by_a_host_name(registry: str) -> None:
    reference = f"{registry}/aquasecurity/trivy-db@sha256:" + "a" * 64
    with pytest.raises(ValueError, match="names its registry by a host name, never localhost, a .local name or an IP"):
        _fill("trivy", "vulnerability_database_download", database_repository=reference)


def test_a_repository_reference_with_a_registry_port_is_one_reference() -> None:
    reference = "registry.example.com:5000/mirror/trivy-db@sha256:" + "c" * 64
    run = _fill("trivy", "vulnerability_database_download", database_repository=reference)
    assert reference in run.arguments


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("database_archive", "https://grype.anchore.io/databases/v6/vulnerability-db.tar.zst"),
        ("database_archive", "vulnerability-db.tar.zst"),
        ("database_archive", "/w/stage/file://x"),
        ("config_file", "config.yaml"),
    ],
    ids=["an archive by URL", "a relative archive", "a path holding a URL", "a relative configuration file"],
)
def test_a_path_that_is_not_absolute_or_is_a_url_is_refused(name: str, value: str) -> None:
    with pytest.raises(ValueError, match=f"{name} is an absolute path, never a URL"):
        _fill("grype", "vulnerability_database_import", **{name: value})


PROXIES = {
    "https_proxy": "http://user:p%40ss@proxy.example.com:3128/",
    "http_proxy": "http://10.0.0.1:3128",
    "no_proxy": "localhost, .internal.example.com ,registry.example.com:5000,10.0.0.0/8,::1,[::1]:8080,*,",
    "certificate_file": "/etc/ssl/certs/ca-certificates.crt",
    "certificate_folder": "/etc/ssl/certs",
}


def test_a_download_passes_on_only_the_proxy_settings_the_job_sets() -> None:
    environment = _fill_passing_on("vulnerability_database_download", PROXIES).environment
    assert {name: environment[name] for name in ("HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY")} == {
        "HTTPS_PROXY": PROXIES["https_proxy"],
        "HTTP_PROXY": PROXIES["http_proxy"],
        "NO_PROXY": PROXIES["no_proxy"],
    }
    assert environment["SSL_CERT_FILE"] == PROXIES["certificate_file"]
    unset = _fill_passing_on("java_database_download", {"https_proxy": PROXIES["https_proxy"]}).environment
    assert "HTTPS_PROXY" in unset and not {"HTTP_PROXY", "NO_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR"} & set(unset)


@pytest.mark.parametrize(
    ("kind", "optional", "message"),
    [
        ("container_image", {"https_proxy": PROXIES["https_proxy"]}, "the run passes on from the job only"),
        ("vulnerability_database_download", {"all_proxy": "http://p.example.com"}, "passes on from the job only"),
        ("vulnerability_database_download", {"https_proxy": "socks5://p.example.com"}, "HTTPS_PROXY is not one proxy"),
        ("vulnerability_database_download", {"https_proxy": "http://p.example.com/path"}, "is not one proxy URL"),
        ("vulnerability_database_download", {"http_proxy": "http://a.example.com,http://b"}, "is not one proxy URL"),
        ("vulnerability_database_download", {"http_proxy": "p.example.com:3128"}, "HTTP_PROXY is not one proxy URL"),
        ("vulnerability_database_download", {"no_proxy": "a.example.com,,b"}, "NO_PROXY is not a list of host names"),
        ("vulnerability_database_download", {"no_proxy": "*.example.com"}, "NO_PROXY is not a list of host names"),
        ("vulnerability_database_download", {"no_proxy": "a b.example.com"}, "NO_PROXY is not a list of host names"),
        ("vulnerability_database_download", {"certificate_file": "ca.pem"}, "SSL_CERT_FILE is not an absolute path"),
        ("vulnerability_database_download", {"certificate_folder": "file:///c"}, "SSL_CERT_DIR is not an absolute"),
        ("vulnerability_database_download", {"https_proxy": ""}, "HTTPS_PROXY is empty, starts with a dash"),
        ("vulnerability_database_download", {"no_proxy": "a.example.com\nb"}, "holds a NUL or a line break"),
        ("vulnerability_database_download", {"certificate_file": "-/ca.pem"}, "starts with a dash"),
    ],
)
def test_a_proxy_setting_a_run_does_not_take_or_does_not_read_as_its_kind_is_refused_without_its_value(
    kind: str, optional: dict[str, str], message: str
) -> None:
    with pytest.raises(ValueError, match=message) as refused:
        _fill_passing_on(kind, optional)
    assert all(value not in str(refused.value) for value in optional.values() if value)


@pytest.mark.parametrize("platform", ["windows-x86_64", "windows-aarch64"])
def test_an_image_run_for_a_windows_platform_is_refused(platform: str) -> None:
    with pytest.raises(ValueError, match="image scans run on Linux and macOS only"):
        _fill("trivy", "container_image", platform)


def test_a_run_of_a_scanner_the_pin_holds_no_release_of_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    without_grype = {tool: release for tool, release in SCANNER_PIN.programs.items() if tool != "grype"}
    monkeypatch.setattr(image_runs, "SCANNER_PIN", dataclasses.replace(SCANNER_PIN, programs=without_grype))
    with pytest.raises(ValueError, match="the scanner pin holds no release of grype"):
        _fill("grype", "container_image")


def test_a_run_the_runs_file_does_not_hold_is_a_key_error() -> None:
    with pytest.raises(KeyError):
        filled_image_scanner_run("grype", "java_database_download", VALUES, "linux-x86_64", {})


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
