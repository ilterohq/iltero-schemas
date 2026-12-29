"""The reviewed runs of the pinned scanners over a container image and the vulnerability databases they read.

``RUNS.json`` holds, for each scanner a container image build or deploy may name, one run of each kind the contract
reviews (the run kinds of ``REQUIRED_SCANNER_SETTINGS``), in the shape ``scanners.common.runs`` describes, each
declaring its effects:

- ``container_image``: a scan of the one image the CLI staged in the working folder as the layout ``layout``, an Open
  Container Initiative (OCI) image layout whose index lists exactly one image manifest, so a scanner never chooses a
  platform. It reads the stage's read-only ``{database_folder}``. Its report is the one JSON document on standard
  output; Grype also writes the packages it read as a CycloneDX document named ``packages.json``.
- ``vulnerability_database_download`` and ``java_database_download``: Trivy's download of its vulnerability database
  and its Java database into the stage folder ``{database_stage_folder}``, each from the repository and manifest
  digest the server names (``{database_repository}`` and ``{java_database_repository}``).
- ``vulnerability_database_import``: Grype's import of the database archive the CLI downloaded and checked by SHA-256
  and size (``{database_archive}``) into the new, empty ``{database_stage_folder}``, once per stage.

Every Trivy run is told to stop itself after 60 minutes (``--timeout``); without that argument it does so after 5. A
shorter limit of the program that starts it still applies.

Each run's environment is closed and exact: ``HOME`` and ``XDG_CONFIG_HOME`` point at the run's new, empty home folder,
so no configuration file outside the run is read, ``TMPDIR`` at its temporary folder, ``PATH`` is ``/usr/bin:/bin``,
and the only other variables are the scanner settings the contract's rules rely on, at their values
(``REQUIRED_SCANNER_SETTINGS``). ``TMPDIR`` and ``PATH`` are written in the runs file, so the configuration digest
covers them. Each configuration file a run names is written empty. No image run is started with its network blocked.
A scan and the import are told by their arguments and settings never to connect, and their records state
``not_blocked``. What the scan matched against is shown by the database checks, not by the network. Each run still
states its ``network``: a record's ``outbound_network`` is compared with it, IaC scanner records state the network the
same way, and a CLI that blocks a run's connections can state ``blocked``.

A download may also pass on, from the job, the proxy it goes through and the certificates it trusts
(``optional_environment``: ``HTTPS_PROXY``, ``HTTP_PROXY``, ``NO_PROXY``, ``SSL_CERT_FILE`` and ``SSL_CERT_DIR``), each
only when the job sets it. These values never reach a record. The trust settings are not relied on: the database is
checked by its digest before any scan.

Image scans run on Linux and macOS only (``image_scans_run_on``): a run names no Windows environment.
"""

from __future__ import annotations

from collections.abc import Mapping
from importlib import resources
from types import MappingProxyType
from typing import Any

from iltero_schemas.models.common.strict_json import strict_json
from iltero_schemas.models.image.scanner_tools import IMAGE_SCANNER_TOOLS
from iltero_schemas.scanners.common.runs import ScannerRun, parse_scanner_run

__all__ = [
    "BASE_ENVIRONMENT",
    "CONTAINER_IMAGE_RUN",
    "DATABASE_STAGE_FOLDER",
    "DOWNLOAD_OPTIONAL_ENVIRONMENT",
    "IMAGE_SCANNER_RUNS",
    "IMAGE_SCAN_SYSTEMS",
    "REPOSITORY_REFERENCE_PLACEHOLDERS",
    "REQUIRED_SCANNER_SETTINGS",
    "SETTING_VARIABLE_PREFIXES",
    "image_scanner_configuration_digest",
    "image_scans_run_on",
    "parse_image_scanner_runs",
]

# The variables that change a scanner's own settings.
SETTING_VARIABLE_PREFIXES = ("GRYPE_", "SYFT_", "TRIVY_")
# The variables every image run sets besides its scanner settings, at these values, on Linux and macOS.
BASE_ENVIRONMENT: Mapping[str, str] = MappingProxyType(
    {
        "HOME": "{home_folder}",
        "XDG_CONFIG_HOME": "{home_folder}",
        "TMPDIR": "{temporary_folder}",
        "PATH": "/usr/bin:/bin",
    }
)
# The placeholders whose value is a repository reference rather than a path.
REPOSITORY_REFERENCE_PLACEHOLDERS = frozenset({"database_repository", "java_database_repository"})
# The placeholder of the folder a database run fills.
DATABASE_STAGE_FOLDER = "{database_stage_folder}"
# The variables a download may pass on from the job, each with the placeholder of its value: the proxy it goes
# through and the certificates it trusts. Upper-case names only, so no lower-case variant can name another proxy.
DOWNLOAD_OPTIONAL_ENVIRONMENT: Mapping[str, str] = MappingProxyType(
    {
        "HTTPS_PROXY": "{https_proxy}",
        "HTTP_PROXY": "{http_proxy}",
        "NO_PROXY": "{no_proxy}",
        "SSL_CERT_FILE": "{certificate_file}",
        "SSL_CERT_DIR": "{certificate_folder}",
    }
)
# The systems an image scan runs on, by the first word of the policy evaluator's platform key.
IMAGE_SCAN_SYSTEMS = frozenset({"linux", "darwin"})
# The run kind of a scan of a container image.
CONTAINER_IMAGE_RUN = "container_image"
# By scanner and run kind, every scanner setting the run sets by environment variable, at its value; its keys are the
# run kinds the contract reviews. Grype: the database folder, no update or update check, no age check by the scanner
# (the contract measures the age), no outside source, its database hash checked at start, and its end-of-life alerts
# on. Trivy takes every setting as an argument.
REQUIRED_SCANNER_SETTINGS: Mapping[str, Mapping[str, Mapping[str, str]]] = MappingProxyType(
    {
        "grype": MappingProxyType(
            {
                CONTAINER_IMAGE_RUN: MappingProxyType(
                    {
                        "GRYPE_ALERTS_ENABLE_EOL_DISTRO_WARNINGS": "true",
                        "GRYPE_CHECK_FOR_APP_UPDATE": "false",
                        "GRYPE_DB_AUTO_UPDATE": "false",
                        "GRYPE_DB_CACHE_DIR": "{database_folder}",
                        "GRYPE_DB_REQUIRE_UPDATE_CHECK": "false",
                        "GRYPE_DB_VALIDATE_AGE": "false",
                        "GRYPE_DB_VALIDATE_BY_HASH_ON_START": "true",
                        "GRYPE_EXTERNAL_SOURCES_ENABLE": "false",
                    }
                ),
                "vulnerability_database_import": MappingProxyType(
                    {
                        "GRYPE_CHECK_FOR_APP_UPDATE": "false",
                        "GRYPE_DB_AUTO_UPDATE": "false",
                        "GRYPE_DB_CACHE_DIR": DATABASE_STAGE_FOLDER,
                        "GRYPE_DB_VALIDATE_AGE": "false",
                        "GRYPE_DB_VALIDATE_BY_HASH_ON_START": "true",
                    }
                ),
            }
        ),
        "trivy": MappingProxyType(
            {
                CONTAINER_IMAGE_RUN: MappingProxyType({}),
                "vulnerability_database_download": MappingProxyType({}),
                "java_database_download": MappingProxyType({}),
            }
        ),
    }
)


def image_scans_run_on(platform: str) -> bool:
    """Whether image scans run on ``platform``, in the policy evaluator's words (``opa.platform_key``): Linux and macOS
    only, so never Windows."""
    return platform.partition("-")[0] in IMAGE_SCAN_SYSTEMS


def _image_run(tool: str, kind: str, raw: Any) -> ScannerRun:
    where = f"{tool}.{kind}"
    run = parse_scanner_run(raw, where)
    if run.windows_environment:
        raise ValueError(f"RUNS.json: {where} names no Windows environment: image scans run on Linux and macOS only")
    expected = {**BASE_ENVIRONMENT, **REQUIRED_SCANNER_SETTINGS[tool][kind]}
    if dict(run.environment_on(windows=False)) != expected:
        raise ValueError(
            f"RUNS.json: {where} sets exactly HOME, XDG_CONFIG_HOME, TMPDIR, PATH and the scanner settings the rules "
            f"rely on, at their values: {expected}"
        )
    if any(run.files.values()) or any(run.working_folder_files.values()):
        raise ValueError(f"RUNS.json: {where} writes each configuration file empty")
    texts = [*run.arguments, *run.environment_on(windows=False).values()]
    if any(DATABASE_STAGE_FOLDER in text for text in texts) != bool(run.database_files):
        raise ValueError(f"RUNS.json: {where} lists the files it writes exactly when it fills {DATABASE_STAGE_FOLDER}")
    downloads = bool(REPOSITORY_REFERENCE_PLACEHOLDERS & run.placeholders(windows=False))
    if downloads and run.network != "not_blocked":
        raise ValueError(f"RUNS.json: {where} downloads from a repository, so it states network not_blocked")
    if run.optional_environment and not downloads:
        raise ValueError(f"RUNS.json: {where} takes proxy settings only when it downloads from a repository")
    if downloads and dict(run.optional_environment) != dict(DOWNLOAD_OPTIONAL_ENVIRONMENT):
        raise ValueError(
            f"RUNS.json: {where} passes on from the job exactly the proxy and certificate settings a download may "
            f"take: {sorted(DOWNLOAD_OPTIONAL_ENVIRONMENT)}"
        )
    return run


def parse_image_scanner_runs(raw: Any) -> Mapping[str, Mapping[str, ScannerRun]]:
    """The runs an image ``RUNS.json`` document holds, by tool and run kind; ``ValueError`` when it is not one."""
    if not isinstance(raw, dict) or set(raw) != set(IMAGE_SCANNER_TOOLS):
        raise ValueError(
            "RUNS.json holds the runs of each scanner a container image build or deploy may name, and only those: "
            f"{IMAGE_SCANNER_TOOLS}"
        )
    runs: dict[str, Mapping[str, ScannerRun]] = {}
    for tool, by_kind in raw.items():
        reviewed = REQUIRED_SCANNER_SETTINGS[tool]
        if not isinstance(by_kind, dict) or set(by_kind) != set(reviewed):
            raise ValueError(f"RUNS.json: {tool} holds exactly the runs the contract reviews: {sorted(reviewed)}")
        runs[tool] = MappingProxyType({kind: _image_run(tool, kind, run) for kind, run in by_kind.items()})
    return MappingProxyType(runs)


IMAGE_SCANNER_RUNS: Mapping[str, Mapping[str, ScannerRun]] = parse_image_scanner_runs(
    strict_json(resources.files("iltero_schemas.scanners.image").joinpath("RUNS.json").read_bytes(), "RUNS.json")
)


def image_scanner_configuration_digest(tool: str, kind: str) -> str:
    """The configuration digest of the pinned run ``kind`` of ``tool``; ``KeyError`` when there is none."""
    return IMAGE_SCANNER_RUNS[tool][kind].configuration_digest
