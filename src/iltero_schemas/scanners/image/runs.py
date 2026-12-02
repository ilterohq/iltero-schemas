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

When the runs are filled, a repository reference is exactly one ``registry[:port]/path@sha256:<64 hex>``, with no tag
and no list, whose registry is a host name, never ``localhost``, a ``.local`` or ``.localhost`` name or an address; a
proxy is one ``http`` or ``https`` URL; ``NO_PROXY`` lists host names, domain suffixes or addresses; and every other
value is an absolute path, never a URL. Image scans run on Linux and macOS only: a run
names no Windows environment, and filling one for a Windows platform is refused, as is filling a run of a scanner the
pin holds no release of.
"""

from __future__ import annotations

import dataclasses
import re
from collections.abc import Mapping
from importlib import resources
from types import MappingProxyType
from typing import Any

from iltero_schemas.models.common.strict_json import strict_json
from iltero_schemas.models.image.scanner_tools import IMAGE_SCANNER_TOOLS
from iltero_schemas.scanners.common.pin import SCANNER_PIN
from iltero_schemas.scanners.common.runs import FilledScannerRun, ScannerRun, fill_scanner_run, parse_scanner_run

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
# One repository reference by digest: a registry host with an optional port, one or more lower-case path parts, and a
# SHA-256 digest; no tag, no comma, nothing else. ``check_served_database_repository`` then holds the host to a name.
_LABEL = r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"
_REPOSITORY_REFERENCE = re.compile(
    rf"(?P<host>{_LABEL}(?:\.{_LABEL})*|\[[0-9a-f:.]+\])(?::[0-9]{{1,5}})?"
    r"(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)+@sha256:[0-9a-f]{64}"
)
# Registry hosts a served database repository never names: the runner itself, or a name of its own network.
_LOCAL_HOST_SUFFIXES = (".local", ".localhost")
SERVED_DATABASE_HOST_REFUSAL = (
    "a served database repository names its registry by a host name, never localhost, a .local name or an IP address"
)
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
_PROXY_PLACEHOLDERS = frozenset({"https_proxy", "http_proxy"})
_PROXY_URL = re.compile(
    r"https?://(?:[A-Za-z0-9._~%!$&'()*+,;=-]+(?::[A-Za-z0-9._~%!$&'()*+,;=-]*)?@)?"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*|\[[0-9A-Fa-f:.]+\])"
    r"(?::[0-9]{1,5})?/?"
)
# One entry of ``NO_PROXY``: ``*``; a host name or a domain suffix (``.example.com``), with an optional port; an IPv4
# address or range, with an optional port; or an IPv6 address or range, bracketed when it names a port.
_NO_PROXY_ENTRY = re.compile(
    r"\*"
    r"|\.?[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*"
    r"(?:/[0-9]{1,3})?(?::[0-9]{1,5})?"
    r"|[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*(?:/[0-9]{1,3})?"
    r"|\[[0-9A-Fa-f:.]+\](?::[0-9]{1,5})?"
)
_OPTIONAL_VALUE_REFUSED = re.compile(r"^-|[\x00\r\n]")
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
    run = parse_scanner_run(raw, where, declares_its_effects=True)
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


def check_served_database_repository(reference: str, name: str) -> None:
    """Raise ``ValueError`` unless ``reference``, the value of ``name``, is exactly one repository reference by digest
    whose registry is a host name: a dotted name whose last label holds a letter, never ``localhost`` or a name ending
    in ``.local`` or ``.localhost``, so never an IP address."""
    match = _REPOSITORY_REFERENCE.fullmatch(reference)
    if match is None:
        raise ValueError(
            f"{name} is exactly one repository reference by digest, registry/path@sha256:<64 hex>, with no tag "
            "and no comma"
        )
    host = match.group("host")
    last = host.rpartition(".")[2]
    if "." not in host or not any(character.isalpha() for character in last) or host.endswith(_LOCAL_HOST_SUFFIXES):
        raise ValueError(SERVED_DATABASE_HOST_REFUSAL)


def _check_values(values: Mapping[str, str]) -> None:
    for name, value in values.items():
        if name in REPOSITORY_REFERENCE_PLACEHOLDERS:
            check_served_database_repository(value, name)
        elif not value.startswith("/") or "://" in value:
            raise ValueError(f"{name} is an absolute path, never a URL")


def _no_proxy_list(value: str) -> bool:
    """Whether ``value`` lists ``NO_PROXY`` entries separated by commas, each with optional spaces around it, the last
    one allowed to be empty."""
    entries = [entry.strip(" ") for entry in value.split(",")]
    if entries[-1] == "" and len(entries) > 1:
        entries.pop()
    return all(_NO_PROXY_ENTRY.fullmatch(entry) for entry in entries)


def _check_optional_values(run: ScannerRun, optional: Mapping[str, str]) -> dict[str, str]:
    """The variables ``optional`` sets, by the placeholder of each the run passes on from the job, as the run's
    environment names them; ``ValueError`` for a placeholder the run does not name and for a value its rule refuses,
    never repeating the value."""
    names = {placeholder.strip("{}"): name for name, placeholder in run.optional_environment.items()}
    if not set(optional) <= set(names):
        raise ValueError(f"the run passes on from the job only: {sorted(names)}")
    for placeholder, value in optional.items():
        name = names[placeholder]
        if not value or _OPTIONAL_VALUE_REFUSED.search(value):
            raise ValueError(f"the setting {name} is empty, starts with a dash or holds a NUL or a line break")
        if placeholder in _PROXY_PLACEHOLDERS and not _PROXY_URL.fullmatch(value):
            raise ValueError(f"the proxy setting {name} is not one proxy URL")
        if placeholder == "no_proxy" and not _no_proxy_list(value):
            raise ValueError(f"the proxy setting {name} is not a list of host names, domain suffixes or addresses")
        if placeholder in ("certificate_file", "certificate_folder") and (not value.startswith("/") or "://" in value):
            raise ValueError(f"the certificate setting {name} is not an absolute path")
    return {names[placeholder]: value for placeholder, value in sorted(optional.items())}


def filled_image_scanner_run(
    tool: str, kind: str, values: Mapping[str, str], platform: str, optional: Mapping[str, str]
) -> FilledScannerRun:
    """The pinned run ``kind`` of ``tool`` filled as ``fill_scanner_run`` fills it, for ``platform`` in the policy
    evaluator's words (``opa.platform_key``), with the variables of ``optional`` the job sets, by the placeholder of
    each (``https_proxy``, ``http_proxy``, ``no_proxy``, ``certificate_file``, ``certificate_folder``), added to its
    environment; a variable the job does not set is left out. Raises ``KeyError`` for a run the runs file does not hold
    and ``ValueError`` for a scanner the pin holds no release of, a platform an image scan does not run on, such as
    Windows, a repository reference that is not exactly one reference by digest or whose registry is not a host name,
    a proxy setting the run does not take or whose value is not one proxy URL, list of hosts or absolute path, any
    other value that is not an absolute path, or values ``fill_scanner_run`` refuses."""
    run = IMAGE_SCANNER_RUNS[tool][kind]
    if tool not in SCANNER_PIN.tools:
        raise ValueError(f"the scanner pin holds no release of {tool}, so the Iltero CLI runs none")
    if not image_scans_run_on(platform):
        raise ValueError(f"image scans run on Linux and macOS only, not on {platform}")
    filled = fill_scanner_run(run, values, False, f"the {tool} {kind} run")
    _check_values(values)
    passed_on = _check_optional_values(run, optional)
    return dataclasses.replace(filled, environment=MappingProxyType({**filled.environment, **passed_on}))


def image_scanner_configuration_digest(tool: str, kind: str) -> str:
    """The configuration digest of the pinned run ``kind`` of ``tool``; ``KeyError`` when there is none."""
    return IMAGE_SCANNER_RUNS[tool][kind].configuration_digest
