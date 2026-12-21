"""The part of Grype's configuration echo a kept Grype report holds.

Grype writes every setting it ran with into its report (``descriptor.configuration``), whatever set it: a flag, an
environment variable or a configuration file. A setting that filters what Grype matches or reports, such as
``only-fixed`` or an ``ignore`` rule, shows there. The kept report holds the values of a closed list of these settings,
in Grype's own spelling, and the names of any setting this list does not know, so a check can tell a report whose
settings were all the reviewed ones from one whose were not, including one from a later release with a new setting.
The rest of the echo, such as the database folder on the runner, is never kept.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import Any

from iltero_schemas.models.image.scanner_reports.common import ReportError

__all__ = [
    "KEPT_SECTION_KEYS",
    "KEPT_TOP_LEVEL_KEYS",
    "KEY_SEPARATOR",
    "KNOWN_SECTION_KEYS",
    "KNOWN_TOP_LEVEL_KEYS",
    "SOURCES_WITH_THE_IMAGES_OWN_MANIFEST",
    "check_kept_configuration",
    "check_source",
    "kept_configuration",
]

# The settings whose values a kept report holds, by their place in the echo: a top-level key, or a key of one of the
# sections the next table names. Each can change what Grype matches, the fix state it gives, what it hides or reports,
# or what it read: the outputs and the file it wrote, the distribution or platform it was told to assume, the
# packages, fix states and vulnerabilities it was told to leave out, its ignore rules and VEX documents (statements
# that a product is not affected), how it searched the image, whether it matched by CVE id or added CPEs, its matching
# per ecosystem and of kernel headers, its fix channels, which suppressions it applied and showed, its lookups in
# external sources, its end-of-life warnings, its database's update and hash check, its experimental and development
# settings, and the sources it read the image from.
KEPT_TOP_LEVEL_KEYS = frozenset(
    {
        "add-cpes-if-none",
        "by-cve",
        "default-image-pull-source",
        "dev",
        "distro",
        "exclude",
        "exp",
        "file",
        "fix-channel",
        "from",
        "ignore",
        "ignore-wontfix",
        "include-matcher-suppressions",
        "match",
        "match-upstream-kernel-headers",
        "only-fixed",
        "only-notfixed",
        "output",
        "output-template-file",
        "platform",
        "show-suppressed",
        "vex-add",
        "vex-documents",
    }
)
KEPT_SECTION_KEYS: Mapping[str, frozenset[str]] = MappingProxyType(
    {
        "alerts": frozenset({"enable-eol-distro-warnings"}),
        "db": frozenset({"auto-update", "validate-by-hash-on-start"}),
        "externalSources": frozenset({"enable"}),
        "search": frozenset({"indexed-archives", "scope", "unindexed-archives"}),
    }
)
# Every other setting Grype 0.122.1 writes, which a kept report does not hold, by its place in the echo: how it prints
# and sorts, its exit code, its registry connection, and its database's location, age checks and timeouts. A setting
# outside these lists and the kept ones is named in ``unknown_configuration_keys``.
KNOWN_TOP_LEVEL_KEYS = frozenset(
    {"SortBy", "check-for-app-update", "fail-on-severity", "name", "pretty", "registry", "timestamp"}
)
KNOWN_SECTION_KEYS: Mapping[str, frozenset[str]] = MappingProxyType(
    {
        "alerts": frozenset(),
        "db": frozenset(
            {
                "ca-cert",
                "cache-dir",
                "max-allowed-built-age",
                "max-update-check-frequency",
                "require-update-check",
                "update-available-timeout",
                "update-download-timeout",
                "update-url",
                "validate-age",
            }
        ),
        "externalSources": frozenset({"maven"}),
        "search": frozenset(),
    }
)
# The sources Grype reads an image from whose manifest is the image's own: an image layout in a folder or an archive,
# and a registry. A report of an image Grype read from a container engine, such as the Docker daemon, names a manifest
# Grype made itself, so it is refused; so is one that names no source, as Grype then tries the daemon first.
SOURCES_WITH_THE_IMAGES_OWN_MANIFEST = frozenset({"oci-archive", "oci-dir", "registry"})
# Where a key of a section is named in ``unknown_configuration_keys``: the section, this separator, then the key.
KEY_SEPARATOR = "."


def check_source(sources: object) -> None:
    """Refuse a report unless the echo's ``from`` names exactly one source whose manifest is the image's own."""
    if not isinstance(sources, list) or len(sources) != 1:
        refused = True
    else:
        refused = not isinstance(sources[0], str) or sources[0] not in SOURCES_WITH_THE_IMAGES_OWN_MANIFEST
    if refused:
        raise ReportError(
            "the grype report is not of an image read from an image layout, an archive of one or a registry: "
            "Grype makes its own manifest for an image a container engine holds; pass --from oci-dir"
        )


def kept_configuration(echo: Mapping[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """The settings of ``echo`` a kept report holds, in Grype's spelling, and the names of the settings it holds that
    no list knows, sorted."""
    kept: dict[str, Any] = {}
    unknown: list[str] = []
    for key, value in echo.items():
        if key in KEPT_TOP_LEVEL_KEYS:
            kept[key] = value
        elif key in KEPT_SECTION_KEYS:
            if not isinstance(value, dict):
                raise ReportError(f"the grype report's configuration {key} is not an object")
            section = {name: value[name] for name in KEPT_SECTION_KEYS[key] if name in value}
            if section:
                kept[key] = section
            known = KEPT_SECTION_KEYS[key] | KNOWN_SECTION_KEYS[key]
            unknown.extend(f"{key}{KEY_SEPARATOR}{name}" for name in value if name not in known)
        elif key not in KNOWN_TOP_LEVEL_KEYS:
            unknown.append(key)
    return kept, sorted(unknown)


def check_kept_configuration(kept: Mapping[str, Any]) -> None:
    """Raise ``ValueError`` unless ``kept`` holds only the settings a kept report holds."""
    for key, value in kept.items():
        if key in KEPT_SECTION_KEYS:
            if not isinstance(value, dict) or not value or set(value) - KEPT_SECTION_KEYS[key]:
                raise ValueError("a kept configuration holds only the listed keys of each section")
        elif key not in KEPT_TOP_LEVEL_KEYS:
            raise ValueError("a kept configuration holds only the settings its list names")
