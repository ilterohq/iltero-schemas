"""The reviewed values of the Grype settings a kept Grype report holds.

A kept Grype report holds the values of a closed list of the settings Grype echoes into its report
(``models.image.scanner_reports.grype_configuration``): every setting that can change what Grype matches, what it hides
or what it reports. ``REVIEWED_GRYPE_SETTINGS`` holds the value each of them has in the pinned Grype run over a
container image, in the kept form's shape. Where the run sets a setting, the value is taken from the run itself, so the
two cannot drift: by environment variable from ``REQUIRED_SCANNER_SETTINGS``, by argument from the run's arguments in
``RUNS.json``. Every other value is the one Grype 0.122.1 gives the setting with an empty configuration file, as
captured.

``runs_with_the_cli_settings`` compares only the settings that can change what Grype matches, the fix states it gives,
or the findings it shows. It leaves out the ignore rules and VEX documents, which ``holds_an_ignore_rule_of_its_own``
reads, the database's update setting, the development settings and the source Grype would pull an image from, which
change none of these. Of the outputs it checks only that Grype wrote its JSON report and one package list, a CycloneDX
file (a standard list of a program's packages), to a file of any name. A report whose compared settings differ in any
value, lack one, or name a setting the kept list does not know (``unknown_configuration_keys``), ran with other
settings than the Iltero CLI's.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from types import MappingProxyType
from typing import Any

from iltero_schemas.canonical.common.encoding import canonical_bytes
from iltero_schemas.models.image.scanner_reports.grype import TOOL as GRYPE
from iltero_schemas.scanners.image.runs import CONTAINER_IMAGE_RUN, IMAGE_SCANNER_RUNS, REQUIRED_SCANNER_SETTINGS

__all__ = [
    "BUILT_IN_IGNORE_RULES",
    "REVIEWED_GRYPE_SETTINGS",
    "holds_an_ignore_rule_of_its_own",
    "runs_with_the_cli_settings",
]

# The settings the run sets by environment variable, by their section and key in the echo, and how a variable's value
# reads as the setting's.
_SET_BY_VARIABLE: Mapping[tuple[str, str], str] = MappingProxyType(
    {
        ("alerts", "enable-eol-distro-warnings"): "GRYPE_ALERTS_ENABLE_EOL_DISTRO_WARNINGS",
        ("db", "auto-update"): "GRYPE_DB_AUTO_UPDATE",
        ("db", "validate-by-hash-on-start"): "GRYPE_DB_VALIDATE_BY_HASH_ON_START",
        ("externalSources", "enable"): "GRYPE_EXTERNAL_SOURCES_ENABLE",
    }
)
_TRUTH_OF: Mapping[str, bool] = MappingProxyType({"true": True, "false": False})
# The arguments that set a setting: a flag that turns one on, and options whose value is the next argument, each giving
# one entry of a list setting.
_FLAGS: Mapping[str, str] = MappingProxyType({"--by-cve": "by-cve"})
_OPTIONS: Mapping[str, str] = MappingProxyType({"--from": "from", "-o": "output"})
# The four rules Grype applies to every scan unless told otherwise: matches of the kernel's headers through the
# packages of the kernel's source, which are not findings in the image's own packages. They are not a suppression.
BUILT_IN_IGNORE_RULES: tuple[Mapping[str, Any], ...] = tuple(
    MappingProxyType(
        {
            "fix-state": "",
            "include-aliases": False,
            "match-type": "exact-indirect-match",
            "namespace": "",
            "package": MappingProxyType(
                {
                    "language": "",
                    "location": "",
                    "name": name,
                    "type": package_type,
                    "upstream-name": upstream,
                    "version": "",
                }
            ),
            "reason": "",
            "vex-justification": "",
            "vex-status": "",
            "vulnerability": "",
        }
    )
    for name, package_type, upstream in (
        ("kernel-headers", "rpm", "kernel"),
        ("linux(-.*)?-headers-.*", "deb", "linux.*"),
        ("linux-libc-dev", "deb", "linux"),
        ("linux-kbuild-.*", "deb", "linux.*"),
    )
)
# Every other kept setting, at the value Grype 0.122.1 gives it with an empty configuration file and none of the run's
# settings: off, empty, or Grype's own default.
_UNSET: Mapping[str, Any] = MappingProxyType(
    {
        "add-cpes-if-none": False,
        "by-cve": False,
        "default-image-pull-source": "",
        "dev": {"db": {"debug": False}},
        "distro": "",
        "exclude": [],
        "exp": {},
        "file": "",
        "fix-channel": {
            "redhat-eus": {"apply": "auto", "versions": ">= 8.0"},
            "ubuntu-esm": {"apply": "auto", "versions": ""},
        },
        "ignore-wontfix": "",
        "include-matcher-suppressions": False,
        "match": {
            "dotnet": {"using-cpes": False},
            "dpkg": {"missing-epoch-strategy": "zero", "use-cpes-for-eol": False, "using-cpes": False},
            "golang": {
                "allow-main-module-pseudo-version-comparison": False,
                "always-use-cpe-for-stdlib": False,
                "using-cpes": False,
            },
            "hex": {"using-cpes": False},
            "java": {"using-cpes": False},
            "javascript": {"using-cpes": False},
            "jvm": {"using-cpes": True},
            "python": {"using-cpes": False},
            "rpm": {"missing-epoch-strategy": "auto", "use-cpes-for-eol": False, "using-cpes": False},
            "ruby": {"using-cpes": False},
            "rust": {"using-cpes": False},
            "stock": {"using-cpes": True},
        },
        "match-upstream-kernel-headers": False,
        "only-fixed": False,
        "only-notfixed": False,
        "output-template-file": "",
        "platform": "",
        "search": {"indexed-archives": True, "scope": "squashed", "unindexed-archives": False},
        "show-suppressed": False,
        "vex-add": [],
        "vex-documents": [],
    }
)


def _thawed(value: Any) -> Any:
    """``value`` with every read-only mapping written as a plain one, as a kept report holds it."""
    if isinstance(value, Mapping):
        return {key: _thawed(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_thawed(item) for item in value]
    return value


def _from_arguments(arguments: Sequence[str]) -> dict[str, Any]:
    settings: dict[str, Any] = {setting: True for flag, setting in _FLAGS.items() if flag in arguments}
    for option, setting in _OPTIONS.items():
        settings[setting] = [value for name, value in zip(arguments, arguments[1:], strict=False) if name == option]
    return settings


def _reviewed() -> dict[str, Any]:
    run = IMAGE_SCANNER_RUNS[GRYPE][CONTAINER_IMAGE_RUN]
    variables = REQUIRED_SCANNER_SETTINGS[GRYPE][CONTAINER_IMAGE_RUN]
    settings: dict[str, Any] = {**_thawed(_UNSET), "ignore": _thawed(BUILT_IN_IGNORE_RULES)}
    settings.update(_from_arguments(run.arguments))
    for (section, key), variable in _SET_BY_VARIABLE.items():
        settings.setdefault(section, {})[key] = _TRUTH_OF[variables[variable]]
    return {key: settings[key] for key in sorted(settings)}


REVIEWED_GRYPE_SETTINGS: Mapping[str, Any] = MappingProxyType(_reviewed())
# The settings that change neither what Grype matches, nor the fix states it gives, nor the findings it shows; the
# ignore rules and VEX documents, which a reason of their own reads; and the outputs, compared by their kinds only.
# Each is a top-level setting, or a key of a section.
_NOT_COMPARED = frozenset({"default-image-pull-source", "dev", "ignore", "output", "vex-documents"})
_NOT_COMPARED_IN_SECTIONS: Mapping[str, frozenset[str]] = MappingProxyType({"db": frozenset({"auto-update"})})
# The outputs the Iltero CLI's run writes: the JSON report, and a CycloneDX package list to a file, whose name follows.
_JSON_OUTPUT = "json"
_PACKAGE_LIST_OUTPUT = "cyclonedx-json="
_BUILT_IN_RULE_BYTES = frozenset(canonical_bytes(_thawed(rule)) for rule in BUILT_IN_IGNORE_RULES)


def _compared(settings: Mapping[str, Any]) -> dict[str, Any]:
    compared: dict[str, Any] = {}
    for key, value in _thawed(settings).items():
        if key in _NOT_COMPARED:
            continue
        left_out = _NOT_COMPARED_IN_SECTIONS.get(key)
        compared[key] = {name: item for name, item in value.items() if name not in left_out} if left_out else value
    return compared


_COMPARED_BYTES = canonical_bytes(_compared(REVIEWED_GRYPE_SETTINGS))


def _writes_the_report_and_one_package_list(outputs: object) -> bool:
    if not isinstance(outputs, list) or not all(isinstance(output, str) for output in outputs):
        return False
    lists = [output for output in outputs if output.startswith(_PACKAGE_LIST_OUTPUT)]
    return (
        len(outputs) == 2 and _JSON_OUTPUT in outputs and len(lists) == 1 and len(lists[0]) > len(_PACKAGE_LIST_OUTPUT)
    )


def runs_with_the_cli_settings(configuration: Mapping[str, Any], unknown_configuration_keys: Sequence[str]) -> bool:
    """Whether ``configuration``, the settings a kept Grype report holds, are the Iltero CLI's in every setting the
    module compares, its outputs are the JSON report and one package list to a file, and the report names no setting
    the kept list does not know. Values are compared as canonical JSON, so ``true`` is never ``1``."""
    return (
        not unknown_configuration_keys
        and _writes_the_report_and_one_package_list(configuration.get("output"))
        and canonical_bytes(_compared(configuration)) == _COMPARED_BYTES
    )


def holds_an_ignore_rule_of_its_own(configuration: Mapping[str, Any]) -> bool:
    """Whether ``configuration`` names an ignore rule other than Grype's built-in ones, or a VEX document (a statement
    that a product is not affected by a vulnerability): a suppression of the project's own."""
    rules = configuration.get("ignore")
    own_rules = isinstance(rules, list) and any(canonical_bytes(rule) not in _BUILT_IN_RULE_BYTES for rule in rules)
    return own_rules or bool(configuration.get("vex-documents"))
