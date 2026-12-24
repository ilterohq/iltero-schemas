"""The shape of a reviewed run of a pinned scanner, its placeholders, and its configuration digest.

Each change type keeps the runs of its pinned scanners in its own ``RUNS.json`` (``scanners.iac.runs``,
``scanners.image.runs``). A run holds the arguments that follow the program (the scanner's own program, or the Python
interpreter for Checkov), the complete environment the scanner process receives (``environment`` on every platform,
with ``posix_environment`` added on Linux and macOS or ``windows_environment`` on Windows, the program search path
among them), the contents of each file the Iltero CLI writes and names in the arguments (``files``), and the folder the
process starts in. Every path the Iltero CLI chooses is a placeholder that names its role, such as ``{input_file}``:
``{name}`` stands for the value given, ``{name!r}`` for its Python ``repr``. In an argument a placeholder is the whole
argument or a ``repr``, so a path is never read as part of an option or of code.

The Iltero CLI starts the scanner in a new working folder, with new, empty home and temporary folders and, where the run
names one, a new, empty cache folder, and no environment variable but the run's. The working folder holds only what the
CLI wrote there: the input it staged and checked, such as an image layout named ``layout``, and the files the run keeps
in it (below); an input file is a copy of the input the stage hashed, alone in its folder.

Two roles hold vulnerability databases. ``{database_stage_folder}`` is the new, empty folder of a stage that a database
run fills: a download, or an import of an archive the CLI checked by SHA-256 and size. A database run that does not
exit 0 refuses the stage. Once the stage's database runs have ended, the folder holds exactly the files they list
(``database_files``), nothing else, such as a partly imported database; the CLI then records each file's name, size and
SHA-256 and makes the folder read-only. ``{database_folder}`` is that read-only folder as a scan reads it. Before each
scan and after it, the folder's exact set of files, each by name, size and SHA-256, must equal the stage's record of it:
a difference before refuses the scan, and a difference after discards its report and refuses the stage's remaining
scans.

A change type's ``RUNS.json`` declares, for each run, its effects:
``working_folder_files``, the contents of files the CLI writes in the working folder at a fixed relative name, each a
whole argument, for a file whose name a scanner writes into its report; ``output_files``, the fixed relative names of
files the scanner writes in the working folder, such as a second report; ``database_files``, the files a database run
writes in its stage folder, by their paths in it; ``standard_output``, ``json_report`` for a run whose standard output
is its report, or ``text`` for a run whose standard output is never read, such as a database import; and ``network``,
``blocked`` for a run the CLI starts with every outbound connection blocked, or ``not_blocked`` for one it does not.
A run may also name ``optional_environment``: variables the CLI passes on from the job only when the job sets
them, each value one placeholder, such as a proxy a download goes through; a variable the job does not set is left out,
never set empty.

A scan's report counts only when the scanner exits 0 and writes exactly one JSON document on standard output, which the
stage's reader accepts (``report_of_scanner_run``). Any other
ending, another exit code, a signal or the CLI's timeout, gives no report: standard output is discarded unread, and the
scanner's standard error never reaches a record, a kept file or a log. An exit code never decides a scan's result.

A report of a scanner the Iltero CLI ran names the run's configuration digest: the digest of the run's canonical JSON
as its ``RUNS.json`` holds it, placeholders unfilled, so the same run gives the same digest on every runner. It covers
every argument, variable and file of the run. Like the pinned program digest, it is the record's own claim. The runs
are data: changing one is a reviewed change to a ``RUNS.json``, a change to the scanner pin.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Literal, get_args

from iltero_schemas.canonical.common.encoding import digest_of
from iltero_schemas.models.common.scanners import OutboundNetwork
from iltero_schemas.models.common.strict_json import strict_json

__all__ = ["REPORT_ON_STANDARD_OUTPUT", "ScannerRun", "StandardOutput", "parse_scanner_run", "report_of_scanner_run"]

# A placeholder: ``{name}`` for the value, ``{name!r}`` for its Python repr.
_PLACEHOLDER = re.compile(r"\{([a-z][a-z_]*)(!r)?\}")
_ENVIRONMENT_NAME = re.compile(r"[A-Z][A-Z0-9_]*")
_RUN_KEYS = frozenset(
    {"arguments", "environment", "posix_environment", "windows_environment", "files", "working_folder"}
)
# The keys every run holds to declare its effects.
_EFFECT_KEYS = frozenset({"working_folder_files", "output_files", "database_files", "standard_output", "network"})
_OPTIONAL_ENVIRONMENT = "optional_environment"
# A file's fixed name relative to the working folder: one name, no folder, never read as an option.
_RELATIVE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
# A file's path in a database stage folder: fixed names, one or more, joined by ``/``.
_DATABASE_FILE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9][A-Za-z0-9._-]*)*")
# What a run writes on standard output: its report as one JSON document, or text that is never read.
StandardOutput = Literal["json_report", "text"]
# What a run writes on standard output when that is its report.
REPORT_ON_STANDARD_OUTPUT: StandardOutput = "json_report"


@dataclass(frozen=True)
class ScannerRun:
    """One reviewed run of a pinned scanner, its paths as placeholders (see the module docstring)."""

    arguments: tuple[str, ...]
    environment: Mapping[str, str]
    posix_environment: Mapping[str, str]
    windows_environment: Mapping[str, str]
    files: Mapping[str, str]
    working_folder: str
    # The contents of each file the Iltero CLI writes in the working folder at a fixed relative name; the names of the
    # files the scanner writes there besides its standard output; the files a database run writes in its stage folder;
    # what it writes on standard output; and whether it may reach the network.
    working_folder_files: Mapping[str, str]
    output_files: tuple[str, ...]
    database_files: tuple[str, ...]
    standard_output: StandardOutput
    network: OutboundNetwork
    # The variables the Iltero CLI passes on from the job only when the job sets them, each with the placeholder of its
    # value, such as a proxy a download goes through; a variable the job does not set is left out, never set empty.
    optional_environment: Mapping[str, str]
    configuration_digest: str

    def environment_on(self, windows: bool) -> Mapping[str, str]:
        """The environment the scanner process receives on Windows (``windows``) or on Linux and macOS."""
        return {**self.environment, **(self.windows_environment if windows else self.posix_environment)}

    def placeholders(self, windows: bool) -> frozenset[str]:
        """Every placeholder the run names on Windows (``windows``) or on Linux and macOS, each needing a value."""
        texts = [*self.arguments, *self.environment_on(windows).values(), self.working_folder]
        return frozenset(match.group(1) for text in texts for match in _PLACEHOLDER.finditer(text))


def report_of_scanner_run(run: ScannerRun, exit_code: int | None, standard_output: bytes) -> Any:
    """The report a scan wrote: the one JSON document on its standard output when it exited 0, or None for any other
    ending (``exit_code`` None for a signal or the CLI's timeout) and for standard output that is not exactly one JSON
    document. The stage's reader still has to accept the document. The caller caps how much standard output it reads
    before it calls this. Raises ``ValueError`` for a run whose standard output is not its report."""
    if run.standard_output != REPORT_ON_STANDARD_OUTPUT:
        raise ValueError("a run whose standard output is not its report writes no report on standard output")
    if exit_code != 0:
        return None
    try:
        return strict_json(standard_output, "the scanner's standard output")
    except ValueError:
        return None


def _strings(value: Any, where: str) -> Mapping[str, str]:
    if not isinstance(value, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in value.items()):
        raise ValueError(f"RUNS.json: {where} maps names to strings")
    return MappingProxyType(dict(value))


def _names(value: Any, where: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(name, str) for name in value):
        raise ValueError(f"RUNS.json: {where} is a list of file names")
    return value


@dataclass(frozen=True)
class _Effects:
    working_folder_files: Mapping[str, str]
    output_files: tuple[str, ...]
    database_files: tuple[str, ...]
    standard_output: StandardOutput
    network: OutboundNetwork


def _effects(raw: dict[str, Any], arguments: list[str], where: str) -> _Effects:
    """The declared effects of a run, checked against its arguments."""
    kept = _strings(raw["working_folder_files"], f"{where}.working_folder_files")
    written = _names(raw["output_files"], f"{where}.output_files")
    databases = _names(raw["database_files"], f"{where}.database_files")
    if not all(_DATABASE_FILE.fullmatch(name) for name in databases) or len(set(databases)) != len(databases):
        raise ValueError(f"RUNS.json: {where}.database_files names each file once, by its path in the stage folder")
    names = [*kept, *written]
    if not all(_RELATIVE_NAME.fullmatch(name) for name in names) or len(set(names)) != len(names):
        raise ValueError(
            f"RUNS.json: {where} names each file of the working folder once, by a fixed name with no folder"
        )
    if not set(kept) <= set(arguments):
        raise ValueError(f"RUNS.json: {where}.working_folder_files names only files that are whole arguments")
    if raw["standard_output"] not in get_args(StandardOutput):
        raise ValueError(f"RUNS.json: {where}.standard_output is one of {list(get_args(StandardOutput))}")
    if raw["network"] not in get_args(OutboundNetwork):
        raise ValueError(f"RUNS.json: {where}.network is one of {list(get_args(OutboundNetwork))}")
    if any(not any(a == name or a.endswith("=" + name) for a in arguments) for name in written):
        raise ValueError(f"RUNS.json: {where}.output_files names only files an argument names")
    return _Effects(kept, tuple(written), tuple(databases), raw["standard_output"], raw["network"])


def parse_scanner_run(raw: Any, where: str) -> ScannerRun:
    """The run ``raw`` holds, ``where`` naming it in a refusal; ``ValueError`` when it is not one. A run holds its
    effects (``working_folder_files``, ``output_files``, ``database_files``, ``standard_output`` and ``network``) and
    may also hold ``optional_environment``."""
    keys = _RUN_KEYS | _EFFECT_KEYS
    if not isinstance(raw, dict) or not keys <= set(raw) <= keys | {_OPTIONAL_ENVIRONMENT}:
        raise ValueError(f"RUNS.json: {where} holds exactly {sorted(keys)}")
    optional_environment = _strings(raw.get(_OPTIONAL_ENVIRONMENT, {}), f"{where}.{_OPTIONAL_ENVIRONMENT}")
    arguments = raw["arguments"]
    if not isinstance(arguments, list) or not arguments or not all(isinstance(a, str) and a for a in arguments):
        raise ValueError(f"RUNS.json: {where}.arguments is a list of strings, none empty")
    environment = _strings(raw["environment"], f"{where}.environment")
    posix_environment = _strings(raw["posix_environment"], f"{where}.posix_environment")
    windows_environment = _strings(raw["windows_environment"], f"{where}.windows_environment")
    for names in (
        [*environment, *posix_environment, *optional_environment],
        [*environment, *windows_environment, *optional_environment],
    ):
        if not all(_ENVIRONMENT_NAME.fullmatch(name) for name in names) or len(set(names)) != len(names):
            raise ValueError(f"RUNS.json: {where} names each environment variable once on each system, in capitals")
    if any((m := _PLACEHOLDER.fullmatch(value)) is None or m.group(2) for value in optional_environment.values()):
        raise ValueError(f"RUNS.json: {where}.{_OPTIONAL_ENVIRONMENT} gives each variable one placeholder as its value")
    files = _strings(raw["files"], f"{where}.files")
    if not isinstance(raw["working_folder"], str) or not _PLACEHOLDER.fullmatch(raw["working_folder"]):
        raise ValueError(f"RUNS.json: {where}.working_folder is one placeholder")
    whole = {
        match.group(1) for argument in arguments if (match := _PLACEHOLDER.fullmatch(argument)) and not match.group(2)
    }
    if not set(files) <= whole:
        raise ValueError(f"RUNS.json: {where}.files names only placeholders that are whole arguments, not a repr")
    for argument in arguments:
        if any(not m.group(2) and m.group(0) != argument for m in _PLACEHOLDER.finditer(argument)):
            raise ValueError(f"RUNS.json: {where}.arguments puts a placeholder only as a whole argument or a repr")
    texts = [*arguments, *environment.values(), *posix_environment.values(), *windows_environment.values()]
    if any({"{", "}"} & set(_PLACEHOLDER.sub("", text)) for text in texts):
        raise ValueError(f"RUNS.json: {where} holds a brace that is not part of a placeholder")
    effects = _effects(raw, arguments, where)
    return ScannerRun(
        arguments=tuple(arguments),
        environment=environment,
        posix_environment=posix_environment,
        windows_environment=windows_environment,
        files=files,
        working_folder=raw["working_folder"],
        working_folder_files=effects.working_folder_files,
        output_files=effects.output_files,
        database_files=effects.database_files,
        standard_output=effects.standard_output,
        network=effects.network,
        optional_environment=optional_environment,
        configuration_digest=digest_of(raw),
    )
