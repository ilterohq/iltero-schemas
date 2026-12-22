"""The scanners a record may name.

A scanner, such as Checkov, runs its own checks and writes a report. The
pipeline runs it, or, in a run the server opens, the Iltero CLI runs the pinned
scanner; either way a stage reads the report the scanner wrote. Each change type
lists the scanners its records may name (``models.iac.scanner_tools``,
``models.image.scanner_tools``); this list is every one of them, so adding a
scanner is a change to its change type's list.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Annotated, Final, Literal, NamedTuple, get_args

from pydantic import Field, model_validator

from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.declared_in import DeclaredIn
from iltero_schemas.models.iac.scanner_tools import IacScannerTool
from iltero_schemas.models.image.scanner_tools import ImageScannerTool

__all__ = [
    "ILTERO_CLI",
    "INSTALLED_AS_PYTHON_PACKAGES",
    "INTERPRETER_TAG_PATTERN",
    "InterpreterTag",
    "MAX_SCANNER_REQUIREMENTS",
    "OutboundNetwork",
    "PIPELINE",
    "RanBy",
    "RecordedScannerRequirement",
    "RequirementPlace",
    "SCANNER_TOOLS",
    "ScannerRequirement",
    "ScannerRequirementSource",
    "ScannerRequirements",
    "ScannerTool",
    "check_requirement_declared_in",
    "check_requirement_groups",
    "check_requirement_sources",
]

# Every scanner some change type may name, each once: a scanner such as Trivy that serves two change types is one name.
ScannerTool = Literal[IacScannerTool, ImageScannerTool]
# The same names as a tuple, sorted.
SCANNER_TOOLS: tuple[str, ...] = tuple(sorted(get_args(ScannerTool)))
# Who ran a scanner: the pipeline, which gave the stage the report, or the Iltero CLI, which ran the pinned scanner
# itself on the runner. Either way the record says so; nothing in it shows which program ran.
RanBy = Literal["pipeline", "iltero_cli"]
# Who ran a scanner when the pipeline ran it and gave the stage its report.
PIPELINE: Final[RanBy] = "pipeline"
# Who ran a scanner when the Iltero CLI ran the pinned scanner itself.
ILTERO_CLI: Final[RanBy] = "iltero_cli"
# The scanners installed as Python packages, whose report names the Python interpreter they ran under.
INSTALLED_AS_PYTHON_PACKAGES: frozenset[ScannerTool] = frozenset({"checkov"})
# The interpreter a scanner installed as Python packages ran under, by the tag its packages were locked for: ``cp``,
# the major and minor version, and ``t`` for a free-threaded build, so ``cp313t`` is never read as ``cp313``.
INTERPRETER_TAG_PATTERN = r"^cp3[0-9]{1,2}t?$"
InterpreterTag = Annotated[str, Field(pattern=INTERPRETER_TAG_PATTERN)]
# Whether the scanner could reach the network: ``blocked`` when the operating system or a sandbox stopped every
# outbound connection of the scanner process and of every process it starts, name lookups and connections to the
# machine itself included; ``not_blocked`` otherwise, even when the scanner was told by its own options not to connect.
OutboundNetwork = Literal["not_blocked", "blocked"]


# More groups of scanners than a stage or a run ever requires. The groups are distinct and one scanner may be in several
# of them, so n scanners allow 2**n - 1 groups at most; no change type names enough scanners to reach this number.
MAX_SCANNER_REQUIREMENTS = 16


class ScannerRequirement(StrictModel):
    """A group of scanners the run requires one of; a group of one requires that scanner. Each change type has its own
    rule for which scanners a group may name and for when a group is met, such as the one for a change made with an
    infrastructure as code (IaC) tool."""

    any_of: Annotated[list[ScannerTool], Field(min_length=1, max_length=len(SCANNER_TOOLS))]
    """The scanners of one group, any one of which meets the requirement, sorted and each named once."""

    @model_validator(mode="after")
    def _sorted_each_once(self) -> ScannerRequirement:
        if self.any_of != sorted(set(self.any_of)):
            raise ValueError("a scanner requirement names its scanners sorted, each once")
        return self


# The groups of scanners a stage requires, each as the set of its scanners (``ScannerRequirement.any_of``).
ScannerRequirements = tuple[frozenset[str], ...]


# Where a stage's group of required scanners came from, as a record states it: ``project_file`` is the project's
# configuration file, ``command_line`` is an option of the command that ran the stage, and ``server`` is the settings
# the server served.
ScannerRequirementSource = Literal["project_file", "command_line", "server"]


class RecordedScannerRequirement(ScannerRequirement):
    """A group of required scanners as a record states it, with where the group came from. A group from the command
    line names exactly one scanner. The groups a run statement signs carry no source: the server does not say where its
    own groups came from."""

    source: ScannerRequirementSource
    """Where the group of required scanners came from: ``project_file``, the project's configuration file (a group of
    one scanner that the command line also named is recorded here, once); ``command_line``, an option of the command
    that ran the stage, which names exactly one scanner; ``server``, the settings the server served."""

    @model_validator(mode="after")
    def _a_command_line_group_names_one_scanner(self) -> RecordedScannerRequirement:
        if self.source == "command_line" and len(self.any_of) != 1:
            raise ValueError("a scanner requirement from the command line names exactly one scanner")
        return self


class RequirementPlace(NamedTuple):
    """A place of a record that states scanner requirements: ``where`` it is, its ``groups`` and the project file the
    stage read them from."""

    where: str
    groups: Sequence[RecordedScannerRequirement]
    declared_in: DeclaredIn | None


def check_requirement_groups(requirements: Sequence[ScannerRequirement]) -> None:
    """Raise ``ValueError`` unless ``requirements``, groups of scanners, are sorted by their members and name each group
    once. A scanner may be in several groups: each group is judged on its own."""
    groups = [requirement.any_of for requirement in requirements]
    if groups != sorted(groups):
        raise ValueError("the scanner requirements are sorted by their members")
    if len({tuple(group) for group in groups}) != len(groups):
        raise ValueError("the scanner requirements name each group once")


def check_requirement_declared_in(
    requirements: Sequence[RecordedScannerRequirement], declared_in: DeclaredIn | None, where: str
) -> None:
    """Raise ``ValueError`` when a group came from the project file and ``where`` names no file. A stage may name the
    file with no such group: it read a file that declares none. The contract does not check the groups against the
    file."""
    if declared_in is None and any(requirement.source == "project_file" for requirement in requirements):
        raise ValueError(
            f"{where} has a scanner requirement read from the project file, so it names that file in "
            "scanner_requirements_declared_in"
        )


def check_requirement_sources(
    requirements: Sequence[RecordedScannerRequirement], allowed: frozenset[ScannerRequirementSource], where: str
) -> None:
    """Raise ``ValueError`` when a group of ``requirements`` names a source outside ``allowed``, naming ``where``."""
    for requirement in requirements:
        if requirement.source not in allowed:
            raise ValueError(f"{where} takes no scanner requirement from the {requirement.source.replace('_', ' ')}")
