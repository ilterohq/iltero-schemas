"""The scanners a record may name.

A scanner, such as Checkov, runs its own checks and writes a report. The
pipeline runs it, or, in a run the server opens, the Iltero CLI runs the pinned
scanner; either way a stage reads the report the scanner wrote. Each change type
lists the scanners its records may name (``models.iac.scanner_tools``,
``models.image.scanner_tools``); this list is every one of them, so adding a
scanner is a change to its change type's list.
"""

from __future__ import annotations

from typing import Annotated, Final, Literal, get_args

from pydantic import Field, model_validator

from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.iac.scanner_tools import IacScannerTool
from iltero_schemas.models.image.scanner_tools import ImageScannerTool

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


# More groups of scanners than a stage or a run ever requires; one group per scanner at most is the rule a stage
# enforces.
MAX_SCANNER_REQUIREMENTS = 16


class ScannerRequirement(StrictModel):
    """A group of scanners the run requires one of; a group of one requires that scanner. Each change type has its own
    rule for which scanners a group may name (``Activity.scanner_tools``) and for when a group is met, such as the one
    for a change made with an IaC tool (``models.iac.stage_scanners.Scanners``)."""

    any_of: Annotated[list[ScannerTool], Field(min_length=1, max_length=len(SCANNER_TOOLS))]

    @model_validator(mode="after")
    def _sorted_each_once(self) -> ScannerRequirement:
        if self.any_of != sorted(set(self.any_of)):
            raise ValueError("a scanner requirement names its scanners sorted, each once")
        return self


# The groups of scanners a stage requires, each as the set of its scanners (``ScannerRequirement.any_of``).
ScannerRequirements = tuple[frozenset[str], ...]
