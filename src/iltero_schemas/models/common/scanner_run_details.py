"""What a record names of one scanner run: the scanner, the version that wrote its report, who ran it, and, when the
Iltero CLI ran the pinned scanner, what ran, where, and with which reviewed run.

Every record of a scanner run names these fields the same way, whatever the change type: each change type narrows
``tool`` to its own scanners (``ScannerRunDetails[IacScannerTool]``), and one reader compares the rest with the
scanner pin (``models.common.pinned_scanner``). They are the record's own claim; no reader verifies them.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Generic, TypeVar

from pydantic import model_validator

from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.fields import Digest, Identifier
from iltero_schemas.models.common.scanners import (
    ILTERO_CLI,
    INSTALLED_AS_PYTHON_PACKAGES,
    InterpreterTag,
    OutboundNetwork,
    RanBy,
)

__all__ = ["RecordedScannerRun", "ScannerRunDetails", "ToolT"]

# The scanners a change type's records may name, such as ``IacScannerTool``.
ToolT = TypeVar("ToolT", bound=str)


class ScannerRunDetails(StrictModel, Generic[ToolT]):
    """The scanner that ran, who ran it and, when the Iltero CLI ran it, what ran and where."""

    tool: ToolT
    # The version the scanner wrote in its own report; nothing checks it against the scanner that ran.
    tool_version: Identifier
    # Who ran the tool: the pipeline, which gave the stage the report, or the Iltero CLI on the runner.
    ran_by: RanBy
    # When the Iltero CLI ran the pinned scanner: the digest of what it ran (the scanner's program, or the hash lock of
    # its Python packages), the platform of the runner it ran on, in the policy evaluator's words
    # (``EvaluationLimits.platform``), never the platform of an image it scanned, the Python version for a scanner
    # installed as Python packages, as the interpreter tag its packages were locked for (``cp312``), and whether the
    # process could reach the network. A reader compares them with the scanner pin (``pinned_scanner_problems``). Each
    # is null when the pipeline ran the tool, and the Python version for any other scanner.
    scanner_digest: Digest | None
    scanner_platform: Identifier | None
    python_version: InterpreterTag | None
    outbound_network: OutboundNetwork | None
    # The digest of the reviewed run the Iltero CLI ran the scanner with: its arguments, its whole environment and the
    # files it wrote, every path a placeholder. Null when the pipeline ran the tool.
    configuration_digest: Digest | None

    @model_validator(mode="after")
    def _named_exactly_when_the_iltero_cli_ran_it(self) -> ScannerRunDetails[ToolT]:
        ran_by_cli = self.ran_by == ILTERO_CLI
        names_python_version = ran_by_cli and self.tool in INSTALLED_AS_PYTHON_PACKAGES
        named = (self.scanner_digest, self.scanner_platform, self.outbound_network, self.configuration_digest)
        if (
            any((value is not None) != ran_by_cli for value in named)
            or (self.python_version is not None) != names_python_version
        ):
            raise ValueError(
                "a scanner report names the digest, platform and configuration of what ran and whether it could "
                "reach the network exactly when the Iltero CLI ran the scanner, and the Python version as well only "
                "for a scanner installed as Python packages"
            )
        return self


@dataclass(frozen=True)
class RecordedScannerRun:
    """One scanner run a record names, as its activity finds it (``Activity.recorded_scanner_runs``): the run details,
    where the record holds them, the reviewed run they name (None when they name none, as for a scanner the pipeline
    ran), and the field of ``where`` that names that run, such as ``input_kinds``."""

    details: ScannerRunDetails[Any]
    where: str
    run: str | None
    run_field: str
