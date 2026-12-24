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
    """The name of the scanner that ran, such as ``checkov``."""
    tool_version: Identifier
    """The version the scanner wrote in its own report; nothing checks it against the scanner that ran."""
    ran_by: RanBy
    """Who ran the scanner: ``pipeline``, the pipeline ran it and gave the stage its report; ``iltero_cli``, the Iltero
    CLI ran the pinned scanner on the runner."""
    scanner_digest: Digest | None
    """The digest of what the Iltero CLI ran: the scanner's program, or the hash lock of its Python packages; null
    when the pipeline ran the scanner."""
    scanner_platform: Identifier | None
    """The operating system and processor of the runner the Iltero CLI ran the pinned scanner on, as the pinned Open
    Policy Agent (OPA) release names them, such as ``linux-x86_64``; never the platform of a scanned image. Null when
    the pipeline ran the scanner."""
    python_version: InterpreterTag | None
    """The Python interpreter tag the scanner's packages were locked for, such as ``cp312``; null unless the Iltero
    CLI ran a scanner installed as Python packages, such as Checkov."""
    outbound_network: OutboundNetwork | None
    """``blocked`` when the operating system or a sandbox stopped every outbound connection of the scanner and of every
    process it starts; ``not_blocked`` otherwise, even when the scanner's own options told it not to connect. Null when
    the pipeline ran the scanner."""
    configuration_digest: Digest | None
    """The digest of the reviewed run configuration the Iltero CLI ran the scanner with: the scanner's arguments, its
    whole environment and the files it wrote, with each path written as a placeholder. Null when the pipeline ran the
    scanner."""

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
