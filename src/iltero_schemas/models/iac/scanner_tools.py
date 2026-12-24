"""The scanners a change made with an IaC tool (infrastructure as code) may name.

A scanner of this kind, such as Checkov, checks the IaC configuration or the
plan a stage evaluated, and one such as Prowler checks the resources as deployed. Every place in the contract that
names a scanner of a change made with an IaC tool uses this one list. It imports nothing from the package, so the list
of every scanner (``models.common.scanners``) can be built from it without an
import cycle.
"""

from __future__ import annotations

from typing import Literal, get_args

__all__ = ["IAC_SCANNER_TOOLS", "IacScannerTool"]

IacScannerTool = Literal["checkov", "prowler", "trivy"]
# The same names as a tuple, in the order the type lists them.
IAC_SCANNER_TOOLS: tuple[IacScannerTool, ...] = get_args(IacScannerTool)
