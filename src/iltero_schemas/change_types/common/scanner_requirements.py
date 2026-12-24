"""The one rule every change type applies to the groups of scanners a record or a run statement requires: a group names
only scanners its activity may name (``Activity.scanner_tools``)."""

from __future__ import annotations

from collections.abc import Iterable

from iltero_schemas.change_types.common.activity import Activity
from iltero_schemas.models.common.scanners import ScannerRequirement

__all__ = ["check_scanner_requirements"]


def check_scanner_requirements(activity: Activity, groups: Iterable[ScannerRequirement], where: str) -> None:
    """Raise ``ValueError`` unless every group in ``groups`` names only scanners ``activity`` may name; ``where`` says
    whose requirements they are, such as "the plan stage of an iac_change record"."""
    named = {tool for group in groups for tool in group.any_of}
    if not named <= activity.scanner_tools:
        raise ValueError(
            f"the scanner requirements of {where} may name only scanners of its activity: "
            f"{', '.join(sorted(activity.scanner_tools))}"
        )
