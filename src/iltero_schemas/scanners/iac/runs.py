"""The reviewed runs of the pinned scanners over the inputs of a change made with an IaC tool.

``RUNS.json`` holds, for each scanner and each input kind it reads (``TOOL_READS``: the plan for Checkov and Trivy),
one run in the shape ``scanners.common.runs`` describes, declaring its effects. Checkov and Trivy run in a process,
write their report on standard output, keep no file in their working folder and are started with their network not
blocked. A report states the network its run runs with (``outbound_network``), and it is compared
with the run. A report of a scanner the Iltero CLI ran names the run's configuration digest
(``iac_scanner_configuration_digest``).

The Trivy run is told to stop itself after 15 minutes (``--timeout``); without that argument it does so after 5. A
shorter limit of the program that starts it still applies.
"""

from __future__ import annotations

from collections.abc import Mapping
from importlib import resources
from types import MappingProxyType
from typing import Any

from iltero_schemas.models.common.strict_json import strict_json
from iltero_schemas.models.iac.scanner_check_mapping import TOOL_READS
from iltero_schemas.scanners.common.runs import ScannerRun, parse_scanner_run

__all__ = ["IAC_SCANNER_RUNS", "iac_scanner_configuration_digest", "parse_iac_scanner_runs"]


def parse_iac_scanner_runs(raw: Any) -> Mapping[str, Mapping[str, ScannerRun]]:
    """The runs an IaC ``RUNS.json`` document holds, by tool and input kind; ``ValueError`` when it is not one."""
    plan_readers = {tool for tool, kinds in TOOL_READS.items() if "plan" in kinds}
    if not isinstance(raw, dict) or set(raw) != plan_readers:
        raise ValueError(
            "RUNS.json holds the run of each scanner that reads a plan, and of no other scanner: "
            f"{sorted(plan_readers)}"
        )
    runs: dict[str, Mapping[str, ScannerRun]] = {}
    for tool, by_kind in raw.items():
        if not isinstance(by_kind, dict) or not by_kind or not set(by_kind) <= TOOL_READS[tool]:
            raise ValueError(
                f"RUNS.json: {tool} holds runs keyed by the input kinds it reads: {sorted(TOOL_READS[tool])}"
            )
        runs[tool] = MappingProxyType({kind: parse_scanner_run(run, f"{tool}.{kind}") for kind, run in by_kind.items()})
    return MappingProxyType(runs)


IAC_SCANNER_RUNS: Mapping[str, Mapping[str, ScannerRun]] = parse_iac_scanner_runs(
    strict_json(resources.files("iltero_schemas.scanners.iac").joinpath("RUNS.json").read_bytes(), "RUNS.json")
)


def iac_scanner_configuration_digest(tool: str, input_kind: str) -> str:
    """The configuration digest of the pinned run of ``tool`` over ``input_kind``; ``KeyError`` when there is none."""
    return IAC_SCANNER_RUNS[tool][input_kind].configuration_digest
