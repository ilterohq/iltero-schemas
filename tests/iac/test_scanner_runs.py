"""The reviewed run of each pinned scanner over a plan, its configuration digest and what loading the runs refuses."""

from __future__ import annotations

import copy
import json
from importlib import resources
from typing import Any

import pytest

from iltero_schemas.canonical import digest_of
from iltero_schemas.models.iac.scanner_check_mapping import TOOL_READS
from iltero_schemas.scanners.iac.runs import (
    IAC_SCANNER_RUNS,
    iac_scanner_configuration_digest,
    parse_iac_scanner_runs,
)

RAW: dict[str, Any] = json.loads(
    resources.files("iltero_schemas.scanners.iac").joinpath("RUNS.json").read_bytes().decode("utf-8")
)


def test_every_scanner_that_reads_a_plan_has_one_reviewed_run_and_no_other_scanner_has_one() -> None:
    plan_readers = {tool: {"plan"} for tool, kinds in TOOL_READS.items() if "plan" in kinds}
    assert {tool: set(runs) for tool, runs in IAC_SCANNER_RUNS.items()} == plan_readers


def test_a_runs_document_holding_a_run_of_a_scanner_that_reads_no_plan_is_refused() -> None:
    with pytest.raises(ValueError, match="the run of each scanner that reads a plan, and of no other scanner"):
        parse_iac_scanner_runs({**RAW, "prowler": {"deployed_resources": RAW["trivy"]["plan"]}})


def test_a_runs_configuration_digest_is_the_digest_of_its_entry_in_the_shipped_runs() -> None:
    for tool, runs in RAW.items():
        for kind, run in runs.items():
            assert iac_scanner_configuration_digest(tool, kind) == digest_of(run)


def test_the_trivy_run_names_its_configuration_and_ignore_files_and_both_are_written_empty() -> None:
    run = IAC_SCANNER_RUNS["trivy"]["plan"]
    assert dict(run.files) == {"config_file": "", "ignore_file": ""}
    assert run.arguments[run.arguments.index("--config") + 1] == "{config_file}"
    assert run.arguments[run.arguments.index("--ignorefile") + 1] == "{ignore_file}"
    assert run.arguments[-1] == "{input_file}"


def test_the_trivy_run_may_take_fifteen_minutes_instead_of_the_five_trivy_stops_itself_after() -> None:
    run = IAC_SCANNER_RUNS["trivy"]["plan"]
    assert run.arguments[run.arguments.index("--timeout") + 1] == "15m"


def test_the_checkov_run_loads_its_packages_by_their_folders_repr_and_skips_its_update_check() -> None:
    run = IAC_SCANNER_RUNS["checkov"]["plan"]
    assert "sys.path.append({packages_folder!r})" in run.arguments[run.arguments.index("-c") + 1]
    assert run.environment["CKV_SKIP_PACKAGE_UPDATE_CHECK"] == "true"


def test_the_program_search_path_is_fixed_by_the_run_on_every_system() -> None:
    for runs in IAC_SCANNER_RUNS.values():
        for run in runs.values():
            assert run.environment_on(windows=False)["PATH"] == "/usr/bin:/bin"
            assert run.environment_on(windows=True)["PATH"] == "{system_root_folder}\\System32"


@pytest.mark.parametrize(
    ("raw", "message"),
    [
        (
            {"trivy": RAW["trivy"]},
            "the run of each scanner that reads a plan, and of no other scanner",
        ),
        ({**RAW, "trivy": {"source": RAW["trivy"]["plan"]}}, "holds runs keyed by the input kinds it reads"),
        ({**RAW, "trivy": {}}, "holds runs keyed by the input kinds it reads"),
        ({**RAW, "trivy": {"plan": {**copy.deepcopy(RAW["trivy"]["plan"]), "arguments": []}}}, "trivy.plan.arguments"),
    ],
    ids=["a scanner missing", "an input kind the contract does not name", "no run", "a run that is not one"],
)
def test_a_runs_document_that_is_not_one_is_refused(raw: dict[str, Any], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        parse_iac_scanner_runs(raw)
