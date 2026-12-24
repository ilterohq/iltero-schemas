"""The files that hold the run statement cases of the conformance vectors, by folder and change type.

A case folder holds one file for each group of cases that a case builder writes together, so that no file passes the
size the public-surface gate allows. A reader of the vectors reads every file listed here."""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from typing import Final

__all__ = ["RUN_STATEMENT_CASE_FILES", "run_statement_case_paths"]

_ACCEPTED_RUNS: Final = ("cases.json",)
# The cases a verifier or the model refuses, and the cases it accepts, by folder and change type, each in the files of
# the groups of cases written together.
RUN_STATEMENT_CASE_FILES: Final[Mapping[str, Mapping[str, tuple[str, ...]]]] = {
    "run_statements_valid": {"iac": _ACCEPTED_RUNS, "image": _ACCEPTED_RUNS},
    "run_statements_invalid": {
        "iac": (
            "cases.json",
            "approval_and_exception_cases.json",
            "ending_and_policy_cases.json",
            "runtime_check_cases.json",
            "not_checked_cases.json",
            "storage_and_scanner_results_cases.json",
        ),
        "image": (
            "cases.json",
            "approval_and_exception_cases.json",
            "external_acceptance_and_scan_cases.json",
            "storage_and_scanner_results_cases.json",
        ),
    },
}


def run_statement_case_paths() -> Iterator[tuple[str, str, str]]:
    """The folder, change type and file of every file that holds run statement cases."""
    for folder, by_change_type in RUN_STATEMENT_CASE_FILES.items():
        for change_type, files in by_change_type.items():
            for file in files:
                yield folder, change_type, file
