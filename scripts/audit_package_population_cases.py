"""The cases of ``vectors/audit_package_population_tables`` and ``vectors/audit_package_period_reports``: the same
inputs, read as a reader reads an audit package, written once as the population table (one CSV file for each case) and
once as the facts of the period report (one JSON file for each case).

Each case names where its package comes from (``iltero_schemas.vectors.audit_package_population_inputs``). The case
files hold the inputs, so a program reproduces a vector by reading the case, building the table or the facts, and
comparing the bytes with the file the case names.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from es256 import verify_es256
from run_statement_vector_builders import Signer, payload_of

from iltero_schemas.audit_package import RUN_CHECK_DID_NOT_FINISH_PROBLEM
from iltero_schemas.vectors.audit_package_population_inputs import (
    PERIOD_REPORT_VECTORS,
    POPULATION_TABLE_VECTORS,
    case_csv,
    case_period_report,
)
from iltero_schemas.vectors.vector_run_statements import ANOTHER_ORGANIZATION_ID, RUN_STATEMENT_KEY_ID

__all__ = ["audit_package_population_vectors"]

SAMPLE_ARCHIVE = "a_package_with_its_files.tar.gz"
CITED_FILES_ARCHIVE = "a_package_with_every_file_its_record_cites.tar.gz"
DEPLOYED_RECORD = "iac/tracked_run_deployed.json"
RUNTIME_CHECK_RECORD = "iac/tracked_run_runtime_check.json"
EXCEPTED_RECORD = "iac/tracked_run_every_failure_excepted.json"
FIRST_RUN = "0b9f3c52-6c1e-4d3a-9f0e-2a7d5b1c8e43"
SECOND_RUN = "1c5e8a47-2d6f-4b90-8c13-7e4a5d9b0f21"
RUNTIME_CHECK_RUN = "bc55b5d0-8c51-58c2-95c5-696009fd7d35"
NOVEMBER = ("2026-11-01T00:00:00Z", "2026-12-01T00:00:00Z")
DECEMBER = ("2026-12-01T00:00:00Z", "2027-01-01T00:00:00Z")
# A change that makes a record fail its own integrity check without changing anything else a reader relies on.
FORGED_CHANGE_DIGEST = {"/change/digest": "sha256:" + "e" * 64}
ANOTHER_SERVER = "another-server"


def _archive(name: str, given: Any) -> dict[str, Any]:
    return {
        "name": name,
        "source": {
            "kind": "archive",
            "archive": SAMPLE_ARCHIVE,
            "given_from": CITED_FILES_ARCHIVE,
            "given": given,
        },
    }


def _run_lists_case(name: str, case: str) -> dict[str, Any]:
    return {"name": name, "source": {"kind": "run_lists_case", "case": case}}


def _record(
    run_id: str,
    record: str,
    *,
    statement: bool,
    set_: dict[str, Any] | None = None,
    statement_changed: bool = False,
    check_did_not_finish: bool = False,
    unit_folder: str | None = None,
    other_files: tuple[str, ...] = (),
    signed_for_the_changed_record: bool = False,
) -> dict[str, Any]:
    envelope = (
        Signer(RUN_STATEMENT_KEY_ID).envelope(payload_of({"record": record, "record_set": set_ or {}}))
        if signed_for_the_changed_record
        else None
    )
    return {
        "run_id": run_id,
        "record": record,
        "with_run_statement": statement,
        "statement_changed_byte": statement_changed,
        "statement_envelope": envelope,
        "record_set": set_ or {},
        "unit_folder": unit_folder,
        "other_files": list(other_files),
        "check_did_not_finish": check_did_not_finish,
    }


def _records(
    name: str,
    period: tuple[str, str],
    *runs: dict[str, Any],
    package_set: dict[str, Any] | None = None,
    given: Any = "all",
) -> dict[str, Any]:
    case: dict[str, Any] = {
        "name": name,
        "source": {
            "kind": "record_vectors",
            "period": list(period),
            "package_set": package_set or {},
            "given": given,
            "runs": list(runs),
        },
    }
    if any(run["check_did_not_finish"] for run in runs):
        # What the sample reader gives each run it could not finish checking.
        problem = RUN_CHECK_DID_NOT_FINISH_PROBLEM
        case["expected"] = {
            "problems": [
                {"run_id": run["run_id"], "reason": problem.reason, "problem": problem.problem}
                for run in runs
                if run["check_did_not_finish"]
            ]
        }
    return case


def case_inputs() -> list[dict[str, Any]]:
    """Every case, with the inputs it reads and no file name yet."""
    return [
        _archive("the_sample_package_with_its_cited_files_given", "all"),
        _archive("the_sample_package_with_no_cited_file_given", []),
        _records(
            "a_run_of_two_units_one_without_an_accepted_record",
            DECEMBER,
            _record(RUNTIME_CHECK_RUN, RUNTIME_CHECK_RECORD, statement=True),
        ),
        _run_lists_case(
            "runs_a_run_list_lists_with_no_run_statement_and_with_one_that_is_not_in_the_package",
            "package_without_a_run_the_run_list_lists_as_ended_with_a_statement",
        ),
        _run_lists_case("a_month_whose_run_list_is_not_held", "package_of_two_months_with_one_run_list"),
        _run_lists_case("a_run_the_run_list_does_not_list", "package_with_a_run_the_run_list_does_not_list"),
        _run_lists_case(
            "a_run_with_no_run_statement_in_a_period_with_one_run_list_held",
            "package_of_two_months_with_one_run_list_and_a_run_with_no_run_statement",
        ),
        _run_lists_case(
            "a_run_with_no_run_statement_in_a_period_whose_run_lists_were_all_checked_that_no_run_list_lists",
            "package_of_one_month_with_a_run_folder_for_a_run_no_run_list_lists",
        ),
        _run_lists_case(
            "a_run_with_no_run_statement_that_the_run_list_says_none_was_issued_for",
            "package_with_a_run_folder_for_a_run_the_run_list_lists_with_no_run_statement",
        ),
        _records(
            "two_runs_with_no_run_statement",
            ("2026-09-01T00:00:00Z", "2026-10-01T00:00:00Z"),
            _record(FIRST_RUN, DEPLOYED_RECORD, statement=False),
            _record(SECOND_RUN, EXCEPTED_RECORD, statement=False),
        ),
        _records(
            "a_run_statement_the_reader_refuses",
            NOVEMBER,
            _record(FIRST_RUN, DEPLOYED_RECORD, statement=True, statement_changed=True),
        ),
        _records(
            "a_record_that_cannot_be_read",
            NOVEMBER,
            _record(FIRST_RUN, DEPLOYED_RECORD, statement=True, set_={"/verdict/value": "no_such_verdict"}),
        ),
        _records(
            "a_record_whose_check_could_not_be_finished",
            NOVEMBER,
            _record(FIRST_RUN, DEPLOYED_RECORD, statement=True, check_did_not_finish=True),
        ),
        _records(
            "two_runs_that_hold",
            ("2026-11-01T00:00:00Z", "2027-01-01T00:00:00Z"),
            _record(FIRST_RUN, DEPLOYED_RECORD, statement=True),
            _record(RUNTIME_CHECK_RUN, RUNTIME_CHECK_RECORD, statement=True),
        ),
        _records(
            "a_run_that_used_served_exceptions",
            ("2026-09-01T00:00:00Z", "2026-10-01T00:00:00Z"),
            _record(FIRST_RUN, EXCEPTED_RECORD, statement=True),
        ),
        _records(
            "a_run_of_another_organization",
            NOVEMBER,
            _record(FIRST_RUN, DEPLOYED_RECORD, statement=True),
            package_set={"organization_id": ANOTHER_ORGANIZATION_ID},
        ),
        _records(
            "a_run_of_another_server",
            NOVEMBER,
            _record(FIRST_RUN, DEPLOYED_RECORD, statement=True),
            package_set={"server": ANOTHER_SERVER},
        ),
        _records(
            "a_run_that_ended_outside_the_period",
            DECEMBER,
            _record(FIRST_RUN, DEPLOYED_RECORD, statement=True),
        ),
        _records(
            "a_run_folder_not_named_by_its_run",
            NOVEMBER,
            _record(SECOND_RUN, DEPLOYED_RECORD, statement=True),
        ),
        _records(
            "a_run_folder_not_named_by_its_run_whose_statement_names_a_unit_it_lacks",
            DECEMBER,
            _record(SECOND_RUN, RUNTIME_CHECK_RECORD, statement=True),
        ),
        _records(
            "a_unit_folder_holding_a_copy_of_another_units_record",
            DECEMBER,
            _record(RUNTIME_CHECK_RUN, RUNTIME_CHECK_RECORD, statement=True),
            _record(RUNTIME_CHECK_RUN, RUNTIME_CHECK_RECORD, statement=False, unit_folder="left-out"),
        ),
        _records(
            "an_accepted_record_the_package_does_not_hold",
            NOVEMBER,
            _record(
                FIRST_RUN,
                DEPLOYED_RECORD,
                statement=True,
                set_={"/metadata/uuid": "7c9e6679-7425-40de-944b-e07fc1f90ae7"},
            ),
        ),
        _records(
            "a_file_in_the_run_folder_that_no_record_cites",
            NOVEMBER,
            _record(FIRST_RUN, DEPLOYED_RECORD, statement=True, other_files=("an-extra-file.txt",)),
        ),
        _records(
            "a_run_that_does_not_hold_with_its_cited_files_not_held",
            NOVEMBER,
            _record(SECOND_RUN, DEPLOYED_RECORD, statement=True),
            given=[],
        ),
        _records(
            "a_run_that_holds_beside_a_run_that_does_not",
            NOVEMBER,
            _record(FIRST_RUN, DEPLOYED_RECORD, statement=True),
            _record(SECOND_RUN, DEPLOYED_RECORD, statement=True),
        ),
        _records(
            "a_record_that_fails_its_integrity_check_with_its_cited_files_not_held",
            NOVEMBER,
            _record(
                FIRST_RUN,
                DEPLOYED_RECORD,
                statement=True,
                set_=FORGED_CHANGE_DIGEST,
                signed_for_the_changed_record=True,
            ),
            given=[],
        ),
        _records(
            "a_record_that_fails_its_integrity_check_with_its_cited_files_held",
            NOVEMBER,
            _record(
                FIRST_RUN,
                DEPLOYED_RECORD,
                statement=True,
                set_=FORGED_CHANGE_DIGEST,
                signed_for_the_changed_record=True,
            ),
        ),
        _records(
            "a_record_that_fails_its_integrity_check_in_a_run_with_another_problem",
            NOVEMBER,
            _record(
                SECOND_RUN,
                DEPLOYED_RECORD,
                statement=True,
                set_=FORGED_CHANGE_DIGEST,
                signed_for_the_changed_record=True,
            ),
        ),
        _records(
            "a_deployed_run",
            NOVEMBER,
            _record(FIRST_RUN, DEPLOYED_RECORD, statement=True),
        ),
    ]


def _file_name(case: dict[str, Any], extension: str) -> str:
    return f"{case['name']}.{extension}"


def audit_package_population_vectors() -> dict[Path, bytes]:
    """The files of both folders: each folder's ``cases.json`` and the bytes each case gives."""
    written: dict[Path, bytes] = {}
    for folder, extension, build in (
        (POPULATION_TABLE_VECTORS, "csv", case_csv),
        (PERIOD_REPORT_VECTORS, "json", case_period_report),
    ):
        cases = []
        for case in case_inputs():
            file = _file_name(case, extension)
            cases.append({**case, "file": file})
            written[Path(str(folder)) / file] = build(case, verify_es256)
        written[Path(str(folder)) / "cases.json"] = (
            json.dumps(cases, indent=2, ensure_ascii=False).encode("utf-8") + b"\n"
        )
    return written
