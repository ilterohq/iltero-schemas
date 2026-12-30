"""The cases of ``vectors/audit_package_population_tables`` and ``vectors/audit_package_period_reports``: the same
inputs, read as a reader reads an audit package, written once as the population table (one CSV file for each case) and
once as the facts of the period report (one JSON file for each case).

Each case names where its package comes from (``iltero_schemas.vectors.audit_package_population_inputs``). The case
files hold the inputs, so a program reproduces a vector by reading the case, building the table or the facts, and
comparing the bytes with the file the case names.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

from es256 import verify_es256
from run_statement_vector_builders import UNLISTED_KEY_ID, Signer, payload_of

from iltero_schemas.audit_package import RUN_CHECK_DID_NOT_FINISH_PROBLEM
from iltero_schemas.vectors.audit_package_population_inputs import (
    PERIOD_REPORT_VECTORS,
    POPULATION_TABLE_VECTORS,
    case_csv,
    case_period_report,
)
from iltero_schemas.vectors.earlier_records import replaced_records_by_digest
from iltero_schemas.vectors.vector_run_statement_cases import case_record
from iltero_schemas.vectors.vector_run_statements import ANOTHER_ORGANIZATION_ID
from iltero_schemas.vectors.vector_signing_keys import SERVER_KEY_ID

__all__ = ["audit_package_population_vectors"]

SAMPLE_ARCHIVE = "a_package_with_its_files.tar.gz"
CITED_FILES_ARCHIVE = "a_package_with_every_file_its_record_cites.tar.gz"
DEPLOYED_RECORD = "iac/tracked_run_deployed.json"
IMAGE_DEPLOY_RECORD = "image/tracked_run_deploy_rolled_out.json"
RUNTIME_CHECK_RECORD = "iac/tracked_run_runtime_check.json"
EXCEPTED_RECORD = "iac/tracked_run_every_failure_excepted.json"
FIRST_RUN = "0b9f3c52-6c1e-4d3a-9f0e-2a7d5b1c8e43"
SECOND_RUN = "1c5e8a47-2d6f-4b90-8c13-7e4a5d9b0f21"
RUNTIME_CHECK_RUN = "bc55b5d0-8c51-58c2-95c5-696009fd7d35"
# The key that signs the assertion bundle each tracked sample record names.
BUNDLE_KEY_ID = "dev-signing-key-vectors"
NOVEMBER = ("2026-11-01T00:00:00Z", "2026-12-01T00:00:00Z")
DECEMBER = ("2026-12-01T00:00:00Z", "2027-01-01T00:00:00Z")
# A change that makes a record fail its own integrity check without changing anything else a reader relies on.
FORGED_CHANGE_DIGEST = {"/change/digest": "sha256:" + "e" * 64}
ANOTHER_SERVER = "another-server"
# The state of the storage of a run's kept files that the server could not show attested: one it never checked, and none
# connected.
NEVER_ATTESTED = {
    "state": "not_attested",
    "problem": "never_attested",
    "latest_check_id": None,
    "latest_check_at": None,
}
NO_STORAGE = {"state": "no_storage", "problem": None, "latest_check_id": None, "latest_check_at": None}
# A record a later upload replaced at the pre-deploy stage of the image deploy sample: the same stage with one more
# evidence entry, which agrees with the record that counts; the same stage observed at another time; and bytes that are
# no record, which the run statement lists by their digest.
SAME_STAGE_REPLACED = {"stage": "pre_deploy", "file": "a_record", "set": {}, "adds_an_evidence_entry": True}
STAGE_HELD_DIFFERENTLY = {
    "stage": "pre_deploy",
    "file": "a_record",
    "set": {
        "/stages/pre_deploy/observed_at": "2027-01-01T00:00:00.000Z",
        "/stages/pre_deploy/reference_time/value": "2027-01-01T00:00:00.000Z",
    },
}
NOT_A_RECORD = {"stage": "pre_deploy", "file": "not_a_record", "set": {}}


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


def _unsigned(name: str, archive: str, *given_run_lists: str) -> dict[str, Any]:
    """A case that reads an archive of ``unsigned_audit_package_archives`` as an unsigned package, with the run lists
    ``given_run_lists`` (files of ``vectors/run_lists``) given beside it and the cited files of its records."""
    return {
        "name": name,
        "source": {
            "kind": "unsigned_archive",
            "archive": f"{archive}.tar.gz",
            "given_from": CITED_FILES_ARCHIVE,
            "given": "all",
            "given_run_lists": list(given_run_lists),
        },
    }


def _unsigned_with_an_other_record(name: str) -> dict[str, Any]:
    """A case that reads the unsigned archive ``name`` of a deploy run whose package holds the other records its run
    statement accepts, with the cited files of its record given beside it."""
    return {
        "name": name,
        "source": {
            "kind": "unsigned_archive",
            "archive": f"{name}.tar.gz",
            "given_from": None,
            "given_from_record": {"record": IMAGE_DEPLOY_RECORD, "run_id": FIRST_RUN},
            "given": "all",
            "given_run_lists": [],
        },
    }


def _run_lists_case(name: str, case: str) -> dict[str, Any]:
    return {"name": name, "source": {"kind": "run_lists_case", "case": case}}


def _listing_replaced(named: dict[str, Any], replaced: tuple[dict[str, Any], ...]) -> Callable[..., None]:
    """The change to a run statement that lists, at the stage each of ``replaced`` names, a record a later upload
    replaced (``counts`` false) beside the one that counts there: ``replaced`` as
    ``earlier_records.replaced_records_by_digest`` describes it."""
    digests = list(replaced_records_by_digest(case_record(named), replaced))

    def edit(predicate: dict[str, Any], _subjects: list[dict[str, Any]]) -> None:
        for spec, record_digest in zip(replaced, digests, strict=True):
            unit = next(unit for unit in predicate["units"] if unit["stages"])
            stage = next(stage for stage in unit["stages"] if stage["stage"] == spec["stage"])
            counting = stage["accepted_records"][0]
            stage["accepted_records"].append({**counting, "digest": record_digest, "counts": False})

    return edit


def _opened_with(storage: dict[str, Any]) -> Callable[..., None]:
    """An edit of a run statement before it is signed: the run's storage of kept files was ``storage`` when it opened,
    and its setting lets such a run open."""

    def edit(predicate: dict[str, Any], _subjects: list[dict[str, Any]]) -> None:
        predicate["kept_file_storage"] = storage
        predicate["settings"]["when_kept_file_storage_is_not_attested"]["value"] = "run_opened"

    return edit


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
    other_records: str = "in_the_package",
    replaced: tuple[dict[str, Any], ...] = (),
    storage: dict[str, Any] | None = None,
    statement_key_id: str = SERVER_KEY_ID,
) -> dict[str, Any]:
    named = {"record": record, "record_set": set_ or {}}
    edit = _listing_replaced(named, replaced) if replaced else _opened_with(storage) if storage else None
    envelope = (
        Signer(statement_key_id).envelope(payload_of(named, edit), key_id=statement_key_id)
        if signed_for_the_changed_record or replaced or storage or statement_key_id != SERVER_KEY_ID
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
        "other_records": other_records,
        "replaced": list(replaced),
    }


def _records(
    name: str,
    period: tuple[str, str],
    *runs: dict[str, Any],
    package_set: dict[str, Any] | None = None,
    given: Any = "all",
    keys_not_listed: tuple[str, ...] = (),
) -> dict[str, Any]:
    case: dict[str, Any] = {
        "name": name,
        "source": {
            "kind": "record_vectors",
            "period": list(period),
            "package_set": package_set or {},
            "given": given,
            "keys_not_listed": list(keys_not_listed),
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
        _unsigned_with_an_other_record("an_unsigned_package_holding_an_other_record"),
        _unsigned("an_unsigned_package_of_the_current_month", "an_unsigned_package_of_the_current_month"),
        _unsigned(
            "an_unsigned_package_of_a_past_period_with_every_month_checked",
            "an_unsigned_package_of_a_past_period_with_every_month_checked",
        ),
        _unsigned(
            "an_unsigned_package_of_the_current_month_with_the_later_run_list_given",
            "an_unsigned_package_of_the_current_month",
            "2026-10.json",
        ),
        _unsigned(
            "an_unsigned_package_with_a_run_left_out_and_the_later_run_list_given",
            "an_unsigned_package_with_no_file",
            "2026-10.json",
        ),
        _unsigned("an_unsigned_package_with_nothing_signed", "an_unsigned_package_with_no_file"),
        _unsigned(
            "an_unsigned_package_whose_months_give_every_reason",
            "an_unsigned_package_whose_months_give_every_reason",
        ),
        _unsigned(
            "an_unsigned_package_holding_a_run_list_issued_after_it",
            "an_unsigned_package_holding_a_run_list_issued_after_it",
        ),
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
            "a_run_whose_kept_file_storage_was_not_attested",
            NOVEMBER,
            _record(FIRST_RUN, DEPLOYED_RECORD, statement=True, storage=NEVER_ATTESTED),
        ),
        _records(
            "a_run_that_had_no_kept_file_storage",
            NOVEMBER,
            _record(FIRST_RUN, DEPLOYED_RECORD, statement=True, storage=NO_STORAGE),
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
                other_records="not_held",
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
                other_records="not_held",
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
                other_records="not_held",
            ),
        ),
        _records(
            "a_record_whose_bundle_names_a_key_the_signing_keys_file_does_not_list",
            NOVEMBER,
            _record(FIRST_RUN, DEPLOYED_RECORD, statement=True),
            keys_not_listed=(BUNDLE_KEY_ID,),
        ),
        _records(
            "a_run_whose_statement_names_a_key_the_signing_keys_file_does_not_list",
            NOVEMBER,
            _record(FIRST_RUN, DEPLOYED_RECORD, statement=True, statement_key_id=UNLISTED_KEY_ID),
        ),
        _records(
            "a_deployed_run",
            NOVEMBER,
            _record(FIRST_RUN, DEPLOYED_RECORD, statement=True),
        ),
        _records(
            "a_rolled_out_deploy_run_whose_package_holds_every_record_its_run_statement_accepts",
            NOVEMBER,
            _record(FIRST_RUN, IMAGE_DEPLOY_RECORD, statement=True),
        ),
        _records(
            "a_rolled_out_deploy_run_whose_package_holds_none_of_the_other_records",
            NOVEMBER,
            _record(FIRST_RUN, IMAGE_DEPLOY_RECORD, statement=True, other_records="not_held"),
        ),
        _records(
            "a_rolled_out_deploy_run_whose_other_records_are_given_beside_the_package",
            NOVEMBER,
            _record(FIRST_RUN, IMAGE_DEPLOY_RECORD, statement=True, other_records="given_beside"),
        ),
        _records(
            "a_rolled_out_deploy_run_given_an_other_record_that_is_not_that_record",
            NOVEMBER,
            _record(FIRST_RUN, IMAGE_DEPLOY_RECORD, statement=True, other_records="given_beside_with_a_changed_byte"),
        ),
        _records(
            "a_rolled_out_deploy_run_whose_package_holds_a_replaced_record_beside_the_records_that_count",
            NOVEMBER,
            _record(FIRST_RUN, IMAGE_DEPLOY_RECORD, statement=True, replaced=(SAME_STAGE_REPLACED,)),
        ),
        _records(
            "a_rolled_out_deploy_run_whose_package_leaves_out_a_replaced_record",
            NOVEMBER,
            _record(
                FIRST_RUN,
                IMAGE_DEPLOY_RECORD,
                statement=True,
                other_records="in_the_package_without_the_replaced_ones",
                replaced=(SAME_STAGE_REPLACED,),
            ),
        ),
        _records(
            "a_rolled_out_deploy_run_whose_package_holds_a_replaced_record_that_holds_a_stage_differently",
            NOVEMBER,
            _record(FIRST_RUN, IMAGE_DEPLOY_RECORD, statement=True, replaced=(STAGE_HELD_DIFFERENTLY,)),
        ),
        _records(
            "a_rolled_out_deploy_run_whose_package_holds_a_file_that_is_no_record_under_the_digest_of_its_bytes",
            NOVEMBER,
            _record(FIRST_RUN, IMAGE_DEPLOY_RECORD, statement=True, replaced=(NOT_A_RECORD,)),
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
