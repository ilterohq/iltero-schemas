"""Every place that reads a record's events says what a runtime check's record, which lists none, does there.

A runtime check's record keeps its evaluations in files and lists no event (``events`` is null). Code that reads a
record's events is either of a kind of record that is not a runtime check's, so it reads them with ``listed_events``,
which refuses a runtime check's record; or it is generic, and reads them with ``events_if_listed``, which gives none for
a runtime check's record. Each module that does either is named here, with the rule that replaces it for a runtime
check or the reason it needs none.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

import iltero_schemas

SOURCE = Path(iltero_schemas.__file__).parent
TESTS = Path(__file__).resolve().parent.parent
READERS = re.compile(r"\.(listed_events|events_if_listed)\b|\bcar\.events\b|\brecord\.events\b")
# The module that defines the readers, and the vector code that builds records, are not readers of a record.
DEFINES = {"models/common/car.py"}

NOT_A_RUNTIME_CHECK = "none needed: a runtime check is not an image or an IaC change that applies a plan"
NO_POLICY_ENGINE = "none needed: a runtime check runs no policy engine, so it has no evaluation to compare"
NO_EXCEPTIONS = "none needed: a runtime check has no result an exception covers"
ROWS = "replaced by the rows of the record"

# Module (path under ``iltero_schemas``) -> (what a runtime check's record gets there, the tests that show it).
READERS_OF_EVENTS: dict[str, tuple[str, tuple[str, ...]]] = {
    "admission/image/decision.py": (NOT_A_RUNTIME_CHECK, ()),
    "change_types/common/expected_status.py": (
        "none needed: a runtime check has no check every run must evaluate, so it expects no status",
        ("test_a_runtime_check_is_the_second_activity_of_the_iac_change_type",),
    ),
    "change_types/common/kept_assertion_applicability.py": (
        f"{ROWS}: each row's assertion is checked against the kept assertion files",
        ("test_each_check_row_is_checked_against_the_kept_assertion_files",),
    ),
    "change_types/iac/apply_job.py": (NOT_A_RUNTIME_CHECK, ()),
    "change_types/iac/change.py": (NOT_A_RUNTIME_CHECK, ()),
    "change_types/iac/replan.py": (NOT_A_RUNTIME_CHECK, ()),
    "change_types/image/build.py": (NOT_A_RUNTIME_CHECK, ()),
    "change_types/image/deploy.py": (NOT_A_RUNTIME_CHECK, ()),
    "change_types/image/evaluation_input.py": (NOT_A_RUNTIME_CHECK, ()),
    "change_types/image/excepted_findings.py": (NOT_A_RUNTIME_CHECK, ()),
    "change_types/image/scan.py": (NOT_A_RUNTIME_CHECK, ()),
    "change_types/image/scan_files.py": (NOT_A_RUNTIME_CHECK, ()),
    "change_types/image/stage_rules.py": (NOT_A_RUNTIME_CHECK, ()),
    "vectors/evaluation_input_cases.py": (NOT_A_RUNTIME_CHECK, ()),
    "vectors/vector_run_statement_cases.py": (NOT_A_RUNTIME_CHECK, ()),
    "change_types/image/vulnerability_scan_checks.py": (NOT_A_RUNTIME_CHECK, ()),
    "models/common/evaluation_batches.py": (
        f"{ROWS}: the counts of evaluations by scanner and by no evaluator are the rows' outcomes",
        ("test_the_evaluation_counts_of_a_runtime_check_are_those_of_its_rows",),
    ),
    "models/common/checks_only_a_server_decides.py": (
        "none needed: only a plan stage counts a check only a server decides, and a runtime check has no plan stage",
        (),
    ),
    "models/common/event_order.py": (
        "replaced by the order of the files: strictly increasing keys, across files, and sorted rows",
        ("test_a_runtime_stage_holds_one_evaluation_for_each_assertion_and_subject",),
    ),
    "models/common/kept_bundles.py": (
        f"{ROWS}: each row's assertion must be one the signed manifest of the served bundle lists",
        ("test_a_row_whose_assertion_the_served_bundle_does_not_list_is_refused",),
    ),
    "models/common/kept_inputs.py": (
        "none needed: a runtime check's input is the one reading its redaction report names, checked by the register",
        ("test_the_register_names_each_file_the_body_lists_at_its_path",),
    ),
    "models/common/policy_result_differences.py": (NO_POLICY_ENGINE, ()),
    "models/common/provenance.py": (
        f"{ROWS}: where each assertion came from is checked on each row",
        ("test_a_row_of_a_run_the_server_opened_names_its_bundle_as_the_source_of_its_assertion",),
    ),
    "models/common/register.py": (
        f"{ROWS}: the input of a row is an entry of the register, and the register and the body list the same files",
        (
            "test_the_register_names_each_file_the_body_lists_at_its_path",
            "test_a_register_that_lacks_a_file_the_body_lists_is_refused",
            "test_a_register_that_holds_a_file_the_body_does_not_list_is_refused",
        ),
    ),
    "models/common/stage_platform.py": (
        "none needed: a runtime check has one stage, which names no platform",
        ("test_a_runtime_check_is_the_second_activity_of_the_iac_change_type",),
    ),
    "models/common/stage_server_held_parts.py": (
        "none needed: a runtime check's evaluations read no value the server holds",
        ("test_a_runtime_check_is_the_second_activity_of_the_iac_change_type",),
    ),
    "models/common/stages.py": (
        f"{ROWS}: assertions, required set, coverage and verdict come from the rows; no events or events file",
        (
            "test_a_count_of_the_stage_that_is_not_what_its_rows_give_is_found_from_the_rows_alone",
            "test_a_runtime_record_lists_no_events_and_its_stages_name_no_events_file",
            "test_a_record_that_is_not_a_runtime_checks_lists_its_events",
        ),
    ),
    "models/iac/apply_job_results.py": (NOT_A_RUNTIME_CHECK, ()),
    "models/iac/exception_evidence.py": (NO_EXCEPTIONS, ()),
    "models/iac/exception_results.py": (NO_EXCEPTIONS, ()),
    "models/iac/plan_digests.py": (NOT_A_RUNTIME_CHECK, ()),
    "models/iac/postponed_checks.py": (
        "none needed: a runtime check has no plan stage, so no check is postponed",
        ("test_a_runtime_check_is_the_second_activity_of_the_iac_change_type",),
    ),
    "models/iac/plan_stage_recount.py": (NOT_A_RUNTIME_CHECK, ()),
    "models/iac/report_results.py": (NOT_A_RUNTIME_CHECK, ()),
    "models/iac/scanner_reports_results.py": (NOT_A_RUNTIME_CHECK, ()),
    "models/iac/scanner_result_problems.py": (NOT_A_RUNTIME_CHECK, ()),
    "models/iac/scanner_results_not_required.py": (NOT_A_RUNTIME_CHECK, ()),
    "models/iac/scanner_results.py": (
        f"{ROWS}: each row a scanner decided names a scanner check mapping its stage may use",
        ("test_a_row_a_scanner_decided_names_the_mapping_its_assertion_may_come_from",),
    ),
    "models/iac/stage_assertions.py": (
        f"{ROWS}: the targets of the rules a stage evaluated are those of its rows' assertions",
        ("test_the_targets_of_a_runtime_stage_are_those_of_its_rows",),
    ),
    "statement/served_input_parts.py": (
        "none needed: a runtime check's evaluations name no evaluation input that carries earlier evaluations or an "
        "attestation outcome",
        ("test_the_register_names_each_file_the_body_lists_at_its_path",),
    ),
    "statement/verified_sources.py": (
        "none needed: a runtime check's evaluations name no evaluation input that carries a verified source",
        ("test_the_register_names_each_file_the_body_lists_at_its_path",),
    ),
    "vectors/kept_assertion_applicability_cases.py": (
        "none needed: builds sample cases from records that list events",
        (),
    ),
    "vectors/plan_stage_recount_cases.py": (
        "none needed: builds sample cases from records that list events",
        (),
    ),
    "vectors/policy_result_cases.py": (NO_POLICY_ENGINE, ()),
    "vectors/reader_files.py": (
        f"{ROWS}: the inputs a reader gives are those the rows name",
        ("test_the_files_of_every_runtime_sample_give_the_evaluations_its_rows_count",),
    ),
    "vectors/vector_run_statements.py": ("none needed: builds sample statements from records that list events", ()),
    "verifier/record_results.py": (
        "none needed: a runtime check names no policy evaluator binary",
        ("test_a_runtime_check_is_the_second_activity_of_the_iac_change_type",),
    ),
}


def _readers() -> set[str]:
    found: set[str] = set()
    for path in SOURCE.rglob("*.py"):
        relative = path.relative_to(SOURCE).as_posix()
        if relative in DEFINES:
            continue
        if READERS.search(path.read_text(encoding="utf-8")):
            found.add(relative)
    return found


def _test_names() -> set[str]:
    names: set[str] = set()
    for path in TESTS.rglob("test_*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        names |= {node.name for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)}
    return names


def test_every_module_that_reads_a_records_events_says_what_a_runtime_checks_record_gets_there() -> None:
    assert _readers() == set(READERS_OF_EVENTS)


@pytest.mark.parametrize("module", sorted(READERS_OF_EVENTS))
def test_each_rule_that_replaces_a_reader_of_events_has_its_test(module: str) -> None:
    outcome, tests = READERS_OF_EVENTS[module]
    assert outcome
    assert (outcome.startswith("none needed")) or tests, "a replaced reader names the tests of its replacement"
    assert set(tests) <= _test_names()


@pytest.mark.parametrize(
    "module", sorted(m for m, (outcome, _) in READERS_OF_EVENTS.items() if outcome == NOT_A_RUNTIME_CHECK)
)
def test_a_module_for_records_that_are_not_a_runtime_checks_reads_events_with_the_reader_that_refuses_one(
    module: str,
) -> None:
    assert "events_if_listed" not in (SOURCE / module).read_text(encoding="utf-8")
