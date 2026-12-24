"""A run statement that says the server did not decide a record's policy results again leaves them with the pipeline."""

from __future__ import annotations

from typing import get_args

from iltero_schemas.models.common.accepted_record import PolicyResultsDecidedAgain
from iltero_schemas.models.common.verification_results import POLICY_RESULTS_RESULTS
from iltero_schemas.vectors.vector_reports import vector_report
from tests.server_runs import verify_es256


def _policy_results(case: str) -> tuple[str, str | None, str | None, str]:
    report = vector_report(
        "iac", {"every_accepted_record_required": False, "record": {"run_statement_case": f"iac/{case}"}}, verify_es256
    )
    found = report.properties.policy_results
    return found.state, found.reason, found.detail, report.trust_level.level


def test_the_server_not_deciding_again_is_a_value_a_statement_may_say() -> None:
    assert "not_decided_again" in get_args(PolicyResultsDecidedAgain)


def test_a_record_that_holds_evaluations_is_decided_by_the_pipeline_and_keeps_its_trust_level() -> None:
    assert _policy_results("statement_saying_the_server_did_not_decide_again") == (
        "claimed_by_record",
        "decided_by_the_pipeline",
        "the run statement says the server did not decide this record's policy results again",
        "policy_enforced",
    )
    assert ("claimed_by_record", "decided_by_the_pipeline") in POLICY_RESULTS_RESULTS


def test_a_record_that_holds_no_evaluation_reads_as_one_with_nothing_to_decide_again_and_names_the_mismatch() -> None:
    assert _policy_results("statement_saying_the_server_did_not_decide_again_a_record_that_holds_none") == (
        "not_assessed",
        "no_result_to_decide_again",
        "the run statement says not_decided_again, and the record holds no evaluation to decide again",
        "policy_enforced",
    )
