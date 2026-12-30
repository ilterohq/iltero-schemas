"""The verification report's ``policy_results``: what the server decided again of the evaluations the record states."""

from __future__ import annotations

import json
from typing import Any

import pytest

from iltero_schemas.canonical import digest_of
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.evaluation_batches import decided_again_order, evaluation_counts
from iltero_schemas.models.common.run_statement import RunStatement
from iltero_schemas.models.common.verification import PropertyResult, VerificationReport
from iltero_schemas.statement import read_envelope, read_run_statement
from iltero_schemas.statement.reasons import POLICY_RESULTS_REFUSALS
from iltero_schemas.vectors.vector_reports import run_statement_case, vector_report
from iltero_schemas.vectors.vector_run_statement_cases import case_record
from iltero_schemas.verifier.statement_results import policy_results_held
from tests.server_runs import verify_es256

DEPLOYED = {"every_accepted_record_required": False, "record": {"vector": "iac/tracked_run_deployed.json"}}
WITH_ITS_STATEMENT = {**DEPLOYED, "run_statement": {"vector": "iac/tracked_run_deployed.json"}}
RUNTIME_CHECK = {"vector": "iac/tracked_run_runtime_check.json"}
ENDED_BADLY = "iac/statement_deciding_again_a_record_with_an_error"


def _policy_results(source: dict[str, Any]) -> PropertyResult:
    return vector_report("iac", source, verify_es256).properties.policy_results


def _of_case(name: str) -> PropertyResult:
    return _policy_results({"every_accepted_record_required": False, "record": {"run_statement_case": name}})


def _statement_of(name: str) -> RunStatement:
    payload = read_envelope(json.dumps(run_statement_case(name)["envelope"]).encode("utf-8")).payload
    return read_run_statement(payload)


def test_a_record_a_statement_that_holds_says_the_server_decided_again_is_verified_with_what_was_decided() -> None:
    held = _policy_results(WITH_ITS_STATEMENT)
    assert (held.state, held.reason) == ("verified", "decided_again_by_the_server")
    assert held.detail is not None and held.detail.startswith("the server decided again 10 of 11 evaluations")


def test_the_verified_detail_counts_what_was_and_was_not_decided_again() -> None:
    scanned = vector_report(
        "iac",
        {
            "every_accepted_record_required": False,
            "record": {"vector": "iac/tracked_run_scanned_with_the_served_mapping.json"},
            "run_statement": {"vector": "iac/tracked_run_scanned_with_the_served_mapping.json"},
        },
        verify_es256,
    )
    detail = scanned.properties.policy_results.detail
    assert detail == (
        "the server decided again 5 of 8 evaluations from the inputs the record kept: it got the same result for 5; "
        "not decided again: 0 the policy engine did not run over an input (no subject in scope, or no evaluator ran: "
        "the pipeline's word) and 3 from a scanner, including scanners not run (see scanner_reports); the pipeline's "
        "word: which assertions and subjects were evaluated, and every value in the inputs that the server did not "
        "serve"
    )


def test_an_error_is_among_the_evaluations_decided_again() -> None:
    case = run_statement_case(ENDED_BADLY)
    car = case_record(case)
    statuses = {event.evaluation.status for event in car.events_if_listed}
    assert "error" in statuses
    assert len(decided_again_order(car)) == 10
    decided = policy_results_held(car, _statement_of(ENDED_BADLY), _digest(car))
    assert (decided.state, decided.reason) == ("verified", "decided_again_by_the_server")
    assert decided.detail is not None and decided.detail.startswith(
        "the server decided again 10 of 11 evaluations from the inputs the record kept: it got the same result for 9, "
        "and pass or not applicable for 1 error the record states because the evaluator ran out of time or memory, or "
        "crashed (each stays an error in the record); not decided again: "
    )


def _digest(car: CAR) -> str:
    return digest_of(car.model_dump(mode="json", by_alias=True))


def test_a_record_with_no_run_statement_is_the_pipelines_word() -> None:
    held = _policy_results(DEPLOYED)
    assert (held.state, held.reason, held.detail) == ("claimed_by_record", "decided_by_the_pipeline", None)


def test_a_run_statement_that_does_not_hold_leaves_the_pipelines_word() -> None:
    held = _of_case("iac/statement_of_another_unit")
    assert (held.state, held.reason) == ("claimed_by_record", "decided_by_the_pipeline")


def test_a_statement_saying_the_server_could_not_evaluate_leaves_the_pipelines_word() -> None:
    held = _of_case("iac/statement_saying_the_server_could_not_evaluate")
    assert (held.state, held.reason) == ("claimed_by_record", "server_could_not_evaluate")


def test_a_statement_saying_the_record_holds_nothing_to_decide_again_is_not_the_records_entry() -> None:
    held = _of_case("iac/statement_saying_a_record_holds_nothing_to_decide_again_that_holds_something")
    assert (held.state, held.reason) == ("claimed_by_record", "entry_does_not_match_the_record")
    assert held.detail == "the run statement says the record holds no evaluation to decide again, and it holds 10"


def test_a_record_that_holds_no_evaluation_to_decide_again_has_no_result_to_decide_again() -> None:
    held = _policy_results(
        {"every_accepted_record_required": False, "record": RUNTIME_CHECK, "run_statement": RUNTIME_CHECK}
    )
    assert (held.state, held.reason, held.detail) == ("not_assessed", "no_result_to_decide_again", None)
    assert (
        evaluation_counts(
            case_record({"every_accepted_record_required": False, "record": "iac/tracked_run_runtime_check.json"})
        )[1]
        == 0
    )


def test_a_statement_saying_the_server_decided_again_a_record_that_holds_none_names_the_mismatch() -> None:
    held = _of_case("iac/statement_saying_the_server_decided_again_a_record_that_holds_none")
    assert (held.state, held.reason) == ("not_assessed", "no_result_to_decide_again")
    assert held.detail == "the run statement says same_results, and the record holds no evaluation to decide again"


def test_a_run_the_tool_opened_has_no_server_to_decide_anything_again() -> None:
    held = _policy_results({"every_accepted_record_required": False, "record": {"vector": "iac/local_run.json"}})
    assert (held.state, held.reason) == ("not_performed", "run_opened_locally")


def test_an_earlier_copy_reads_its_own_entry() -> None:
    held = _of_case("iac/statement_listing_the_record_as_an_earlier_accepted_copy")
    assert (held.state, held.reason) == ("verified", "decided_again_by_the_server")


@pytest.mark.parametrize("reason", sorted(POLICY_RESULTS_REFUSALS))
def test_a_record_the_statement_lists_as_refused_fails_with_the_reason_it_was_refused_for(reason: str) -> None:
    held = _of_case(f"iac/statement_listing_the_record_as_refused_for_{reason}")
    assert (held.state, held.reason) == ("failed", reason)
    assert held.detail is not None and held.detail.endswith(f"for {reason}")


def test_policy_results_fail_only_with_a_matching_refusal() -> None:
    refused = vector_report(
        "iac",
        {
            "every_accepted_record_required": False,
            "record": {"run_statement_case": "iac/statement_listing_the_record_as_refused"},
        },
        verify_es256,
    )
    assert refused.trust_level.reason == "refused_by_server"
    assert (refused.properties.policy_results.state, refused.properties.policy_results.reason) == (
        "claimed_by_record",
        "decided_by_the_pipeline",
    )
    for reason in POLICY_RESULTS_REFUSALS:
        report = vector_report(
            "iac",
            {
                "every_accepted_record_required": False,
                "record": {"run_statement_case": f"iac/statement_listing_the_record_as_refused_for_{reason}"},
            },
            verify_es256,
        )
        assert isinstance(report, VerificationReport) and report.trust_level.reason == "refused_by_server"
