"""The verification reports of run statements, by what each says the server found when it decided the policy results
again."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

__all__ = ["POLICY_RESULTS_REPORT_VECTORS"]

POLICY_RESULTS_REPORT_VECTORS: Mapping[str, Mapping[str, Any]] = {
    "iac/verification_report_run_statement_deciding_again_a_record_with_an_evaluator_failure.json": {
        "every_accepted_record_required": False,
        "record": {"run_statement_case": "iac/statement_deciding_again_a_record_with_an_error"},
    },
    "iac/verification_report_run_statement_saying_the_server_could_not_evaluate.json": {
        "every_accepted_record_required": False,
        "record": {"run_statement_case": "iac/statement_saying_the_server_could_not_evaluate"},
    },
    "iac/verification_report_run_statement_saying_the_record_holds_nothing_to_decide_again.json": {
        "every_accepted_record_required": False,
        "record": {
            "run_statement_case": "iac/statement_saying_a_record_holds_nothing_to_decide_again_that_holds_something"
        },
    },
    "iac/verification_report_run_statement_saying_the_server_did_not_decide_again.json": {
        "every_accepted_record_required": False,
        "record": {"run_statement_case": "iac/statement_saying_the_server_did_not_decide_again"},
    },
    "iac/verification_report_runtime_check_statement_not_deciding_again_a_record_that_holds_none.json": {
        "every_accepted_record_required": False,
        "record": {
            "run_statement_case": "iac/statement_saying_the_server_did_not_decide_again_a_record_that_holds_none"
        },
    },
    "iac/verification_report_runtime_check_statement_saying_the_server_decided_again_a_record_that_holds_none.json": {
        "every_accepted_record_required": False,
        "record": {"run_statement_case": "iac/statement_saying_the_server_decided_again_a_record_that_holds_none"},
    },
}
