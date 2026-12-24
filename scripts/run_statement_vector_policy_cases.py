"""The run statement vector cases of the policy results a server decides again, for ``run_statement_vector_cases.py``:
the statement that lists a record as refused for each reason of ``statement.reasons.POLICY_RESULTS_REFUSALS`` or
``statement.reasons.SCANNER_RESULTS_REFUSALS``, what a
statement says when the server could not evaluate, or says the record holds nothing to decide again when it holds
something, or the opposite, and the statements whose accepted record leaves the field out or names a value the model
does not define."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from run_statement_vector_builders import (
    DEPLOYED,
    Case,
    Edit,
    differs,
    no_record_accepted,
    refused,
)

from iltero_schemas.canonical import digest_of
from iltero_schemas.statement.reasons import POLICY_RESULTS_REFUSALS, SCANNER_RESULTS_REFUSALS
from iltero_schemas.vectors.vector_accepted_records import CONTRACT_VERSION
from iltero_schemas.vectors.vector_run_statement_cases import case_record

# A record of a runtime check, which holds no evaluation of the policy engine to decide again.
RUNTIME_CHECK = "iac/tracked_run_runtime_check.json"
# A record of a change that ran scanners.
SCANNED = "iac/tracked_run_scanned_with_the_served_mapping.json"
PAYLOAD_NOT_A_RUN_STATEMENT = "payload_not_a_run_statement"
NOT_A_VALUE = (
    "Input should be 'same_results', 'no_result_to_decide_again', 'server_could_not_evaluate' or 'not_decided_again'"
)


@dataclass(frozen=True)
class PolicyCases:
    """The invalid and the valid ``iac`` cases of these rules."""

    invalid: list[Case]
    valid: list[Case]


def _says(value: str) -> Edit:
    """The statement says of the record that counts at its latest stage that the server decided its policy results as
    ``value``."""

    def edit(predicate: dict[str, Any], _subjects: list[dict[str, Any]]) -> None:
        predicate["units"][0]["stages"][-1]["accepted_records"][-1]["policy_results_decided_again"] = value

    return edit


def _without_the_field(predicate: dict[str, Any], _subjects: list[dict[str, Any]]) -> None:
    del predicate["units"][0]["stages"][-1]["accepted_records"][-1]["policy_results_decided_again"]


def _refused_for(reason: str, digest: str, stage: str) -> Edit:
    """The statement lists the record as one the server refused for ``reason`` at ``stage``."""

    def edit(predicate: dict[str, Any], subjects: list[dict[str, Any]]) -> None:
        no_record_accepted(predicate, subjects)
        refusal = {"unit": "root", "stage": stage, "digest": digest, "reason": reason}
        predicate["gaps"]["refused_records"] = [{**refusal, "contract_version": CONTRACT_VERSION}]

    return edit


def policy_results_cases(signed: Callable[..., dict[str, Any]]) -> PolicyCases:
    """The cases; ``signed`` signs an edit of a record's statement."""
    deployed, runtime_check = {"record": DEPLOYED}, {"record": RUNTIME_CHECK}
    digest = digest_of(case_record(deployed).model_dump(mode="json", by_alias=True))
    invalid: list[Case] = [
        (
            f"statement_listing_the_record_as_refused_for_{reason}",
            deployed,
            signed(_refused_for(reason, digest, "post_deploy")),
            "development",
            differs("record_refused_by_the_server", listed_as="refused"),
        )
        for reason in sorted(POLICY_RESULTS_REFUSALS)
    ]
    # The server re-checks the kept files a plan stage keeps, so it refuses a scanned record at that stage.
    scanned = {"record": SCANNED}
    scanned_digest = digest_of(case_record(scanned).model_dump(mode="json", by_alias=True))
    invalid += [
        (
            f"statement_listing_the_scanned_record_as_refused_for_{reason}",
            scanned,
            signed(_refused_for(reason, scanned_digest, "plan"), scanned),
            "development",
            differs("record_refused_by_the_server", listed_as="refused"),
        )
        for reason in sorted(SCANNER_RESULTS_REFUSALS)
    ]
    invalid += [
        (
            "statement_whose_accepted_record_leaves_out_what_the_server_says_of_its_policy_results",
            deployed,
            signed(_without_the_field, checked=False),
            "development",
            refused(PAYLOAD_NOT_A_RUN_STATEMENT, "Field required"),
        ),
        (
            "statement_whose_accepted_record_says_something_else_of_its_policy_results",
            deployed,
            signed(_says("partly"), checked=False),
            "development",
            refused(PAYLOAD_NOT_A_RUN_STATEMENT, NOT_A_VALUE),
        ),
    ]
    # An evaluation the evaluator ran over an input that ended in an error: the server decides it again, as it does any
    # evaluation that ran.
    ended_badly = {
        **deployed,
        "record_set": {
            f"/events/{index}/evaluation/{field}": value
            for index, status, reason in ((2, "error", "evaluator_timeout"),)
            for field, value in (
                ("status", status),
                ("status_reason", reason),
                ("policy_reason", None),
                ("observations", None),
            )
        },
    }
    valid: list[Case] = [
        (
            "statement_deciding_again_a_record_with_an_error",
            ended_badly,
            signed(_says("same_results"), ended_badly),
            "development",
            differs(),
        ),
        (
            "statement_saying_the_server_could_not_evaluate",
            deployed,
            signed(_says("server_could_not_evaluate")),
            "development",
            differs(),
        ),
        (
            "statement_saying_a_record_holds_nothing_to_decide_again_that_holds_something",
            deployed,
            signed(_says("no_result_to_decide_again")),
            "development",
            differs(),
        ),
        (
            "statement_saying_the_server_did_not_decide_again",
            deployed,
            signed(_says("not_decided_again")),
            "development",
            differs(),
        ),
        (
            "statement_saying_the_server_did_not_decide_again_a_record_that_holds_none",
            runtime_check,
            signed(_says("not_decided_again"), runtime_check),
            "development",
            differs(),
        ),
        (
            "statement_saying_the_server_decided_again_a_record_that_holds_none",
            runtime_check,
            signed(_says("same_results"), runtime_check),
            "development",
            differs(),
        ),
    ]
    return PolicyCases(invalid, valid)
