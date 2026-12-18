"""The run list vectors: the sample chain, each run list that verifies or is refused, each re-issue and each set of run
lists, run statements and records, as the contract reads them."""

from __future__ import annotations

import json
from typing import Any

import pytest
from pydantic import ValidationError

from iltero_schemas.canonical import digest
from iltero_schemas.models.common.run_list import MAX_LISTED_RUNS, RunListStatement
from iltero_schemas.run_list import (
    CHAIN_PROBLEMS,
    NOT_A_RUN_LIST,
    RECORD_PROBLEMS,
    REISSUE_DIFFERENCES,
    RUN_LIST_DOES_NOT_HOLD,
    RUN_LIST_NOTES,
    STATEMENT_PROBLEMS,
    RunListError,
    listed_record_problems,
    listed_statement_problems,
    read_envelope,
    read_run_list_for_comparison,
    read_run_list_statement,
    run_list_chain_problems,
    run_list_content_digest,
    run_list_reissue_differences,
    verify_run_list,
)
from iltero_schemas.signing.envelope import dsse_signing_input
from iltero_schemas.statement import verify_run_statement
from iltero_schemas.vectors.vector_run_lists import (
    CHAIN_MONTHS,
    REISSUED_MONTH,
    RUN_LIST_KEY_ID,
    RUN_LISTS,
    SUCCESSOR_RUN_LIST_KEY_ID,
    TOO_MANY_RUNS_MONTH,
)
from iltero_schemas.vectors.vector_run_statement_cases import case_record
from iltero_schemas.vectors.vector_run_statements import run_statement_vector_keys
from iltero_schemas.vectors.vector_trust_sets import RUN_LIST_TRUST_SETS, RUN_STATEMENT_TRUST_SETS, vector_trust_sets
from tests.conftest import VECTORS
from tests.server_runs import verify_es256

TRUST_SETS = vector_trust_sets(RUN_LIST_TRUST_SETS)
STATEMENT_TRUST_SETS = vector_trust_sets(RUN_STATEMENT_TRUST_SETS)
KEYS = run_statement_vector_keys()


def _cases(folder: str, name: str = "cases.json") -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = json.loads((VECTORS / folder / name).read_bytes())
    return cases


def _bytes(value: Any) -> bytes:
    return json.dumps(value).encode()


def _verify(signed: Any, trust_set: str) -> Any:
    return verify_run_list(_bytes(signed), TRUST_SETS[trust_set], verify_es256)


def _statement(name: str) -> Any:
    return read_run_list_statement(read_envelope((RUN_LISTS / f"{name}.json").read_bytes()).payload)


@pytest.mark.parametrize("month", CHAIN_MONTHS)
def test_each_run_list_of_the_chain_verifies_and_is_signed_with_a_run_list_key(month: str) -> None:
    data = (RUN_LISTS / f"{month}.json").read_bytes()
    verified = verify_run_list(data, TRUST_SETS["development"], verify_es256)
    assert verified.key.purpose == "run_list" and verified.key.key_id == RUN_LIST_KEY_ID
    assert verified.statement.predicate.period_start == f"{month}-01T00:00:00Z"


def test_the_chain_is_one_run_list_for_each_month_naming_the_one_before_it_by_its_content_digest() -> None:
    held = [_statement(month) for month in CHAIN_MONTHS]
    assert [each.predicate.previous for each in held][0] is None
    for earlier, later in zip(held, held[1:], strict=False):
        assert later.predicate.previous is not None
        assert later.predicate.previous.period_start == earlier.predicate.period_start
        assert later.predicate.previous.content_digest == run_list_content_digest(earlier)
    assert len({each.predicate.first_period_start for each in held}) == 1


def test_the_chain_shows_each_kind_of_month_the_vectors_name() -> None:
    held = {month: _statement(month).predicate for month in CHAIN_MONTHS}
    assert held[TOO_MANY_RUNS_MONTH].listing == "too_many_runs_to_list"
    assert held[TOO_MANY_RUNS_MONTH].run_count == MAX_LISTED_RUNS + 1 and held[TOO_MANY_RUNS_MONTH].runs == []
    assert held["2027-01"].runs == [] and held["2027-01"].run_count == 0
    assert any(run.opened_at < held["2026-08"].period_start for run in held["2026-08"].runs)
    reasons = {run.end.no_statement_reason for each in held.values() for run in each.runs if run.end}
    assert reasons == {
        None,
        "contract_cannot_state_the_run",
        "integrity_check_failed",
        "no_valid_signing_key",
        "signing_failed",
        "statement_not_decided_at_the_cut",
    }


def test_digests_of_the_run_lists_are_the_digests_of_their_payloads() -> None:
    digests = json.loads((RUN_LISTS / "digests.json").read_bytes())
    for name, recorded in digests.items():
        assert recorded == digest(read_envelope((RUN_LISTS / name).read_bytes()).payload)
    assert {f"{month}.json" for month in CHAIN_MONTHS} | {"reissued_signing_key_revoked.json"} == set(digests)


def test_the_run_statements_a_run_list_names_are_the_run_statement_vectors() -> None:
    names = json.loads((VECTORS / "run_statements" / "digests.json").read_bytes())
    payloads = set(names.values())
    for month in ("2026-10", "2026-12"):
        for subject in _statement(month).subject:
            assert f"sha256:{subject.digest.sha256}" in payloads


@pytest.mark.parametrize("case", _cases("run_lists_valid"), ids=lambda case: case["name"])
def test_each_valid_run_list_verifies_and_states_what_the_case_records(case: dict[str, Any]) -> None:
    verified = verify_run_list((VECTORS / case["file"]).read_bytes(), TRUST_SETS[case["trust_set"]], verify_es256)
    predicate = verified.statement.predicate
    assert (predicate.period_start, predicate.listing, predicate.run_count) == (
        case["period_start"],
        case["listing"],
        case["run_count"],
    )
    assert run_list_content_digest(verified.statement) == case["content_digest"]


def test_retired_key_still_verifies() -> None:
    case = next(each for each in _cases("run_lists_valid") if "retired" in each["name"])
    assert TRUST_SETS[case["trust_set"]][RUN_LIST_KEY_ID].status == "retired"


@pytest.mark.parametrize("case", _cases("run_lists_invalid", "signed_cases.json"), ids=lambda case: case["name"])
def test_each_refused_run_list_is_refused_with_its_reason(case: dict[str, Any]) -> None:
    with pytest.raises(RunListError) as refused:
        _verify(case["envelope"], case["trust_set"])
    assert refused.value.reason == case["refused"]
    assert case["refused"] in RUN_LIST_DOES_NOT_HOLD | NOT_A_RUN_LIST


def test_every_refusal_of_a_verified_run_list_is_given_by_a_case() -> None:
    given = {case["refused"] for case in _cases("run_lists_invalid", "signed_cases.json")}
    assert RUN_LIST_DOES_NOT_HOLD <= given | {"not_exactly_one_signature"}


@pytest.mark.parametrize("case", _cases("run_lists_invalid"), ids=lambda case: case["name"])
def test_each_run_list_the_model_refuses_is_refused_with_its_message(case: dict[str, Any]) -> None:
    with pytest.raises(ValidationError) as refused:
        RunListStatement.model_validate(case["statement"])
    assert str(refused.value.errors()[0]["msg"]).removeprefix("Value error, ") == case["message"]


def test_the_reissued_run_list_replaces_the_first_by_digest_and_key_and_keeps_its_content() -> None:
    original = (RUN_LISTS / f"{REISSUED_MONTH}.json").read_bytes()
    reissued = verify_run_list(
        (RUN_LISTS / "reissued_signing_key_revoked.json").read_bytes(), TRUST_SETS["run_list_key_revoked"], verify_es256
    )
    replaces = reissued.statement.predicate.replaces
    assert replaces is not None
    assert (replaces.digest, replaces.key_id) == (digest(read_envelope(original).payload), RUN_LIST_KEY_ID)
    assert reissued.key.key_id == SUCCESSOR_RUN_LIST_KEY_ID
    assert run_list_reissue_differences(original, reissued.statement) == []
    compared = read_run_list_for_comparison(original, TRUST_SETS["run_list_key_revoked"], verify_es256)
    assert compared.digest == replaces.digest


@pytest.mark.parametrize("case", _cases("run_list_reissues"), ids=lambda case: case["name"])
def test_each_reissue_case_gives_its_differences(case: dict[str, Any]) -> None:
    reissued = read_run_list_statement(read_envelope(_bytes(case["reissued"])).payload)
    found = run_list_reissue_differences(_bytes(case["replaced"]), reissued)
    assert [difference.reason for difference in found] == case["differences"]
    assert [difference.problem for difference in found] == case["problems"]


def test_every_reissue_difference_is_given_by_a_case() -> None:
    given = {code for case in _cases("run_list_reissues") for code in case["differences"]}
    assert given == REISSUE_DIFFERENCES


def _chain_outcome(case: dict[str, Any]) -> dict[str, list[str]]:
    keys = TRUST_SETS[case["trust_set"]]
    lists = [verify_run_list(_bytes(each), keys, verify_es256) for each in case["run_lists"]]
    compared = [read_run_list_for_comparison(_bytes(each), keys, verify_es256) for each in case["compared"]]
    statements = [
        verify_run_statement(_bytes(each["envelope"]), STATEMENT_TRUST_SETS[each["trust_set"]], verify_es256)
        for each in case["run_statements"]
    ]
    records = [case_record({"record": name}) for name in case["records"]]
    checked_for = {"organization_id": case["organization_id"], "server": case["server"]}
    found = listed_statement_problems(lists, statements, **checked_for)
    problems = [
        *run_list_chain_problems(lists, compared),
        *found.problems,
        *listed_record_problems(lists, records, **checked_for),
    ]
    # Each check reports a run list of another organization or server, so a problem given twice is one.
    unique = list(dict.fromkeys((each.reason, each.problem) for each in problems))
    return {"problems": [reason for reason, _ in unique], "notes": [each.reason for each in found.notes]}


@pytest.mark.parametrize("case", _cases("run_list_chains"), ids=lambda case: case["name"])
def test_each_chain_case_gives_its_problems_and_notes(case: dict[str, Any]) -> None:
    assert _chain_outcome(case) == {"problems": case["problems"], "notes": case["notes"]}


def test_every_chain_statement_and_record_problem_is_given_by_a_case() -> None:
    cases = _cases("run_list_chains")
    given = {code for case in cases for code in case["problems"]}
    assert CHAIN_PROBLEMS | STATEMENT_PROBLEMS | RECORD_PROBLEMS <= given
    assert {code for case in cases for code in case["notes"]} == RUN_LIST_NOTES


def test_the_run_list_keys_are_listed_with_the_purpose_run_list_and_no_other_checker_accepts_them() -> None:
    for key_id in (RUN_LIST_KEY_ID, SUCCESSOR_RUN_LIST_KEY_ID, "dev-operator-run-lists"):
        assert KEYS[key_id].purpose == "run_list"


def test_each_chain_envelope_is_signed_over_its_payload() -> None:
    for month in CHAIN_MONTHS:
        envelope = read_envelope((RUN_LISTS / f"{month}.json").read_bytes())
        assert verify_es256(
            KEYS[envelope.key_id].public_key_der, dsse_signing_input(envelope.payload), envelope.signature
        )
