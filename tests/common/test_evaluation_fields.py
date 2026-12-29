"""The four values an evaluation records are the same from the same answer, for a program and for a server."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, get_args

import pytest

from iltero_schemas.compiler import package_of
from iltero_schemas.models.common.evaluation_fields import (
    REASONS_A_POLICY_MAY_NOT_GIVE,
    EvaluationFields,
    evaluation_fields,
)
from iltero_schemas.models.common.event_reasons import STATUS_REASONS
from iltero_schemas.opa.output import EvaluatorFailure, FailureReason, PolicyAnswer, PolicyStatus, validate_answer
from tests.conftest import EVALUATION_CASE_FILES, VECTORS, evaluate_with_opa

KIND = "resource"
KEY = "sha256:" + "a" * 64
EVALUATION_CASES = [
    case
    for name in EVALUATION_CASE_FILES
    for case in json.loads((VECTORS / "evaluation" / name).read_text(encoding="utf-8"))
]


def _answer(
    status: PolicyStatus, observations: dict[str, Any] | None = None, *, subject: Any = "asked"
) -> PolicyAnswer:
    named = {"kind": KIND, "key": KEY} if subject == "asked" else subject
    return PolicyAnswer(named, status, "the policy's words", observations or {})


def test_unknown_takes_the_observations_reason() -> None:
    reason = "known_after_deploy"
    found = evaluation_fields(_answer("unknown", {"unknown": {"reason": reason}}), KIND, KEY)
    assert found == EvaluationFields("unknown", reason, "the policy's words", {"unknown": {"reason": reason}})


def test_an_unknown_with_no_reason_is_a_contract_violation() -> None:
    for observations in ({}, {"unknown": None}, {"unknown": {"path": "a"}}, {"unknown": {"reason": 3}}):
        found = evaluation_fields(_answer("unknown", observations), KIND, KEY)
        assert (found.status, found.status_reason) == ("error", "output_contract_violation")


def test_pass_and_fail_have_no_status_reason() -> None:
    for status in ("pass", "fail"):
        found = evaluation_fields(_answer(status, {"a": 1}), KIND, KEY)
        assert (found.status, found.status_reason, found.policy_reason) == (status, None, "the policy's words")
        assert found.observations == {"a": 1}


def test_not_applicable_is_when_guard_excluded() -> None:
    found = evaluation_fields(_answer("not_applicable"), KIND, KEY)
    assert (found.status, found.status_reason) == ("not_applicable", "when_guard_excluded")


def test_another_subject_is_an_output_contract_violation() -> None:
    for subject in (None, {"kind": KIND, "key": "sha256:" + "b" * 64}, {"kind": "change", "key": KEY}):
        found = evaluation_fields(_answer("pass", subject=subject), KIND, KEY)
        assert found == EvaluationFields("error", "output_contract_violation", None, None)


def test_a_reason_a_policy_may_not_give_is_an_output_contract_violation() -> None:
    assert REASONS_A_POLICY_MAY_NOT_GIVE
    for reason in (*sorted(REASONS_A_POLICY_MAY_NOT_GIVE), "no_such_reason"):
        found = evaluation_fields(_answer("unknown", {"unknown": {"reason": reason}}), KIND, KEY)
        assert (found.status, found.status_reason) == ("error", "output_contract_violation")


def test_every_reason_a_policy_may_give_is_taken() -> None:
    for reason in sorted(STATUS_REASONS["unknown"] - REASONS_A_POLICY_MAY_NOT_GIVE):
        found = evaluation_fields(_answer("unknown", {"unknown": {"reason": reason}}), KIND, KEY)
        assert (found.status, found.status_reason) == ("unknown", reason)


def test_a_failure_gives_error_with_its_reason() -> None:
    for reason in get_args(FailureReason):
        found = evaluation_fields(EvaluatorFailure(reason, "words that are never compared"), KIND, KEY)
        assert found == EvaluationFields("error", reason, None, None)


@pytest.mark.parametrize("case", EVALUATION_CASES, ids=[case["name"] for case in EVALUATION_CASES])
def test_every_evaluation_vector_gives_its_status(opa: Path, capabilities: Path, case: dict[str, Any]) -> None:
    """The status a case expects, except where the program, not the policy, decides: an answer about another subject
    than the one asked about, or an unknown reason a policy may not give (``observed_by_scanners`` names an assertion
    only scanners decide, which no compiled policy's own answer may carry)."""
    module = VECTORS / "compiler" / f"{case['assertion']}.rego"
    result = evaluate_with_opa(opa, capabilities, module, package_of(case["assertion"]), case["input"])
    answer = validate_answer([result])
    assert isinstance(answer, PolicyAnswer)
    given = case["input"].get("subject") if isinstance(case["input"], dict) else None
    asked = (
        {"kind": given.get("kind"), "key": given.get("key")} if isinstance(given, dict) else {"kind": None, "key": None}
    )
    found = evaluation_fields(answer, asked["kind"], asked["key"])
    expected = case["expected"]
    reason = (expected["unknown"] or {}).get("reason")
    unlisted = (
        expected["status"] == "unknown" and reason not in STATUS_REASONS["unknown"] - REASONS_A_POLICY_MAY_NOT_GIVE
    )
    if answer.subject != asked or unlisted:
        assert (found.status, found.status_reason) == ("error", "output_contract_violation")
    else:
        assert found.status == expected["status"]
        assert found.policy_reason == expected["reason"]
