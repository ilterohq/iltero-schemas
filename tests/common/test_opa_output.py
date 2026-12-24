"""What the evaluator printed becomes one answer for each input, and one answer is checked against the contract."""

from __future__ import annotations

import json
import sys
from typing import Any, get_args

from iltero_schemas.compiler.limits import (
    OBSERVATIONS_MAX_BYTES,
    OBSERVATIONS_MAX_DEPTH,
    REASON_MAX_BYTES,
    SUBJECT_FIELD_MAX_CHARS,
)
from iltero_schemas.models.common.event_reasons import POLICY_STATUSES, STATUS_REASONS
from iltero_schemas.opa.output import (
    EvaluatorFailure,
    FailureReason,
    PolicyAnswer,
    PolicyStatus,
    answers_from_output,
    validate_answer,
)

SUBJECT = {"kind": "resource", "key": "sha256:" + "a" * 64}


def _answer(**changes: Any) -> list[dict[str, Any]]:
    result: dict[str, Any] = {"subject": SUBJECT, "status": "pass", "reason": "", "observations": {}}
    return [{**result, **changes}]


def _printed(value: Any) -> bytes:
    return json.dumps({"result": [{"expressions": [{"value": value}]}]}).encode("utf-8")


def _failure(found: PolicyAnswer | EvaluatorFailure) -> str:
    assert isinstance(found, EvaluatorFailure)
    return found.reason


def test_an_answer_within_the_contract_is_read() -> None:
    found = validate_answer(_answer(status="fail", reason="not public", observations={"a": 1}))
    assert found == PolicyAnswer(SUBJECT, "fail", "not public", {"a": 1})


def test_no_result_is_a_crash_for_every_input() -> None:
    found = answers_from_output(b"{}", 3)
    assert [_failure(each) for each in found] == ["evaluator_crash"] * 3


def test_a_non_list_value_is_a_crash_for_every_input() -> None:
    found = answers_from_output(_printed({"not": "a list"}), 2)
    assert [_failure(each) for each in found] == ["evaluator_crash"] * 2


def test_too_deep_output_is_an_overflow_for_every_input() -> None:
    deep = b'{"result":' + b"[" * 100_000 + b"]" * 100_000 + b"}"
    assert [_failure(each) for each in answers_from_output(deep, 2)] == ["output_overflow"] * 2


def test_a_missing_or_doubled_position_is_a_contract_violation() -> None:
    printed = _printed([[0, _answer()], [2, _answer()], [2, _answer()]])
    found = answers_from_output(printed, 3)
    assert isinstance(found[0], PolicyAnswer)
    assert [_failure(each) for each in found[1:]] == ["output_contract_violation"] * 2


def test_each_position_is_checked_by_its_own_answer() -> None:
    printed = _printed([[1, _answer(status="fail")], [0, _answer(status="error")]])
    found = answers_from_output(printed, 2)
    assert _failure(found[0]) == "output_contract_violation"
    assert isinstance(found[1], PolicyAnswer) and found[1].status == "fail"


def test_a_value_that_is_not_one_result_in_a_list_is_a_contract_violation() -> None:
    assert _failure(validate_answer(_answer()[0])) == "output_contract_violation"
    assert _failure(validate_answer(_answer() * 2)) == "output_contract_violation"
    assert _failure(validate_answer(["not an object"])) == "output_contract_violation"


def test_a_result_with_another_set_of_keys_is_a_contract_violation() -> None:
    extra = [{**_answer()[0], "more": 1}]
    assert _failure(validate_answer(extra)) == "output_contract_violation"
    assert _failure(validate_answer([{"status": "pass"}])) == "output_contract_violation"


def test_a_status_a_policy_may_not_give_is_a_contract_violation() -> None:
    for status in ("error", "not_evaluated", "unheard_of", 1):
        assert _failure(validate_answer(_answer(status=status))) == "output_contract_violation"


def test_a_reason_that_is_not_text_or_holds_a_control_character_is_a_contract_violation() -> None:
    assert _failure(validate_answer(_answer(reason=1))) == "output_contract_violation"
    assert _failure(validate_answer(_answer(reason="a\x00b"))) == "output_contract_violation"


def test_a_reason_over_the_limit_is_an_overflow() -> None:
    assert _failure(validate_answer(_answer(reason="a" * (REASON_MAX_BYTES + 1)))) == "output_overflow"
    assert isinstance(validate_answer(_answer(reason="a" * REASON_MAX_BYTES)), PolicyAnswer)


def test_observations_that_are_not_an_object_are_a_contract_violation() -> None:
    assert _failure(validate_answer(_answer(observations=[]))) == "output_contract_violation"


def test_observations_nested_past_the_limit_are_an_overflow() -> None:
    nested: dict[str, Any] = {}
    for _ in range(OBSERVATIONS_MAX_DEPTH):
        nested = {"a": nested}
    assert _failure(validate_answer(_answer(observations=nested))) == "output_overflow"


def test_observations_nested_deeper_than_python_allows_nested_calls_are_an_overflow() -> None:
    nested: dict[str, Any] = {}
    for _ in range(sys.getrecursionlimit()):
        nested = {"a": nested}
    assert _failure(validate_answer(_answer(observations=nested))) == "output_overflow"


def test_printed_observations_nested_deeper_than_python_allows_nested_calls_are_an_overflow() -> None:
    depth = sys.getrecursionlimit()
    observations = b'{"a":' * depth + b"{}" + b"}" * depth
    printed = b'{"result":[{"expressions":[{"value":[[0,[{"subject":null,"status":"pass","reason":"","observations":'
    printed += observations + b"}]]]}]}]}"
    assert [_failure(each) for each in answers_from_output(printed, 1)] == ["output_overflow"]


def test_observations_with_a_control_character_are_a_contract_violation() -> None:
    assert _failure(validate_answer(_answer(observations={"a": "b\x07"}))) == "output_contract_violation"
    assert _failure(validate_answer(_answer(observations={"a\x1f": "b"}))) == "output_contract_violation"


def test_observations_with_no_canonical_form_are_a_contract_violation() -> None:
    assert _failure(validate_answer(_answer(observations={"a": 2**60}))) == "output_contract_violation"


def test_observations_over_the_size_limit_are_an_overflow() -> None:
    big = {"a": ["x" * 100] * (OBSERVATIONS_MAX_BYTES // 100)}
    assert _failure(validate_answer(_answer(observations=big))) == "output_overflow"


def test_a_subject_is_null_or_its_kind_and_its_key() -> None:
    assert isinstance(validate_answer(_answer(subject=None)), PolicyAnswer)
    assert _failure(validate_answer(_answer(subject={"kind": "resource"}))) == "output_contract_violation"
    assert _failure(validate_answer(_answer(subject="resource"))) == "output_contract_violation"


def test_a_subject_field_is_null_a_short_string_or_a_string_shape() -> None:
    shape = {"kind": "resource", "key": {"type": "string", "length": 400}}
    assert isinstance(validate_answer(_answer(subject=shape)), PolicyAnswer)
    assert isinstance(validate_answer(_answer(subject={"kind": None, "key": None})), PolicyAnswer)
    long = {"kind": "resource", "key": "k" * (SUBJECT_FIELD_MAX_CHARS + 1)}
    assert _failure(validate_answer(_answer(subject=long))) == "output_contract_violation"
    wrong_shape = {"kind": "resource", "key": {"type": "number", "length": 1}}
    assert _failure(validate_answer(_answer(subject=wrong_shape))) == "output_contract_violation"


def test_a_boolean_is_no_position() -> None:
    found = answers_from_output(_printed([[True, _answer()]]), 2)
    assert [_failure(each) for each in found] == ["output_contract_violation"] * 2


def test_a_length_of_true_is_not_a_string_shape() -> None:
    shape = {"kind": "resource", "key": {"type": "string", "length": True}}
    assert _failure(validate_answer(_answer(subject=shape))) == "output_contract_violation"


def test_the_statuses_and_failures_are_the_ones_the_contract_defines() -> None:
    assert set(get_args(PolicyStatus)) == POLICY_STATUSES
    assert set(get_args(FailureReason)) <= STATUS_REASONS["error"]
