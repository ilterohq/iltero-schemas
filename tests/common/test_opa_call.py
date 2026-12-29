"""How a program calls the evaluator and names a call that went wrong: the same query, arguments and input bytes, and
the same failure for the same finished process, whichever program makes the call."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from iltero_schemas.canonical import canonical_bytes
from iltero_schemas.compiler import ENTRYPOINT_RULE, package_of
from iltero_schemas.models.common.event_reasons import DETAIL_MAX_LENGTH
from iltero_schemas.opa import (
    KILL_GRACE_SECONDS,
    STANDARD_ERROR_CAP_BYTES,
    EvaluatorFailure,
    PolicyAnswer,
    answers_from_output,
    evaluation_groups,
    evaluator_arguments,
    evaluator_query,
    group_input_bytes,
    needs_a_process_for_each_input,
    process_failure,
    timeout_argument,
)
from tests.conftest import VECTORS

ID = "ILT.COMMON.RUN.UNIT.CHECK"


def _failure(**changes: Any) -> EvaluatorFailure | None:
    arguments: dict[str, Any] = {
        "exit_code": 2,
        "ending_signal": None,
        "standard_error": b"",
        "standard_output": b"",
        "timed_out": False,
        "printed_past_the_cap": False,
        "output_cap_bytes": 1000,
        "timeout_seconds": 60.0,
        "memory_limit_applied": False,
    }
    return process_failure(**{**arguments, **changes})


def test_the_query_asks_the_assertions_module_once_per_input_with_each_answers_position() -> None:
    query = evaluator_query(ID)
    assert query.startswith("[[i, r] | some i, c in input.contexts; r := data.iltero.assertions[")
    assert query.endswith(" with input as c]")
    assert ID in query


def test_the_query_of_a_text_that_is_not_an_assertion_id_is_refused() -> None:
    with pytest.raises(ValueError, match="an assertion id is upper-case segments joined by dots"):
        evaluator_query("not an id")


def test_the_timeout_is_given_to_the_evaluator_in_whole_milliseconds() -> None:
    assert timeout_argument(60.0) == "60000ms"
    assert timeout_argument(0.001) == "1ms"
    assert timeout_argument(2.5) == "2500ms"


def test_the_inputs_of_a_group_are_written_as_one_json_document_in_order() -> None:
    document = group_input_bytes([canonical_bytes({"b": 1}), canonical_bytes({"a": "é"})])
    assert document == '{"contexts":[{"b":1},{"a":"é"}]}'.encode()
    assert json.loads(document) == {"contexts": [{"b": 1}, {"a": "é"}]}
    assert json.loads(group_input_bytes([])) == {"contexts": []}


def test_the_size_of_a_group_is_the_size_of_its_inputs_and_a_few_bytes_around_them() -> None:
    inputs = [canonical_bytes({"name": "é" * 1000}) for _ in range(3)]
    assert len(group_input_bytes(inputs)) == sum(map(len, inputs)) + len('{"contexts":[,,]}')


def test_the_command_line_names_each_file_and_the_query_last() -> None:
    assert evaluator_arguments(
        binary="/bin/opa",
        capabilities_file="caps.json",
        module_file="a.rego",
        input_file="a.input.json",
        timeout_seconds=60.0,
        query="QUERY",
    ) == [
        "/bin/opa",
        "eval",
        "--capabilities",
        "caps.json",
        "--data",
        "a.rego",
        "--input",
        "a.input.json",
        "--format",
        "json",
        "--strict-builtin-errors",
        "--fail",
        "--timeout",
        "60000ms",
        "QUERY",
    ]


@pytest.mark.parametrize("seconds", [0.0, 0.0005, 3601.0, float("nan"), float("inf"), -1.0])
def test_a_timeout_outside_what_a_program_may_ask_for_is_refused(seconds: float) -> None:
    with pytest.raises(ValueError, match="an evaluator timeout is a number of seconds from"):
        timeout_argument(seconds)


def test_the_constants_a_program_starts_the_process_with() -> None:
    assert (KILL_GRACE_SECONDS, STANDARD_ERROR_CAP_BYTES) == (2.0, 64 * 1024)


def test_a_process_that_exited_with_code_0_within_its_limits_has_no_failure() -> None:
    assert _failure(exit_code=0) is None


def test_a_process_that_printed_past_its_cap_is_an_output_overflow_whatever_else_happened() -> None:
    assert _failure(printed_past_the_cap=True, timed_out=True, output_cap_bytes=7) == EvaluatorFailure(
        "output_overflow", "printed more than 7 bytes"
    )


def test_a_process_that_timed_out_is_a_timeout() -> None:
    assert _failure(timed_out=True, timeout_seconds=2.5) == EvaluatorFailure(
        "evaluator_timeout", "no answer within 2.5s"
    )


def test_a_process_that_exited_with_code_0_after_timing_out_is_still_a_timeout() -> None:
    assert _failure(exit_code=0, timed_out=True) == EvaluatorFailure("evaluator_timeout", "no answer within 60.0s")


def test_running_out_of_memory_is_a_memory_limit_failure_only_when_a_limit_was_in_force() -> None:
    printed = b"fatal error: runtime: out of memory"
    assert _failure(standard_error=printed, memory_limit_applied=True) == EvaluatorFailure(
        "evaluator_memory_limit", "the evaluator ran out of memory under the limit"
    )
    crash = _failure(standard_error=printed, memory_limit_applied=False)
    assert crash is not None and crash.reason == "evaluator_crash"


def test_the_evaluators_own_timeout_error_is_a_timeout() -> None:
    printed = b'{"errors": [{"code": "eval_cancel_error", "message": "caller cancelled query execution"}]}'
    assert _failure(standard_output=printed) == EvaluatorFailure(
        "evaluator_timeout", "the evaluator reported a timeout"
    )


def test_a_failed_builtin_is_named_by_its_name_alone() -> None:
    printed = b'{"errors": [{"code": "eval_builtin_error", "message": "net.cidr_contains: the secret value"}]}'
    assert _failure(standard_output=printed) == EvaluatorFailure(
        "policy_evaluation_error",
        "the policy stopped with an error on its input: eval_builtin_error: net.cidr_contains",
    )


def test_only_a_listed_code_of_a_process_no_signal_ended_is_an_error_of_the_policy() -> None:
    printed = b'{"errors": [{"code": "eval_builtin_error", "message": "net.cidr_contains: the secret value"}]}'
    signalled = _failure(standard_output=printed, exit_code=-9, ending_signal=9)
    assert signalled == EvaluatorFailure(
        "evaluator_crash", "the evaluator failed (signal 9): eval_builtin_error: net.cidr_contains"
    )
    for code in ("eval_internal_error", "rego_type_error", "rego_parse_error", ""):
        other = _failure(standard_output=json.dumps({"errors": [{"code": code, "message": "words"}]}).encode())
        assert other is not None and other.reason == "evaluator_crash"


# Rules whose value is true for one input, false for another, and an error of the policy for the one that holds MARK.
MARK = "not an address"
FAILING_RULES = {
    "eval_builtin_error": 'holds := net.cidr_contains("10.0.0.0/8", input.a)',
    "eval_conflict_error": "holds := each if { some each in "
    f'object.get({{"{MARK}": {{true, false}}}}, input.a, {{input.a == "10.0.0.1"}}) }}',
    "eval_type_error": f'holds := input.a == "10.0.0.1" if {{ numbers := {{"{MARK}": input.a}}; '
    "x := object.get(numbers, input.a, 1) + 1; x == 2 }",
}


@pytest.mark.parametrize("code", sorted(FAILING_RULES))
def test_one_input_the_policy_fails_over_does_not_hide_the_answers_of_its_group(
    opa: Path, capabilities: Path, tmp_path: Path, code: str
) -> None:
    module, given = tmp_path / "module.rego", tmp_path / "input.json"
    module.write_text(
        f"package {package_of(ID)}\n\n{FAILING_RULES[code]}\n\n"
        f'{ENTRYPOINT_RULE} := [{{"subject": null, "status": status, "reason": "r", "observations": {{}}}}] if {{\n'
        '\tstatus := {true: "pass", false: "fail"}[holds]\n}\n',
        encoding="utf-8",
    )

    def outcomes(inputs: list[dict[str, str]]) -> list[PolicyAnswer | EvaluatorFailure]:
        given.write_bytes(group_input_bytes([canonical_bytes(each) for each in inputs]))
        arguments = evaluator_arguments(
            binary=str(opa),
            capabilities_file=str(capabilities),
            module_file=str(module),
            input_file=str(given),
            timeout_seconds=60.0,
            query=evaluator_query(ID),
        )
        ended = subprocess.run(arguments, capture_output=True, check=False, timeout=60)
        failure = _failure(
            exit_code=ended.returncode, standard_output=ended.stdout, standard_error=ended.stderr, output_cap_bytes=9999
        )
        return answers_from_output(ended.stdout, len(inputs)) if failure is None else [failure] * len(inputs)

    inputs = [{"a": "10.0.0.1"}, {"a": MARK}, {"a": "11.0.0.1"}]
    together = outcomes(inputs)
    assert [getattr(each, "reason", None) for each in together] == ["policy_evaluation_error"] * 3
    assert needs_a_process_for_each_input(together)
    first, bad, last = (outcomes([each])[0] for each in inputs)
    assert isinstance(first, PolicyAnswer) and first.status == "pass"
    assert isinstance(bad, EvaluatorFailure) and bad.reason == "policy_evaluation_error"
    assert code in (bad.detail or "") and MARK not in (bad.detail or "")
    assert isinstance(last, PolicyAnswer) and last.status == "fail"


@pytest.mark.parametrize(
    ("code", "message", "described"),
    [
        ("eval_builtin_error", "the secret value", "a builtin function failed"),
        ("eval_builtin_error", "the secret value: words", "a builtin function failed"),
        ("eval_conflict_error", "the secret value", "a rule or an object key has two values"),
        ("eval_type_error", "the secret value", "an operation was given a value of a type it does not take"),
    ],
)
def test_an_error_of_the_policy_is_described_without_a_value_of_its_input(
    code: str, message: str, described: str
) -> None:
    printed = json.dumps({"errors": [{"code": code, "message": message}]}).encode()
    assert _failure(standard_output=printed) == EvaluatorFailure(
        "policy_evaluation_error", f"the policy stopped with an error on its input: {code}: {described}"
    )


def test_a_crash_is_described_without_what_the_evaluator_quotes_of_its_input() -> None:
    printed = b'{"errors": [{"code": "eval_internal_error", "message": "the secret value"}]}'
    assert _failure(standard_output=printed, standard_error=b"the secret value") == EvaluatorFailure(
        "evaluator_crash", "the evaluator failed (exit code 2): eval_internal_error"
    )
    printed = b'{"errors": [{"message": "the secret value"}]}'
    assert _failure(standard_output=printed, standard_error=b"the secret value") == EvaluatorFailure(
        "evaluator_crash", "the evaluator failed (exit code 2): no error code"
    )


def test_a_crash_is_named_by_its_signal_when_one_ended_the_process() -> None:
    assert _failure(exit_code=-9, ending_signal=9, standard_error=b"fatal error: words\nsecond") == EvaluatorFailure(
        "evaluator_crash", "the evaluator failed (signal 9): fatal error: words"
    )


def test_a_crash_that_printed_nothing_says_so() -> None:
    assert _failure() == EvaluatorFailure("evaluator_crash", "the evaluator failed (exit code 2): no error code")


def test_a_structured_error_is_described_by_its_code_and_message_with_control_characters_replaced() -> None:
    printed = b'{"errors": [{"code": "rego_type_error", "message": "bad\\u0001 thing"}]}'
    assert _failure(standard_output=printed) == EvaluatorFailure(
        "evaluator_crash", "the evaluator failed (exit code 2): rego_type_error: bad? thing"
    )


def test_a_description_longer_than_the_detail_allows_is_cut_and_marked() -> None:
    message = "x" * (DETAIL_MAX_LENGTH * 2)
    printed = json.dumps({"errors": [{"code": "rego_type_error", "message": message}]}).encode()
    failure = _failure(standard_output=printed)
    assert failure is not None and failure.detail is not None
    assert failure.detail.endswith("...[truncated]")
    assert len(failure.detail) <= DETAIL_MAX_LENGTH


def test_output_that_is_not_a_structured_error_is_not_read_as_one() -> None:
    assert _failure(standard_output=b"[1]", standard_error=b"boom") == EvaluatorFailure(
        "evaluator_crash", "the evaluator failed (exit code 2): no error code"
    )


CASES: list[dict[str, Any]] = json.loads((VECTORS / "opa" / "call_cases.json").read_text(encoding="utf-8"))


def _process(process: dict[str, Any]) -> dict[str, Any]:
    return {
        **process,
        "standard_error": process["standard_error"].encode(),
        "standard_output": process["standard_output"].encode(),
    }


@pytest.mark.parametrize("case", CASES, ids=[case["name"] for case in CASES])
def test_the_call_cases_give_what_they_expect(case: dict[str, Any]) -> None:
    kind, expected = case["kind"], case["expected"]
    if kind == "query":
        assert evaluator_query(case["assertion_id"]) == expected["query"]
    elif kind == "timeout_argument":
        assert timeout_argument(case["timeout_seconds"]) == expected["argument"]
    elif kind == "timeout_argument_refused":
        with pytest.raises(ValueError) as refused:
            timeout_argument(case["timeout_seconds"])
        assert str(refused.value) == expected["message"]
    elif kind == "command_line":
        assert evaluator_arguments(**case["call"]) == expected["arguments"]
    elif kind == "input_bytes":
        assert group_input_bytes([canonical_bytes(each) for each in case["contexts"]]) == expected["bytes"].encode()
    elif kind == "input_groups":
        assert [len(group) for group in evaluation_groups(case["input_sizes"])] == expected["groups"]
    elif kind == "input_groups_refused":
        with pytest.raises(ValueError) as refused_group:
            evaluation_groups(case["input_sizes"])
        assert str(refused_group.value) == expected["message"]
    elif kind == "process_for_each_input":
        outcomes: list[PolicyAnswer | EvaluatorFailure] = [
            EvaluatorFailure(each["failure"], None)
            if "failure" in each
            else PolicyAnswer(None, each["status"], "words", {})
            for each in case["outcomes"]
        ]
        assert needs_a_process_for_each_input(outcomes) is expected["needed"]
    elif kind == "process_failure":
        failure = process_failure(**_process(case["process"]))
        assert failure == (None if expected is None else EvaluatorFailure(expected["reason"], expected["detail"]))
    else:
        pytest.fail(f"the call cases hold no kind {kind}")


def test_the_call_cases_hold_each_kind() -> None:
    assert {case["kind"] for case in CASES} == {
        "query",
        "timeout_argument",
        "timeout_argument_refused",
        "command_line",
        "input_bytes",
        "input_groups",
        "input_groups_refused",
        "process_failure",
        "process_for_each_input",
    }
