"""The pinned evaluator: its release and digests (``pin``), its builtin allowlist (``capabilities``), the limits it runs
under (``limits``), how it is called and a failed call named (``call``) and how its output becomes an answer for each
input (``output``)."""

from iltero_schemas.opa.call import (
    KILL_GRACE_SECONDS,
    STANDARD_ERROR_CAP_BYTES,
    evaluator_arguments,
    evaluator_query,
    group_input_bytes,
    process_failure,
    timeout_argument,
)
from iltero_schemas.opa.capabilities import CAPABILITIES, CAPABILITIES_DIGEST
from iltero_schemas.opa.groups import (
    FAILURES_ONE_INPUT_CAN_CAUSE,
    INPUT_LARGER_THAN_A_GROUP,
    evaluation_groups,
    needs_a_process_for_each_input,
)
from iltero_schemas.opa.limits import (
    ANSWER_BUDGET_BYTES,
    EVALUATIONS_PER_PROCESS,
    EVALUATOR_MEMORY_BYTES,
    EVALUATOR_MEMORY_MIN_BYTES,
    EVALUATOR_TIMEOUT_MIN_SECONDS,
    EVALUATOR_TIMEOUT_SECONDS,
    INPUT_BYTES_PER_PROCESS,
    NO_MEMORY_LIMIT_KIND,
    PROCESS_OUTPUT_OVERHEAD_BYTES,
    SERVER_EVALUATOR_MEMORY_BYTES,
    SERVER_EVALUATOR_TIMEOUT_SECONDS,
    process_output_limit_bytes,
)
from iltero_schemas.opa.output import EvaluatorFailure, PolicyAnswer, answers_from_output, validate_answer
from iltero_schemas.opa.pin import OPA_RELEASE_PIN, OpaBinary, OpaPin, platform_key

__all__ = [
    "ANSWER_BUDGET_BYTES",
    "CAPABILITIES",
    "CAPABILITIES_DIGEST",
    "EVALUATIONS_PER_PROCESS",
    "EVALUATOR_MEMORY_BYTES",
    "EVALUATOR_MEMORY_MIN_BYTES",
    "EVALUATOR_TIMEOUT_MIN_SECONDS",
    "EVALUATOR_TIMEOUT_SECONDS",
    "FAILURES_ONE_INPUT_CAN_CAUSE",
    "INPUT_BYTES_PER_PROCESS",
    "INPUT_LARGER_THAN_A_GROUP",
    "KILL_GRACE_SECONDS",
    "NO_MEMORY_LIMIT_KIND",
    "OPA_RELEASE_PIN",
    "PROCESS_OUTPUT_OVERHEAD_BYTES",
    "SERVER_EVALUATOR_MEMORY_BYTES",
    "SERVER_EVALUATOR_TIMEOUT_SECONDS",
    "STANDARD_ERROR_CAP_BYTES",
    "EvaluatorFailure",
    "OpaBinary",
    "OpaPin",
    "PolicyAnswer",
    "answers_from_output",
    "evaluator_arguments",
    "evaluator_query",
    "evaluation_groups",
    "group_input_bytes",
    "needs_a_process_for_each_input",
    "platform_key",
    "process_failure",
    "process_output_limit_bytes",
    "timeout_argument",
    "validate_answer",
]
