"""The pinned evaluator: its release and digests (``pin``), its builtin allowlist (``capabilities``), the limits it runs
under (``limits``) and how its output becomes an answer for each input (``output``)."""

from iltero_schemas.opa.capabilities import CAPABILITIES, CAPABILITIES_DIGEST
from iltero_schemas.opa.limits import (
    ANSWER_BUDGET_BYTES,
    EVALUATIONS_PER_PROCESS,
    EVALUATOR_MEMORY_BYTES,
    EVALUATOR_MEMORY_MIN_BYTES,
    EVALUATOR_TIMEOUT_MIN_SECONDS,
    EVALUATOR_TIMEOUT_SECONDS,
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
    "NO_MEMORY_LIMIT_KIND",
    "OPA_RELEASE_PIN",
    "PROCESS_OUTPUT_OVERHEAD_BYTES",
    "SERVER_EVALUATOR_MEMORY_BYTES",
    "SERVER_EVALUATOR_TIMEOUT_SECONDS",
    "EvaluatorFailure",
    "OpaBinary",
    "OpaPin",
    "PolicyAnswer",
    "answers_from_output",
    "platform_key",
    "process_output_limit_bytes",
    "validate_answer",
]
