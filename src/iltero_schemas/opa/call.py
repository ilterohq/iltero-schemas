"""How a program calls the evaluator for one group of inputs, and how it names a call that went wrong.

Every program that runs a compiled assertion (the CLI, and the server when it decides a record's results again) asks the
evaluator the same query, with the same command arguments and the same input bytes, and names a failed process by the
same rules, so a result differs only when the record does. Every function here is pure: it never starts a process, reads
the environment or touches a file. Which binary, which files and which directory a program uses are its own; they are
passed in.

``process_failure`` takes what a finished process left (its exit code, the signal that ended it, what it printed, and
whether it timed out or printed past its cap) and gives the ``EvaluatorFailure`` that applies to every input of the
group that was running, or None when the process finished well and its output is read with ``answers_from_output``.
"""

from __future__ import annotations

import json
import math
import re
from collections.abc import Sequence
from typing import Any, Final

from iltero_schemas.compiler import ENTRYPOINT_RULE, package_of
from iltero_schemas.models.common.assertion import assert_assertion_id
from iltero_schemas.models.common.event_reasons import DETAIL_MAX_LENGTH, MAX_TIMEOUT_SECONDS
from iltero_schemas.opa.limits import EVALUATOR_TIMEOUT_MIN_SECONDS
from iltero_schemas.opa.output import EvaluatorFailure

__all__ = [
    "KILL_GRACE_SECONDS",
    "STANDARD_ERROR_CAP_BYTES",
    "evaluator_arguments",
    "evaluator_query",
    "group_input_bytes",
    "process_failure",
    "timeout_argument",
]

# These two are here, not left to each program, because they change the outcome: how long a process may run past the
# evaluator's own timeout decides whether it is a timeout, and how much of the error output is kept decides which
# failure the error output names.
# Time a process gets to exit on its own after the evaluator's own timeout fires, before the program kills it.
KILL_GRACE_SECONDS: Final = 2.0
# How much of what a process prints on its error output a program keeps.
STANDARD_ERROR_CAP_BYTES: Final = 64 * 1024
# How the Go runtime reports on the error output that the memory limit stopped it.
_OUT_OF_MEMORY: Final = re.compile(r"out of memory|cannot allocate memory", re.IGNORECASE)
# The evaluator's structured codes for its own timeout and for a builtin function that failed.
_CANCELLED: Final = "eval_cancel_error"
_BUILTIN_ERROR: Final = "eval_builtin_error"
# What a failure's description may take of the detail a record keeps: the rest is the sentence around it.
_DESCRIPTION_CAP: Final = DETAIL_MAX_LENGTH - 64
_CONTROL_CHARACTERS: Final = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_TRUNCATED_MARK: Final = "...[truncated]"


def evaluator_query(assertion_id: str) -> str:
    """The one query the evaluator is asked: the assertion's module once per input, each answer with its position.
    Raises ``ValueError`` when ``assertion_id`` is not the shape of an assertion id."""
    entrypoint = f"data.{package_of(assert_assertion_id(assertion_id))}.{ENTRYPOINT_RULE}"
    return f"[[i, r] | some i, c in input.contexts; r := {entrypoint} with input as c]"


def timeout_argument(timeout_seconds: float) -> str:
    """The evaluator's own timeout as it takes it: whole milliseconds, such as ``60000ms``. Raises ``ValueError`` when
    ``timeout_seconds`` is not a number between ``EVALUATOR_TIMEOUT_MIN_SECONDS`` and ``MAX_TIMEOUT_SECONDS``."""
    if not (math.isfinite(timeout_seconds) and EVALUATOR_TIMEOUT_MIN_SECONDS <= timeout_seconds <= MAX_TIMEOUT_SECONDS):
        raise ValueError(
            f"an evaluator timeout is a number of seconds from {EVALUATOR_TIMEOUT_MIN_SECONDS} to {MAX_TIMEOUT_SECONDS}"
        )
    return f"{round(timeout_seconds * 1000)}ms"


def group_input_bytes(contexts: Sequence[Any]) -> bytes:
    """The bytes the evaluator reads for one group of inputs: a JSON document whose ``contexts`` are the inputs in
    order. Raises ``ValueError`` or ``TypeError`` (from the JSON writer) when an input holds a value that is not JSON
    data."""
    return json.dumps({"contexts": list(contexts)}, allow_nan=False).encode("utf-8")


def evaluator_arguments(
    *, binary: str, capabilities_file: str, module_file: str, input_file: str, timeout_seconds: float, query: str
) -> list[str]:
    """The command line that evaluates ``query`` over the module in ``module_file`` and the inputs in ``input_file``,
    with the capabilities in ``capabilities_file`` and the evaluator's own timeout, ``timeout_seconds`` as
    ``timeout_argument`` writes it. Every name is passed as the program chose it; the evaluator is started in the
    directory that holds the three files."""
    return [
        binary,
        "eval",
        "--capabilities",
        capabilities_file,
        "--data",
        module_file,
        "--input",
        input_file,
        "--format",
        "json",
        "--strict-builtin-errors",
        "--fail",
        "--timeout",
        timeout_argument(timeout_seconds),
        query,
    ]


def process_failure(
    *,
    exit_code: int,
    ending_signal: int | None,
    standard_error: bytes,
    standard_output: bytes,
    timed_out: bool,
    printed_past_the_cap: bool,
    output_cap_bytes: int,
    timeout_seconds: float,
    memory_limit_applied: bool,
) -> EvaluatorFailure | None:
    """The failure of a finished process, or None when it finished well. Checked in this order: it printed more than
    ``output_cap_bytes``; it timed out within ``timeout_seconds``; it did not exit with code 0, which is named from what
    it printed. Running out of memory is a memory limit failure only when a limit was in force
    (``memory_limit_applied``); otherwise no limit could have stopped the process, so it is a crash."""
    if printed_past_the_cap:
        return EvaluatorFailure("output_overflow", f"printed more than {output_cap_bytes} bytes")
    if timed_out:
        return EvaluatorFailure("evaluator_timeout", f"no answer within {timeout_seconds}s")
    if exit_code == 0:
        return None
    if memory_limit_applied and _OUT_OF_MEMORY.search(standard_error.decode("utf-8", "replace")):
        return EvaluatorFailure("evaluator_memory_limit", "the evaluator ran out of memory under the limit")
    code, message = _first_error(standard_output)
    if code == _CANCELLED:
        return EvaluatorFailure("evaluator_timeout", "the evaluator reported a timeout")
    how = f"signal {ending_signal}" if ending_signal is not None else f"exit code {exit_code}"
    return EvaluatorFailure(
        "evaluator_crash", f"the evaluator failed ({how}): {_describe(code, message, standard_error)}"
    )


def _first_error(standard_output: bytes) -> tuple[str, str]:
    """The evaluator's first structured error as ``(code, message)``; empty strings when there is none."""
    try:
        document = json.loads(standard_output.decode("utf-8"))
    except (ValueError, RecursionError):
        return "", ""
    errors = document.get("errors") if isinstance(document, dict) else None
    if isinstance(errors, list) and errors and isinstance(errors[0], dict):
        return str(errors[0].get("code", "")), str(errors[0].get("message", ""))
    return "", ""


def _describe(code: str, message: str, standard_error: bytes) -> str:
    """A short, value-free description: the code and, for a builtin error, only the builtin's name."""
    if code == _BUILTIN_ERROR:
        described = f"{code}: {message.split(':', 1)[0]}"
    else:
        if not message:
            lines = standard_error.decode("utf-8", "replace").strip().splitlines()
            message = lines[0] if lines else "no output"
        described = f"{code}: {message}" if code else message
    cleaned = _CONTROL_CHARACTERS.sub("?", described)
    return cleaned[:_DESCRIPTION_CAP] + _TRUNCATED_MARK if len(cleaned) > _DESCRIPTION_CAP else cleaned
