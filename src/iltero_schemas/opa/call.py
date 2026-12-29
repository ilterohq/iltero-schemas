"""How a program calls the evaluator for one group of inputs, and how it names a call that went wrong.

Every program that runs a compiled assertion (the CLI, and the server when it decides a record's results again) asks the
evaluator the same query, with the same command arguments and the same input bytes, and names a failed process by the
same rules, so a result differs only when the record does. Every function here is pure: it never starts a process, reads
the environment or touches a file. Which binary, which files and which directory a program uses are its own; they are
passed in.

``process_failure`` takes what a finished process left (its exit code, the signal that ended it, what it printed, and
whether it timed out or printed past its cap) and gives the ``EvaluatorFailure`` that applies to every input of the
group that was running, or None when the process finished well and its output is read with ``answers_from_output``.
A group that one input made fail is then run again, one process for each input
(``groups.needs_a_process_for_each_input``).
"""

from __future__ import annotations

import json
import math
import re
from collections.abc import Mapping, Sequence
from types import MappingProxyType
from typing import Final

from iltero_schemas.compiler import ENTRYPOINT_RULE, package_of
from iltero_schemas.models.common.assertion import assert_assertion_id
from iltero_schemas.models.common.event_reasons import DETAIL_MAX_LENGTH, MAX_TIMEOUT_SECONDS
from iltero_schemas.opa.capabilities import CAPABILITIES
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
# The evaluator's structured code for its own timeout.
_CANCELLED: Final = "eval_cancel_error"
_BUILTIN_ERROR: Final = "eval_builtin_error"
# The structured codes that come from the policy and its input alone, so the same evaluation gives the same error on
# every machine, each with the words that describe it. Any other code stays a crash: it can come from the files or the
# machine of the program that ran it.
_POLICY_ERRORS: Final[Mapping[str, str]] = MappingProxyType(
    {
        _BUILTIN_ERROR: "a builtin function failed",
        "eval_conflict_error": "a rule or an object key has two values",
        "eval_type_error": "an operation was given a value of a type it does not take",
    }
)
# The builtin functions a policy may call: the only names a failed one is described by.
_BUILTIN_NAMES: Final = frozenset(builtin["name"] for builtin in json.loads(CAPABILITIES)["builtins"])
# How the codes of an error in the policy's own text start, and how the evaluator's runtime starts the line that says
# what stopped it.
_MODULE_ERROR_PREFIX: Final = "rego_"
_RUNTIME_ERROR_PREFIX: Final = "fatal error:"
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


def group_input_bytes(inputs: Sequence[bytes]) -> bytes:
    """The bytes the evaluator reads for one group of inputs: a JSON document whose ``contexts`` are the inputs in
    order. Each input is given as its canonical JSON (``canonical_bytes``), the bytes its digest names, and is written
    as it is: so the evaluator reads the same text whichever program runs it. The document is a few bytes larger than
    the inputs, whose sizes ``groups.evaluation_groups`` counts.

    The bytes are not checked here. Give only bytes ``kept_input_reader.read_kept_input_document`` accepted, or that
    ``canonical_bytes`` has just written: any others could add an input or replace one, and an answer would then be read
    as another input's."""
    return b'{"contexts":[' + b",".join(inputs) + b"]}"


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
    (``memory_limit_applied``); otherwise no limit could have stopped the process, so it is a crash. An error the
    policy gives over its input (``policy_evaluation_error``) is told apart from a crash by the evaluator's structured
    code, and only when no signal ended the process.

    One input can cause such an error, or too much output, for its whole group:
    ``groups.needs_a_process_for_each_input`` says when the group is run again, one process for each input."""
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
    described = _describe(code, message, standard_error)
    if code in _POLICY_ERRORS and ending_signal is None:
        return EvaluatorFailure(
            "policy_evaluation_error", f"the policy stopped with an error on its input: {described}"
        )
    how = f"signal {ending_signal}" if ending_signal is not None else f"exit code {exit_code}"
    return EvaluatorFailure("evaluator_crash", f"the evaluator failed ({how}): {described}")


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
    """A short description of what the evaluator printed that never holds a value of its input. A message is kept only
    for an error in the policy's own text (a code that starts with ``rego_``); any other can quote the input. An error
    of the policy over its input is described by fixed words, or by the name of the builtin function that failed."""
    if code in _POLICY_ERRORS:
        name = message.split(":", 1)[0]
        named = code == _BUILTIN_ERROR and name in _BUILTIN_NAMES
        described = f"{code}: {name if named else _POLICY_ERRORS[code]}"
    elif code:
        described = f"{code}: {message}" if code.startswith(_MODULE_ERROR_PREFIX) else code
    else:
        first_line = standard_error.decode("utf-8", "replace").strip().partition("\n")[0]
        described = first_line if first_line.startswith(_RUNTIME_ERROR_PREFIX) else "no error code"
    cleaned = _CONTROL_CHARACTERS.sub("?", described)
    return cleaned[:_DESCRIPTION_CAP] + _TRUNCATED_MARK if len(cleaned) > _DESCRIPTION_CAP else cleaned
