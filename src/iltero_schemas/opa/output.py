"""What the evaluator printed, as one answer for each input.

A program asks the evaluator for the answer of one assertion over a group of inputs (cut by
``groups.evaluation_groups``) and gets back, for each input, its position and the assertion's result.
``answers_from_output`` reads what the evaluator printed and gives, for each position, a ``PolicyAnswer`` or an
``EvaluatorFailure``. ``validate_answer`` checks one answer against the output contract of a compiled assertion: exactly
one result with the keys ``subject``, ``status``, ``reason`` and ``observations``, bounded by the limits the language
gives (``compiler.limits``). Nothing is trimmed: an answer outside the contract is a violation, and one that is too
large is an overflow.

How a process is started, and how its time out, running out of memory or crash is noticed, stays with each program;
the failure it finds is an ``EvaluatorFailure`` for every input of the process. The same program or server then turns
each answer or failure into the four values an evaluation records (``models.common.evaluation_fields``).
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal, cast

from iltero_schemas.canonical.common.encoding import CanonicalizationError, canonical_bytes
from iltero_schemas.compiler.limits import (
    OBSERVATIONS_MAX_BYTES,
    OBSERVATIONS_MAX_DEPTH,
    REASON_MAX_BYTES,
    SUBJECT_FIELD_MAX_CHARS,
    nesting_depth,
)
from iltero_schemas.models.common.event_reasons import POLICY_STATUSES

__all__ = [
    "EvaluatorFailure",
    "FailureReason",
    "PolicyAnswer",
    "PolicyStatus",
    "RESULT_KEYS",
    "answers_from_output",
    "validate_answer",
]

FailureReason = Literal[
    "evaluator_crash",
    "policy_evaluation_error",
    "evaluator_timeout",
    "evaluator_memory_limit",
    "output_overflow",
    "output_contract_violation",
]
# The statuses a policy gives (``event.POLICY_STATUSES``).
PolicyStatus = Literal["pass", "fail", "unknown", "not_applicable"]
RESULT_KEYS = frozenset({"subject", "status", "reason", "observations"})
# What the runtime records for a value too long to keep: its shape.
_STRING_SHAPE_KEYS = frozenset({"type", "length"})
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


@dataclass(frozen=True)
class EvaluatorFailure:
    """The evaluator produced nothing usable for an input. ``detail`` says what happened in a sentence a person reads;
    it is never compared."""

    reason: FailureReason
    detail: str | None


@dataclass(frozen=True)
class PolicyAnswer:
    """One answer that passed the output contract: the subject it names (null, or its kind and key), its status, its
    reason and its observations."""

    subject: Mapping[str, object] | None
    status: PolicyStatus
    policy_reason: str
    observations: Mapping[str, Any]


def _clean_strings(value: Any) -> bool:
    """No control character in any string, at any depth."""
    if isinstance(value, str):
        return _CONTROL.search(value) is None
    if isinstance(value, dict):
        return all(_clean_strings(key) and _clean_strings(item) for key, item in value.items())
    if isinstance(value, list):
        return all(_clean_strings(item) for item in value)
    return True


def _identity_field(value: Any) -> bool:
    """A subject field as the runtime records it: null, a short string, or a string's shape."""
    if value is None:
        return True
    if isinstance(value, str):
        return len(value) <= SUBJECT_FIELD_MAX_CHARS and _CONTROL.search(value) is None
    return (
        isinstance(value, dict)
        and set(value) == _STRING_SHAPE_KEYS
        and value["type"] == "string"
        and isinstance(value["length"], int)
        and not isinstance(value["length"], bool)
    )


def _subject(value: Any) -> dict[str, Any] | None | EvaluatorFailure:
    if value is None:
        return None
    violation: FailureReason = "output_contract_violation"
    if not isinstance(value, dict) or set(value) != {"kind", "key"}:
        return EvaluatorFailure(violation, "subject must be null or hold its kind and its key")
    for name in ("kind", "key"):
        if not _identity_field(value[name]):
            return EvaluatorFailure(violation, f"subject {name} must be null, a short string or a string's shape")
    return {"kind": value["kind"], "key": value["key"]}


def validate_answer(value: object) -> PolicyAnswer | EvaluatorFailure:
    """Check the whole value one input's query returned: a list of exactly one result, with no key more or less than
    the four, a status a policy may give (``event.POLICY_STATUSES``), a reason and observations within the limits."""
    if not isinstance(value, list) or len(value) != 1 or not isinstance(value[0], dict):
        return EvaluatorFailure("output_contract_violation", "a policy must return a list of exactly one result object")
    result = value[0]
    if set(result) != RESULT_KEYS:
        return EvaluatorFailure(
            "output_contract_violation", "a result holds exactly its subject, status, reason and observations"
        )
    status = result["status"]
    if not isinstance(status, str) or status not in POLICY_STATUSES:
        return EvaluatorFailure("output_contract_violation", "the status is not one a policy may give")
    given: PolicyStatus = cast(PolicyStatus, status)
    reason = result["reason"]
    if not isinstance(reason, str) or _CONTROL.search(reason):
        return EvaluatorFailure("output_contract_violation", "the reason must be a string with no control character")
    if len(reason.encode("utf-8")) > REASON_MAX_BYTES:
        return EvaluatorFailure("output_overflow", f"the reason is longer than {REASON_MAX_BYTES} bytes")
    observations = result["observations"]
    if not isinstance(observations, dict):
        return EvaluatorFailure("output_contract_violation", "the observations must be an object")
    if nesting_depth(observations) > OBSERVATIONS_MAX_DEPTH:
        return EvaluatorFailure("output_overflow", f"the observations nest deeper than {OBSERVATIONS_MAX_DEPTH}")
    if not _clean_strings(observations):
        return EvaluatorFailure("output_contract_violation", "the observations hold a control character")
    try:
        size = len(canonical_bytes(observations))
    except CanonicalizationError:
        return EvaluatorFailure("output_contract_violation", "the observations have no canonical form")
    if size > OBSERVATIONS_MAX_BYTES:
        return EvaluatorFailure("output_overflow", f"the observations are larger than {OBSERVATIONS_MAX_BYTES} bytes")
    subject = _subject(result["subject"])
    if isinstance(subject, EvaluatorFailure):
        return subject
    return PolicyAnswer(subject, given, reason, observations)


def answers_from_output(stdout: bytes, input_count: int) -> list[PolicyAnswer | EvaluatorFailure]:
    """One answer for each of ``input_count`` input positions, from what the evaluator printed (``stdout``, the bytes of
    its JSON output).

    Output with no result, or one whose value is not a list, is ``evaluator_crash`` for every input; output nested too
    deeply to read is ``output_overflow`` for every input. A position with no answer or with more than one is
    ``output_contract_violation``; every other position is checked by ``validate_answer``.
    """
    try:
        document = json.loads(stdout.decode("utf-8"))
        value = document["result"][0]["expressions"][0]["value"]
    except RecursionError:
        return [EvaluatorFailure("output_overflow", "the answer is nested too deep")] * input_count
    except (ValueError, KeyError, IndexError, TypeError):
        return [EvaluatorFailure("evaluator_crash", "the evaluator printed no result")] * input_count
    if not isinstance(value, list):
        return [EvaluatorFailure("evaluator_crash", "the evaluator printed something other than a list")] * input_count
    by_position: dict[int, list[Any]] = {}
    for item in value:
        if isinstance(item, list) and len(item) == 2 and isinstance(item[0], int) and not isinstance(item[0], bool):
            by_position.setdefault(item[0], []).append(item[1])
    answers: list[PolicyAnswer | EvaluatorFailure] = []
    for position in range(input_count):
        found = by_position.get(position, [])
        if len(found) != 1:
            detail = "the evaluator gave no answer for this input" if not found else "more than one answer"
            answers.append(EvaluatorFailure("output_contract_violation", detail))
        else:
            answers.append(validate_answer(found[0]))
    return answers
