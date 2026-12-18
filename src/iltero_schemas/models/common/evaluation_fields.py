"""The four values an evaluation records from the evaluator's answer to one input.

A program that runs the evaluator and a server that decides a result again both turn the answer (or the failure of its
process) into these values with ``evaluation_fields``, so the same output gives the same record: the status, the reason
for it, the policy's own reason and its observations. The runner's own words about a status (``status_detail``) are not
among them and are never compared.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Final

from iltero_schemas.models.common.event_reasons import REASONS_OF_ONE_CHECK, STATUS_REASONS
from iltero_schemas.models.iac.scanner_evaluator import SCANNER_ONLY_REASONS
from iltero_schemas.opa.output import EvaluatorFailure, PolicyAnswer

__all__ = [
    "CONTRACT_VIOLATION",
    "EvaluationFields",
    "REASONS_A_POLICY_MAY_NOT_GIVE",
    "WHEN_EXCLUDED",
    "evaluation_fields",
]

# Why a status is not applicable: the assertion's own ``when`` condition excluded the subject.
WHEN_EXCLUDED: Final = "when_guard_excluded"
CONTRACT_VIOLATION: Final = "output_contract_violation"
# The unknown reasons a policy may not give: those only a scanner's results give, and those only one check gives. The
# writer of a record sets each of those from what the record says, such as that no re-plan was compared.
REASONS_A_POLICY_MAY_NOT_GIVE: Final = SCANNER_ONLY_REASONS | frozenset(REASONS_OF_ONE_CHECK)


@dataclass(frozen=True)
class EvaluationFields:
    """The status of an evaluation, the reason for it, and what the policy said (null when no policy answered)."""

    status: str
    status_reason: str | None
    policy_reason: str | None
    observations: Mapping[str, Any] | None


def _from_the_program(status: str, status_reason: str) -> EvaluationFields:
    """A status the program sets from what it saw, never the policy: it carries no words of the policy."""
    return EvaluationFields(status, status_reason, None, None)


def _unknown_reason(answer: PolicyAnswer) -> str | None:
    unknown = answer.observations.get("unknown")
    reason = unknown.get("reason") if isinstance(unknown, dict) else None
    return reason if isinstance(reason, str) else None


def evaluation_fields(
    outcome: PolicyAnswer | EvaluatorFailure, subject_kind: str | None, subject_key: str | None
) -> EvaluationFields:
    """The four values of the evaluation of the subject of ``subject_kind`` and ``subject_key``, given what the
    evaluator answered for it.

    A failure gives ``error`` with its reason. An answer that names no subject, or another subject than the one asked
    about, gives ``error`` with ``output_contract_violation``. An ``unknown`` answer gives the reason in its
    observations (``observations.unknown.reason``), which must be one a policy may give, or it is a contract violation.
    ``not_applicable`` gives ``when_guard_excluded``; ``pass`` and ``fail`` give no reason of the program's.
    """
    if isinstance(outcome, EvaluatorFailure):
        return _from_the_program("error", outcome.reason)
    subject = outcome.subject
    if subject is None or subject.get("kind") != subject_kind or subject.get("key") != subject_key:
        return _from_the_program("error", CONTRACT_VIOLATION)
    reason: str | None = None
    if outcome.status == "unknown":
        reason = _unknown_reason(outcome)
        if reason is None or reason not in STATUS_REASONS["unknown"] - REASONS_A_POLICY_MAY_NOT_GIVE:
            return _from_the_program("error", CONTRACT_VIOLATION)
    elif outcome.status == "not_applicable":
        reason = WHEN_EXCLUDED
    return EvaluationFields(outcome.status, reason, outcome.policy_reason, outcome.observations)
