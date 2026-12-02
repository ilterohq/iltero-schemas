"""Whether a re-issued run statement holds what the statement it replaces held.

A server re-issues a run statement when the key that signed it is revoked: it signs the same subjects and the same
predicate again with another key, adding only what the statement replaces (``replaces``) and when it re-issued it
(``reissued_at``). The server's signer runs ``reissue_differences`` before it signs a re-issue. A reader that holds the
statement a re-issue replaces can run it too; a verification report does not. Verifying the re-issue itself is
``verify.verify_run_statement``.
"""

from __future__ import annotations

from dataclasses import dataclass

from iltero_schemas.canonical.common.encoding import digest
from iltero_schemas.models.common.fields import nanoseconds_between
from iltero_schemas.models.common.run_statement import RunClosePredicate, RunStatement
from iltero_schemas.statement.envelope import read_envelope
from iltero_schemas.statement.reasons import (
    PREDICATE_DIFFERS,
    REISSUED_BEFORE_THE_STATEMENT_IT_REPLACES,
    REPLACED_DIGEST_DIFFERS,
    REPLACED_KEY_DIFFERS,
    SUBJECTS_DIFFER,
)
from iltero_schemas.statement.verify import read_run_statement

# The fields a re-issue sets, which differ from the statement it replaces when that statement is itself a re-issue.
REISSUE_FIELDS = frozenset({"replaces", "reissued_at"})


@dataclass(frozen=True)
class ReissueDifference:
    """One way a re-issued statement is not the statement it replaces re-issued: a code of
    ``reasons.REISSUE_DIFFERENCES``, and a sentence."""

    reason: str
    problem: str


def reissue_differences(replaced_envelope: bytes, reissued: RunStatement) -> list[ReissueDifference]:
    """Every way ``reissued`` is not the statement in the envelope ``replaced_envelope`` re-issued, in this order: the
    digest of the envelope's payload is not the one ``reissued`` replaces; the envelope's key is not the one it names;
    the replaced statement is itself a re-issue, made later than ``reissued``; the subjects differ; and each field of
    the predicate but ``replaces`` and ``reissued_at`` that differs, in the predicate's order. Empty when it is.

    It checks no signature. Raises ``RunStatementError`` when ``replaced_envelope`` is not a run statement's envelope
    or its payload is not a run statement, and ``ValueError`` when ``reissued`` replaces no statement.
    """
    replaces, reissued_at = reissued.predicate.replaces, reissued.predicate.reissued_at
    if replaces is None or reissued_at is None:
        raise ValueError("the run statement given as a re-issue names no statement it replaces")
    envelope = read_envelope(replaced_envelope)
    replaced = read_run_statement(envelope.payload)
    found: list[ReissueDifference] = []
    if digest(envelope.payload) != replaces.digest:
        found.append(
            ReissueDifference(
                REPLACED_DIGEST_DIFFERS,
                "the run statement given is not the one the re-issued run statement replaces: its digest differs",
            )
        )
    if envelope.key_id != replaces.key_id:
        found.append(
            ReissueDifference(
                REPLACED_KEY_DIFFERS,
                "the run statement given was signed with another key than the one the re-issued run statement names",
            )
        )
    earlier = replaced.predicate.reissued_at
    if earlier is not None and nanoseconds_between(earlier, reissued_at) < 0:
        found.append(
            ReissueDifference(
                REISSUED_BEFORE_THE_STATEMENT_IT_REPLACES,
                "the re-issued run statement says it was issued before the statement it replaces",
            )
        )
    if replaced.subject != reissued.subject:
        found.append(
            ReissueDifference(
                SUBJECTS_DIFFER, "the re-issued run statement names other subjects than the one it replaces"
            )
        )
    found += [
        ReissueDifference(
            PREDICATE_DIFFERS,
            f"the re-issued run statement's predicate field {field} differs from the statement it replaces",
        )
        for field in RunClosePredicate.model_fields
        if field not in REISSUE_FIELDS and getattr(replaced.predicate, field) != getattr(reissued.predicate, field)
    ]
    return found
