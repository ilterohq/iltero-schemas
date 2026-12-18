"""Whether a re-issued run list holds what the run list it replaces held.

A server re-issues a run list only when the key that signed it is revoked: it signs the same content again with another
key, adding only when it re-issued it and what it replaces (``replaces``). A month is cut once, so a run list is never
built again, and a re-issue keeps the evidence ledger head. It is issued after the run list it replaces. The server's
signer runs ``run_list_reissue_differences`` before it signs a re-issue, and a reader that holds the run list a re-issue
replaces can run it too, or read both with ``chain.run_list_chain_problems``.
"""

from __future__ import annotations

from dataclasses import dataclass

from iltero_schemas.canonical.common.encoding import digest
from iltero_schemas.models.common.fields import nanoseconds_between
from iltero_schemas.models.common.run_list import RunListStatement
from iltero_schemas.run_list.envelope import read_envelope
from iltero_schemas.run_list.payload import read_run_list_statement, run_list_content_digest
from iltero_schemas.run_list.reasons import (
    CONTENT_DIFFERS,
    NOT_ISSUED_AFTER_THE_RUN_LIST_IT_REPLACES,
    REPLACED_DIGEST_DIFFERS,
    REPLACED_KEY_DIFFERS,
)

__all__ = ["RunListReissueDifference", "reissue_differences_between", "run_list_reissue_differences"]


@dataclass(frozen=True)
class RunListReissueDifference:
    """One way a re-issued run list is not a re-issue of the run list it replaces: a code of
    ``reasons.REISSUE_DIFFERENCES``, and a sentence."""

    reason: str
    problem: str


def reissue_differences_between(
    replaced: RunListStatement, replaced_digest: str, replaced_key_id: str, reissued: RunListStatement
) -> list[RunListReissueDifference]:
    """Every way ``reissued`` is not a re-issue of ``replaced``, a run list whose payload has the digest
    ``replaced_digest`` and was signed with the key ``replaced_key_id``, in this order: the digest is not the one
    ``reissued`` replaces; the key is not the one it names; the content differs; and ``reissued`` is not issued after
    ``replaced``. Empty when it is one. Raises ``ValueError`` when ``reissued`` replaces no run list."""
    replaces = reissued.predicate.replaces
    if replaces is None:
        raise ValueError("the run list given as a re-issue names no run list it replaces")
    found: list[RunListReissueDifference] = []
    if replaced_digest != replaces.digest:
        found.append(
            RunListReissueDifference(
                REPLACED_DIGEST_DIFFERS,
                "the run list given is not the one the re-issued run list replaces: its digest differs",
            )
        )
    if replaced_key_id != replaces.key_id:
        found.append(
            RunListReissueDifference(
                REPLACED_KEY_DIFFERS,
                "the run list given was signed with another key than the one the re-issued run list names",
            )
        )
    if run_list_content_digest(replaced) != run_list_content_digest(reissued):
        found.append(
            RunListReissueDifference(
                CONTENT_DIFFERS, "the re-issued run list does not hold what the run list it replaces held"
            )
        )
    if nanoseconds_between(replaced.predicate.issued_at, reissued.predicate.issued_at) <= 0:
        found.append(
            RunListReissueDifference(
                NOT_ISSUED_AFTER_THE_RUN_LIST_IT_REPLACES,
                "the re-issued run list is not issued after the run list it replaces",
            )
        )
    return found


def run_list_reissue_differences(
    replaced_envelope: bytes, reissued: RunListStatement
) -> list[RunListReissueDifference]:
    """Every way ``reissued`` is not a re-issue of the run list in the envelope ``replaced_envelope`` (see
    ``reissue_differences_between``). It checks no signature. Raises ``RunListError`` when ``replaced_envelope`` is not
    a run list's envelope or its payload is not a run list, and ``ValueError`` when ``reissued`` replaces no run
    list."""
    envelope = read_envelope(replaced_envelope)
    replaced = read_run_list_statement(envelope.payload)
    return reissue_differences_between(replaced, digest(envelope.payload), envelope.key_id, reissued)
