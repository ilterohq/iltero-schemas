"""Reading the payload a server signs for a month's run list, and the digest of what it states.

The server builds a run list with the public model (``RunListStatement``), writes its payload with
``statement_payload``, checks its size with ``envelope.check_payload_size`` and signs ``dsse_signing_input`` of it; it
never signs a payload it was handed. A reader reads a payload with ``read_run_list_statement``, which accepts only the
exact canonical JSON (RFC 8785) of a run list, so no two readers read different content.

``run_list_content_digest`` is the digest of what a run list states, whoever re-issued it and however often: a run list
and every re-issue of it have the same one, so a month's run list is named by it.
"""

from __future__ import annotations

from pydantic import ValidationError

from iltero_schemas.canonical.common.encoding import canonical_bytes, digest_of
from iltero_schemas.models.common.run_list import RunListStatement
from iltero_schemas.models.common.strict_json import strict_json
from iltero_schemas.run_list.reasons import PAYLOAD_NOT_A_RUN_LIST, PAYLOAD_NOT_CANONICAL, RunListError

__all__ = ["ISSUE_FIELDS", "read_run_list_statement", "run_list_content_digest", "statement_payload"]

# The fields of the predicate a re-issue sets, left out of the content digest.
ISSUE_FIELDS = ("issued_at", "replaces")


def statement_payload(statement: RunListStatement) -> bytes:
    """The payload of ``statement``: the canonical JSON (RFC 8785) of its JSON form."""
    return canonical_bytes(statement.model_dump(mode="json", by_alias=True))


def run_list_content_digest(statement: RunListStatement) -> str:
    """The digest of what ``statement`` states: ``digest_of`` its JSON form without the predicate's ``issued_at`` and
    ``replaces``."""
    document = statement.model_dump(mode="json", by_alias=True)
    for field in ISSUE_FIELDS:
        del document["predicate"][field]
    return digest_of(document)


def read_run_list_statement(payload: bytes) -> RunListStatement:
    """The run list ``payload`` holds, which must be exactly its canonical JSON; raises ``RunListError`` otherwise. It
    verifies nothing: a run list is relied on only after its signature verified."""
    try:
        statement = RunListStatement.model_validate(strict_json(payload, "a run list's payload"))
        canonical = statement_payload(statement)
    except (ValueError, ValidationError, UnicodeError, RecursionError):
        # Whatever fails while reading the payload, such as a lone surrogate with no canonical form, refuses it.
        raise RunListError(
            PAYLOAD_NOT_A_RUN_LIST, "the envelope's payload is not a run list this contract reads"
        ) from None
    if canonical != payload:
        raise RunListError(
            PAYLOAD_NOT_CANONICAL, "the envelope's payload is not the canonical JSON (RFC 8785) of its run list"
        )
    return statement
