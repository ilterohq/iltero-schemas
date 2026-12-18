"""Reading one evaluation input a stage kept, before any check of what it is about.

An evaluation input is the AssuranceContext the policy evaluator read for one evaluation. A stage keeps each input it
evaluated as canonical JSON, named by its digest. ``read_kept_input`` reads one only when it is at most
``MAX_INPUT_BYTES``, is the file its digest names, nests no deeper than ``MAX_JSON_DEPTH`` before anything is parsed,
is canonical JSON, and is an evaluation input; otherwise it gives the problem, in that order.
"""

from __future__ import annotations

from typing import Any

from pydantic import ValidationError

from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.canonical.common.encoding import CanonicalizationError
from iltero_schemas.models.common.context import MAX_INPUT_BYTES, AssuranceContext
from iltero_schemas.models.common.sent_documents import within_json_shape
from iltero_schemas.models.common.strict_json import strict_json

__all__ = [
    "INPUT_NOT_CANONICAL",
    "INPUT_NOT_GIVEN",
    "INPUT_TOO_LARGE",
    "NOT_AN_INPUT",
    "read_kept_input",
    "read_kept_input_document",
]

INPUT_NOT_GIVEN = "names an evaluation input the stage did not keep, or one whose bytes have another digest"
INPUT_TOO_LARGE = f"names an evaluation input larger than an input may be ({MAX_INPUT_BYTES} bytes)"
INPUT_NOT_CANONICAL = "names an evaluation input not kept as canonical JSON"
NOT_AN_INPUT = "names a kept file that is not an evaluation input"


def read_kept_input_document(data: bytes | None, named: str) -> tuple[AssuranceContext, dict[str, Any]] | str:
    """The kept input ``data``, which its evaluation names by the digest ``named``, as the evaluation input it is and
    the canonical JSON document it was read from, or the problem with it (None for an input not kept)."""
    if data is not None and len(data) > MAX_INPUT_BYTES:
        return INPUT_TOO_LARGE
    if data is None or digest(data) != named:
        return INPUT_NOT_GIVEN
    # Each byte is at most one value, so the byte limit bounds the values too; only the nesting is checked here.
    if not within_json_shape(data, MAX_INPUT_BYTES):
        return NOT_AN_INPUT
    try:
        document = strict_json(data, "an evaluation input")
        canonical = canonical_bytes(document)
    except (ValueError, CanonicalizationError):
        return INPUT_NOT_CANONICAL
    if canonical != data:
        return INPUT_NOT_CANONICAL
    try:
        return AssuranceContext.model_validate(document), document
    except ValidationError:
        return NOT_AN_INPUT


def read_kept_input(data: bytes | None, named: str) -> AssuranceContext | str:
    """The kept input ``data``, which its evaluation names by the digest ``named``, or the problem with it (None for
    an input not kept)."""
    read = read_kept_input_document(data, named)
    return read if isinstance(read, str) else read[0]
