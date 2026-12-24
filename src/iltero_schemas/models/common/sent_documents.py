"""Reading a document a stage sends the server with its record, strictly and within its limits.

A document a stage sends beside its record (``Activity.named_documents``) is one entry of the record's evidence
register, kept as canonical JSON (RFC 8785). A reader takes the bytes it receives, the entry they claim to be and the
limits of that kind of document, and reads them only if they are exactly that entry: no larger than the limit, the size
and digest the entry names, nested and counted within the limits before anything is parsed, strict JSON, and their own
canonical form. Every refusal is a fixed sentence that never repeats the input, so a reader can show it safely. The
record a stage sends is read the same way, as its canonical bytes, within ``RECORD_LIMITS``.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal, NamedTuple

from pydantic import ValidationError

from iltero_schemas.canonical.common.encoding import canonical_bytes, digest
from iltero_schemas.models.common.strict_json import strict_json

if TYPE_CHECKING:
    from iltero_schemas.models.common.document_names import DocumentName
    from iltero_schemas.models.common.record_files import EvidenceRef

__all__ = [
    "DEFAULT_REFUSAL_REASON",
    "MAX_JSON_DEPTH",
    "ModelProblem",
    "RECORD_LIMITS",
    "SentDocumentError",
    "SentDocumentLimits",
    "SentDocumentReason",
    "first_model_problem",
    "kind_of_sent_document",
    "read_given_sent_document",
    "read_json_within",
    "read_sent_document",
    "within_json_shape",
]

# How deeply a document may nest its arrays and objects: far deeper than any document the contract defines, and far
# shallower than the depth at which a reader's recursion could fail.
MAX_JSON_DEPTH = 64
# A JSON string from its opening quote, matched only where a quote opens one (``_outside_strings``), possessively so
# matching keeps no state per escape, and a bracket.
_STRING = re.compile(rb'"[^"\\]*+(?:\\.[^"\\]*+)*+"', re.DOTALL)
_BRACKETS = re.compile(rb"[\[\]{}]")


@dataclass(frozen=True)
class SentDocumentLimits:
    """The limits of one kind of document a stage sends: its bytes, and the JSON values it may hold, as the reader
    counts them. Reading costs memory by the value, not by the byte: measured, from about 40 bytes a value for nested
    lists to about 220 for an object of distinct keys, against about 20 to 26 bytes a value in the files a stage
    keeps."""

    max_bytes: int
    max_values: int


# The limits of a record a stage sends. Records hold about 24 to 29 bytes a value, so a record of 5 MiB holds about
# 220,000 values; the value limit leaves room above that.
RECORD_LIMITS = SentDocumentLimits(max_bytes=5 * 1024 * 1024, max_values=300_000)


# Why a received document was refused, in a closed vocabulary a server can act on without reading the sentence. A
# document is ``over_its_limits`` when it is larger than its limits, nests or counts past them, lists more items than
# its kind may, holds a manifest longer than a kept Grype report may embed, or holds a free-form object nested deeper
# or larger than the document allows. A text that is too long is not a limit of the document: it is not a document of
# its kind. The other reasons: it is not the file its register entry names (``not_the_named_file``); it is not a
# document of its kind, such as bytes that are not JSON or a report that does not read
# (``not_a_document_of_its_kind``); it holds a value or a key the record's redaction policy would hide
# (``holds_a_redacted_value``); or the stage does not send it (``not_a_file_the_stage_sends``).
SentDocumentReason = Literal[
    "over_its_limits",
    "not_the_named_file",
    "not_a_document_of_its_kind",
    "holds_a_redacted_value",
    "not_a_file_the_stage_sends",
]


# The reason a reader's own error gives unless it says another: what it reads is not a document of its kind.
DEFAULT_REFUSAL_REASON: SentDocumentReason = "not_a_document_of_its_kind"


class SentDocumentError(ValueError):
    """A received document is not the register entry it claims to be, or lies outside its limits. Its message is a fixed
    sentence that never repeats the document; ``reason`` says why in a closed vocabulary and is always given. The
    errors of the readers of a kind of document are of this type, so a server catches one."""

    def __init__(self, message: str, reason: SentDocumentReason) -> None:
        super().__init__(message)
        self.reason = reason


class ModelProblem(NamedTuple):
    """The first problem a model found in a document, as a refusal may tell it without repeating the document."""

    where: str
    """The fields the model itself defines, from the document down to the problem, joined by dots; empty for the
    document itself. For a field the model does not define, the place of the object that holds it, never its name."""
    type: str
    """The kind of problem, in pydantic's words (``missing``, ``too_long``, ``extra_forbidden``)."""
    message: str
    """The problem's own sentence, when a check of ours raised it; pydantic's for the rest."""
    error: BaseException | None
    """The error a check of ours raised, if one did, else None."""


def first_model_problem(error: ValidationError) -> ModelProblem:
    """The first problem in ``error``. A field the document holds and the model does not define is named by nothing but
    the place of the object that holds it: a refusal never repeats a name from the file."""
    first = error.errors(include_input=False)[0]
    parts = [str(part) for part in first["loc"]]
    if first["type"] == "extra_forbidden":
        parts = parts[:-1]
    return ModelProblem(
        ".".join(parts),
        first["type"],
        str(first["msg"]).removeprefix("Value error, "),
        first.get("ctx", {}).get("error"),
    )


def kind_of_sent_document(sent: Sequence[tuple[DocumentName, EvidenceRef]], entry: EvidenceRef) -> DocumentName:
    """The kind of document ``entry`` is among ``sent``, the documents a stage sends with its record, each by its kind.
    Raises ``SentDocumentError``, with the reason ``not_a_file_the_stage_sends``, for an entry the stage does not
    send."""
    for kind, sent_entry in sent:
        if sent_entry == entry:
            return kind
    raise SentDocumentError("the document is not one the stage sends with its record", "not_a_file_the_stage_sends")


def _outside_strings(data: bytes) -> bytes | None:
    """The bytes of ``data`` outside its JSON strings, found from each opening quote in turn so each byte is read once;
    None when a string never closes, which is no JSON."""
    parts: list[bytes] = []
    start = 0
    quote = data.find(b'"')
    while quote != -1:
        string = _STRING.match(data, quote)
        if string is None:
            return None
        parts.append(data[start:quote])
        start = string.end()
        quote = data.find(b'"', start)
    parts.append(data[start:])
    return b"".join(parts)


def _within_shape(outside: bytes, max_values: int) -> bool:
    """Whether the bytes outside the strings of a JSON document count at most ``max_values`` values and nest at most
    ``MAX_JSON_DEPTH`` deep."""
    if 1 + outside.count(b"[") + outside.count(b"{") + outside.count(b",") > max_values:
        return False
    depth = 0
    for bracket in _BRACKETS.finditer(outside):
        depth += 1 if bracket.group() in (b"[", b"{") else -1
        if depth > MAX_JSON_DEPTH:
            return False
    return True


def within_json_shape(data: bytes, max_values: int) -> bool:
    """Whether the JSON in ``data`` nests at most ``MAX_JSON_DEPTH`` deep and counts at most ``max_values`` values, read
    from its bytes in time linear in their length, before any of it is parsed. Outside strings, the count is one, plus
    one for each opening bracket and each comma: at least the number of values, and exactly what every reader counts,
    so all decide alike. A string that never closes fails the check."""
    outside = _outside_strings(data)
    return outside is not None and _within_shape(outside, max_values)


def _check_shape(data: bytes, max_values: int) -> None:
    """Refuse ``data`` before it is parsed unless it nests and counts within the limits; a string that never closes is
    no JSON, which is told apart from a document over its limits."""
    outside = _outside_strings(data)
    if outside is None:
        raise SentDocumentError(
            "the document holds a string that never closes, so it is not JSON", "not_a_document_of_its_kind"
        )
    if not _within_shape(outside, max_values):
        raise SentDocumentError(
            "the document nests deeper or holds more values than documents of its kind may", "over_its_limits"
        )


def _check_entry(data: bytes, size_bytes: int, named_digest: str, limits: SentDocumentLimits) -> None:
    """Refuse ``data`` unless it is within the byte limit, is exactly the register entry it claims to be, and nests
    and counts within ``limits``."""
    if len(data) > limits.max_bytes:
        raise SentDocumentError("the document is larger than documents of its kind may be", "over_its_limits")
    if len(data) != size_bytes or digest(data) != named_digest:
        raise SentDocumentError("the document is not the file its register entry names", "not_the_named_file")
    _check_shape(data, limits.max_values)


def read_sent_document(data: bytes, *, size_bytes: int, named_digest: str, limits: SentDocumentLimits) -> Any:
    """The document in ``data``, sent as the register entry of ``size_bytes`` and ``named_digest``, read only if it is
    exactly that entry and within ``limits``. Raises ``SentDocumentError`` otherwise."""
    _check_entry(data, size_bytes, named_digest, limits)
    try:
        document = strict_json(data, "the document")
        canonical = canonical_bytes(document) == data
    except ValueError:
        raise SentDocumentError(
            "the document is not strict JSON with a canonical form", "not_a_document_of_its_kind"
        ) from None
    if not canonical:
        raise SentDocumentError("the document is not kept as canonical JSON (RFC 8785)", "not_a_document_of_its_kind")
    return document


def read_given_sent_document(data: bytes, *, size_bytes: int, named_digest: str, limits: SentDocumentLimits) -> Any:
    """The document in ``data``, a file a stage sends byte for byte as the pipeline gave it, such as an image manifest,
    whose digest is the image's own and so cannot be its canonical form's: read like ``read_sent_document``, but kept
    as given rather than as canonical JSON. Raises ``SentDocumentError`` otherwise."""
    _check_entry(data, size_bytes, named_digest, limits)
    try:
        return strict_json(data, "the document")
    except ValueError:
        raise SentDocumentError("the document is not strict JSON", "not_a_document_of_its_kind") from None


def read_json_within(data: bytes, *, max_bytes: int, max_values: int) -> Any:
    """The JSON document in ``data``, a file a stage reads but never sends, such as a scanner's own report, read only
    if it is at most ``max_bytes``, nests and counts within ``MAX_JSON_DEPTH`` and ``max_values`` before anything is
    parsed, and is strict JSON with nothing after its one value. Raises ``SentDocumentError`` otherwise."""
    if len(data) > max_bytes:
        raise SentDocumentError("the document is larger than documents of its kind may be", "over_its_limits")
    _check_shape(data, max_values)
    try:
        return strict_json(data, "the document")
    except ValueError:
        raise SentDocumentError(
            "the document is not strict JSON with one value and nothing after it", "not_a_document_of_its_kind"
        ) from None
