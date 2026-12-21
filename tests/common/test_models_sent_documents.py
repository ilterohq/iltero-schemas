"""A document a stage sends with its record is read only if it is exactly its register entry and within its limits."""

from __future__ import annotations

import json
import time
import tracemalloc
from collections.abc import Callable
from functools import partial
from typing import Any, get_args

import pytest

from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.models.common.sent_documents import (
    MAX_JSON_DEPTH,
    RECORD_LIMITS,
    SentDocumentError,
    SentDocumentLimits,
    SentDocumentReason,
    read_given_sent_document,
    read_json_within,
    read_sent_document,
    within_json_shape,
)
from tests.conftest import VECTORS

INVALID: list[dict[str, Any]] = json.loads(
    (VECTORS / "sent_documents_invalid" / "cases.json").read_text(encoding="utf-8")
)
VALID: list[dict[str, Any]] = json.loads((VECTORS / "sent_documents_valid" / "cases.json").read_text(encoding="utf-8"))


def _read(case: dict[str, Any]) -> Any:
    data = case["text"].encode("utf-8")
    return read_sent_document(
        data,
        size_bytes=case.get("size_bytes", len(data)),
        named_digest=case.get("named_digest", digest(data)),
        limits=SentDocumentLimits(**case["limits"]),
    )


@pytest.mark.parametrize("case", INVALID, ids=[case["name"] for case in INVALID])
def test_a_document_that_is_not_its_entry_or_outside_its_limits_is_refused_in_a_fixed_sentence(
    case: dict[str, Any],
) -> None:
    with pytest.raises(SentDocumentError) as refused:
        _read(case)
    assert str(refused.value) == case["message"]
    assert refused.value.reason == case["reason"]


@pytest.mark.parametrize("case", VALID, ids=[case["name"] for case in VALID])
def test_a_document_that_is_its_entry_and_within_its_limits_is_read(case: dict[str, Any]) -> None:
    assert _read(case) == json.loads(case["text"])


def test_the_reasons_a_document_is_refused_are_a_closed_list_each_case_gives_one_of() -> None:
    assert {case["reason"] for case in INVALID} == {
        "over_its_limits",
        "not_the_named_file",
        "not_a_document_of_its_kind",
    }
    assert set(get_args(SentDocumentReason)) == {
        "over_its_limits",
        "not_the_named_file",
        "not_a_document_of_its_kind",
        "holds_a_redacted_value",
        "not_a_file_the_stage_sends",
    }


@pytest.mark.parametrize("data", [b"not json", b'{"a": 1} {"a": 1}'])
def test_a_document_read_but_never_sent_that_is_not_one_json_value_is_not_a_document_of_its_kind(data: bytes) -> None:
    with pytest.raises(SentDocumentError) as refused:
        read_json_within(data, max_bytes=1024, max_values=10)
    assert refused.value.reason == "not_a_document_of_its_kind"


def test_a_document_read_but_never_sent_over_its_limits_is_refused_as_such() -> None:
    for data in (b" " * 11, b"[0,0,0,0]"):
        with pytest.raises(SentDocumentError) as refused:
            read_json_within(data, max_bytes=10, max_values=3)
        assert refused.value.reason == "over_its_limits"


def test_a_document_sent_as_given_that_is_not_strict_json_is_not_a_document_of_its_kind() -> None:
    data = b"not json"
    with pytest.raises(SentDocumentError) as refused:
        read_given_sent_document(
            data, size_bytes=len(data), named_digest=digest(data), limits=SentDocumentLimits(max_bytes=64, max_values=4)
        )
    assert refused.value.reason == "not_a_document_of_its_kind"


def test_the_depth_limit_is_the_contracts() -> None:
    deepest = next(case for case in VALID if case["name"] == "document_nested_to_the_depth_limit")
    assert deepest["text"].count("[") == MAX_JSON_DEPTH


def test_a_record_sent_as_its_canonical_bytes_is_read_within_the_record_limits() -> None:
    record = json.loads((VECTORS / "records" / "iac" / "local_run_scanned_project.json").read_text(encoding="utf-8"))
    data = canonical_bytes(record)
    assert read_sent_document(data, size_bytes=len(data), named_digest=digest(data), limits=RECORD_LIMITS) == record
    pretty = json.dumps(record, indent=2).encode("utf-8")
    with pytest.raises(SentDocumentError, match="is not kept as canonical JSON"):
        read_sent_document(pretty, size_bytes=len(pretty), named_digest=digest(pretty), limits=RECORD_LIMITS)


def test_a_string_that_never_closes_is_refused_in_time_linear_in_its_length() -> None:
    data = b'"' + b'\\"' * 2_000_000
    started = time.perf_counter()
    with pytest.raises(SentDocumentError, match="a string that never closes, so it is not JSON") as refused:
        read_sent_document(
            data,
            size_bytes=len(data),
            named_digest=digest(data),
            limits=SentDocumentLimits(max_bytes=len(data), max_values=10),
        )
    assert refused.value.reason == "not_a_document_of_its_kind"
    # A scan that started a match at every quote would take hours on this input.
    assert time.perf_counter() - started < 5


def test_a_string_that_never_closes_is_not_json_for_every_reader_and_told_apart_from_a_document_over_its_limits() -> (
    None
):
    data = b'{"a": "never closed'
    limits = SentDocumentLimits(max_bytes=1024, max_values=10)
    readers: list[Callable[[], object]] = [
        partial(read_sent_document, data, size_bytes=len(data), named_digest=digest(data), limits=limits),
        partial(read_given_sent_document, data, size_bytes=len(data), named_digest=digest(data), limits=limits),
        partial(read_json_within, data, max_bytes=1024, max_values=10),
    ]
    for read in readers:
        with pytest.raises(SentDocumentError, match="never closes") as refused:
            read()
        assert refused.value.reason == "not_a_document_of_its_kind"
    crowded = b"[" + b",".join([b"0"] * 10) + b"]"
    with pytest.raises(SentDocumentError, match="holds more values") as over:
        read_json_within(crowded, max_bytes=1024, max_values=10)
    assert over.value.reason == "over_its_limits"


def test_the_shape_check_reads_a_string_of_escapes_in_memory_that_does_not_grow_with_it() -> None:
    # Canonical JSON writes a quote inside a string as an escape, so a long string of them is a valid document. The
    # check made before parsing keeps no state for each escape: it takes about one copy of the bytes outside strings.
    data = b'"' + b'\\"' * 2_000_000 + b'"'
    tracemalloc.start()
    try:
        assert within_json_shape(data, max_values=10)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < len(data) // 10


GIVEN_LIMITS = SentDocumentLimits(max_bytes=64, max_values=8)


def test_a_document_sent_as_the_pipeline_gave_it_is_read_without_its_canonical_form() -> None:
    data = b'{ "schemaVersion": 2,\n  "layers": [] }'
    assert read_given_sent_document(data, size_bytes=len(data), named_digest=digest(data), limits=GIVEN_LIMITS) == {
        "schemaVersion": 2,
        "layers": [],
    }
    with pytest.raises(SentDocumentError, match="not kept as canonical JSON"):
        read_sent_document(data, size_bytes=len(data), named_digest=digest(data), limits=GIVEN_LIMITS)


@pytest.mark.parametrize(
    ("data", "named", "message"),
    [
        (b"[" + b" " * 64 + b"]", None, "the document is larger than documents of its kind may be"),
        (b"[]", "sha256:" + "0" * 64, "the document is not the file its register entry names"),
        (b"[1,2,3,4,5,6,7,8]", None, "the document nests deeper or holds more values than documents of its kind may"),
        (b"[1] [2]", None, "the document is not strict JSON"),
    ],
    ids=["over the byte limit", "another file", "over the value limit", "two documents"],
)
def test_a_document_sent_as_the_pipeline_gave_it_is_refused_like_any_other_in_a_fixed_sentence(
    data: bytes, named: str | None, message: str
) -> None:
    with pytest.raises(SentDocumentError) as refused:
        read_given_sent_document(data, size_bytes=len(data), named_digest=named or digest(data), limits=GIVEN_LIMITS)
    assert str(refused.value) == message


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"[" + b" " * 300 + b"]", "the document is larger than documents of its kind may be"),
        (b"[1,2,3,4,5,6,7,8]", "the document nests deeper or holds more values than documents of its kind may"),
        (b"{} {}", "the document is not strict JSON with one value and nothing after it"),
        (b"[" * (MAX_JSON_DEPTH + 1) + b"]" * (MAX_JSON_DEPTH + 1), "nests deeper"),
    ],
    ids=["over the byte limit", "over the value limit", "two documents", "nested too deep"],
)
def test_a_file_a_stage_reads_but_never_sends_is_refused_outside_its_limits_before_it_is_parsed(
    data: bytes, message: str
) -> None:
    with pytest.raises(SentDocumentError, match=message):
        read_json_within(data, max_bytes=GIVEN_LIMITS.max_bytes * 4, max_values=GIVEN_LIMITS.max_values)


def test_zero_bytes_are_not_json() -> None:
    with pytest.raises(SentDocumentError, match="not strict JSON with one value and nothing after it"):
        read_json_within(b"", max_bytes=GIVEN_LIMITS.max_bytes, max_values=GIVEN_LIMITS.max_values)


def test_whitespace_only_is_not_json() -> None:
    with pytest.raises(SentDocumentError, match="not strict JSON with one value and nothing after it"):
        read_json_within(b" \n\t ", max_bytes=GIVEN_LIMITS.max_bytes, max_values=GIVEN_LIMITS.max_values)
