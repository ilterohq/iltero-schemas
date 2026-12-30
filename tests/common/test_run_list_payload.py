"""A run list's payload is its exact canonical JSON, and its content digest ignores how often and when it was issued."""

from __future__ import annotations

import json

import pytest

from iltero_schemas.canonical import canonical_bytes, digest_of
from iltero_schemas.run_list import (
    RunListError,
    read_run_list_statement,
    run_list_content_digest,
    statement_payload,
)
from iltero_schemas.run_list.reasons import PAYLOAD_NOT_A_RUN_LIST, PAYLOAD_NOT_CANONICAL
from tests.run_lists import changed, document, predicate, statement


def test_the_payload_of_a_run_list_is_read_back() -> None:
    value = statement(document("2026-10"))
    assert read_run_list_statement(statement_payload(value)) == value


def test_a_payload_that_is_not_canonical_is_refused() -> None:
    payload = json.dumps(document("2026-10"), indent=2).encode()
    with pytest.raises(RunListError) as refused:
        read_run_list_statement(payload)
    assert refused.value.reason == PAYLOAD_NOT_CANONICAL


def test_a_payload_that_is_not_a_run_list_is_refused() -> None:
    for payload in (canonical_bytes({"a": 1}), b"not json", b"\xff"):
        with pytest.raises(RunListError) as refused:
            read_run_list_statement(payload)
        assert refused.value.reason == PAYLOAD_NOT_A_RUN_LIST


def test_content_digest_ignores_issue_and_replacement() -> None:
    first = statement(document("2026-10"))
    replaces = {"digest": "sha256:" + "0" * 64, "key_id": "dev-server-signing-key", "reason": "signing_key_revoked"}
    again = statement(changed("2026-10", predicate(issued_at="2027-01-12T00:00:00Z", replaces=replaces)))
    assert run_list_content_digest(first) == run_list_content_digest(again)
    assert statement_payload(first) != statement_payload(again)


def test_content_digest_changes_with_the_content() -> None:
    first = statement(document("2026-10"))
    other = statement(changed("2026-10", predicate(ledger_head={"sequence": 3001, "keyed_hash": "a" * 64})))
    assert run_list_content_digest(first) != run_list_content_digest(other)


def test_content_digest_is_the_digest_of_the_document_without_the_issue_fields() -> None:
    value = document("2026-10")
    del value["predicate"]["issued_at"], value["predicate"]["replaces"]
    assert run_list_content_digest(statement(document("2026-10"))) == digest_of(value)
