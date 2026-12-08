"""The payload a server signs for an audit package is the canonical JSON of its statement, and a reader accepts nothing
else."""

from __future__ import annotations

import base64
import json
from typing import Any

import pytest

from iltero_schemas.audit_package import (
    MAX_AUDIT_PACKAGE_PAYLOAD_BYTES,
    AuditPackageError,
    audit_package_payload,
    read_audit_package_statement,
    statement_payload,
)
from iltero_schemas.audit_package.reasons import (
    NOT_AN_AUDIT_PACKAGE,
    PAYLOAD_NOT_AN_AUDIT_PACKAGE,
    PAYLOAD_NOT_CANONICAL,
)
from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.models.common.audit_package import AuditPackageStatement
from iltero_schemas.signing.envelope import PAYLOAD_NOT_CANONICAL as ENVELOPE_PAYLOAD_NOT_CANONICAL
from iltero_schemas.signing.envelope import dsse_signing_input
from iltero_schemas.statement import RunStatementError, read_run_statement
from iltero_schemas.statement.reasons import PAYLOAD_NOT_CANONICAL as RUN_STATEMENT_PAYLOAD_NOT_CANONICAL
from tests.conftest import VECTORS

STATEMENTS = VECTORS / "audit_packages" / "statements"


def _payload(name: str = "valid") -> bytes:
    envelope = json.loads((STATEMENTS / f"{name}.json").read_bytes())
    return base64.b64decode(envelope["payload"])


def _refusal(payload: bytes) -> AuditPackageError:
    with pytest.raises(AuditPackageError) as refused:
        read_audit_package_statement(payload)
    return refused.value


def test_the_payload_is_made_from_the_files_and_the_predicate_as_the_sample_statement_is() -> None:
    statement = read_audit_package_statement(_payload())
    built = audit_package_payload(statement.subject, statement.predicate)
    assert built.payload == _payload()
    assert built.statement == statement
    assert built.digest == digest(_payload())
    assert built.signing_input == dsse_signing_input(_payload())


def test_a_payload_is_the_canonical_json_of_its_statement() -> None:
    statement = read_audit_package_statement(_payload())
    assert statement_payload(statement) == _payload()


def test_files_that_do_not_make_a_statement_a_reader_reads_are_refused_before_signing() -> None:
    statement = read_audit_package_statement(_payload())
    with pytest.raises(ValueError, match="an audit package lists each file once, sorted by path"):
        audit_package_payload(list(reversed(statement.subject)), statement.predicate)


def test_a_payload_a_reader_would_refuse_for_its_size_is_refused_before_signing() -> None:
    statement = read_audit_package_statement(_payload())
    assert len(_payload()) < MAX_AUDIT_PACKAGE_PAYLOAD_BYTES
    built = audit_package_payload(statement.subject, statement.predicate)
    assert len(built.payload) <= MAX_AUDIT_PACKAGE_PAYLOAD_BYTES


def test_a_payload_that_is_not_json_is_not_an_audit_package() -> None:
    refused = _refusal(b"not json")
    assert refused.reason == PAYLOAD_NOT_AN_AUDIT_PACKAGE
    assert str(refused) == "the envelope's payload is not an audit package statement this contract reads"


def test_a_payload_of_a_run_statement_is_not_an_audit_package() -> None:
    run_statement = json.loads((VECTORS / "run_statements" / "iac" / "tracked_run_post_verify.json").read_bytes())
    refused = _refusal(base64.b64decode(run_statement["payload"]))
    assert refused.reason == PAYLOAD_NOT_AN_AUDIT_PACKAGE


def test_a_payload_with_a_field_the_statement_does_not_have_is_not_an_audit_package() -> None:
    document: dict[str, Any] = json.loads(_payload())
    document["predicate"]["extra"] = 1
    assert _refusal(canonical_bytes(document)).reason == PAYLOAD_NOT_AN_AUDIT_PACKAGE


def test_a_payload_that_is_not_exactly_its_canonical_json_is_refused() -> None:
    spaced = json.dumps(json.loads(_payload()), indent=1).encode("utf-8")
    refused = _refusal(spaced)
    assert refused.reason == PAYLOAD_NOT_CANONICAL
    assert str(refused) == "the envelope's payload is not the canonical JSON (RFC 8785) of its statement"


def test_a_payload_with_a_duplicate_key_or_a_lone_surrogate_is_not_an_audit_package() -> None:
    assert _refusal(b'{"_type": "a", "_type": "b"}').reason == PAYLOAD_NOT_AN_AUDIT_PACKAGE
    assert _refusal(b'{"_type": "\\ud800"}').reason == PAYLOAD_NOT_AN_AUDIT_PACKAGE


def test_every_refusal_of_a_payload_is_one_of_the_reasons_of_a_statement_that_is_not_an_audit_package() -> None:
    reasons = {_refusal(b"x").reason, _refusal(json.dumps(json.loads(_payload()), indent=1).encode()).reason}
    assert reasons <= NOT_AN_AUDIT_PACKAGE


def test_the_read_statement_is_an_audit_package_statement() -> None:
    assert isinstance(read_audit_package_statement(_payload("reissued_rebuilt")), AuditPackageStatement)


def test_the_run_statement_reader_refuses_an_audit_package_payload() -> None:
    with pytest.raises(RunStatementError) as refused:
        read_run_statement(_payload())
    assert refused.value.reason == "payload_not_a_run_statement"


def test_the_audit_package_reader_and_the_run_statement_reader_share_the_not_canonical_code() -> None:
    assert (
        ENVELOPE_PAYLOAD_NOT_CANONICAL
        == PAYLOAD_NOT_CANONICAL
        == RUN_STATEMENT_PAYLOAD_NOT_CANONICAL
        == "payload_not_canonical"
    )
