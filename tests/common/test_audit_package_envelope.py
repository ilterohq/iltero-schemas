"""The audit package statement's envelope is read and written with its own size cap, derived from the caps of its
files, and refused with ``AuditPackageError``."""

from __future__ import annotations

from typing import Any

import pytest

from iltero_schemas.audit_package import (
    MAX_AUDIT_PACKAGE_FILES,
    MAX_AUDIT_PACKAGE_PAYLOAD_BYTES,
    MAX_AUDIT_PACKAGE_STATEMENT_BYTES,
    AuditPackageError,
    check_payload_size,
    envelope,
    read_envelope,
)
from iltero_schemas.audit_package.envelope import largest_payload_bytes
from iltero_schemas.audit_package.reasons import TOO_LARGE
from iltero_schemas.canonical import canonical_bytes
from iltero_schemas.models.common.archive_names import USTAR_NAME_BYTES, USTAR_PREFIX_BYTES
from iltero_schemas.models.common.audit_package import (
    AUDIT_PACKAGE_PREDICATE_TYPE,
    MAX_AUDIT_PACKAGE_UNPACKED_BYTES,
    AuditPackageStatement,
)
from iltero_schemas.models.common.in_toto import STATEMENT_TYPE
from iltero_schemas.signing.envelope import dsse_signing_input, envelope_size, max_payload_bytes
from tests.statements import Signer

# The largest envelope a reader of an audit package statement is asked to hold.
READER_LIMIT = 32 * 1024 * 1024
SIGNER = Signer()


# The longest server name: labels of 63, 63, 63 and 61 characters, joined by dots.
LONGEST_SERVER = ".".join("a" * length for length in (63, 63, 63, 61))
UUID = "0a0a0a0a-0a0a-4a0a-8a0a-0a0a0a0a0a0a"


def _largest_statement(size: int = MAX_AUDIT_PACKAGE_UNPACKED_BYTES) -> dict[str, Any]:
    """A statement of the most files at the longest path, each of ``size`` bytes, with the largest predicate; each
    file's path is a full prefix, a slash and its number padded with zeros to a full name."""
    files = [
        {
            "annotations": {"size": size},
            "digest": {"sha256": "0" * 64},
            "name": f"{'p' * USTAR_PREFIX_BYTES}/{number:0>{USTAR_NAME_BYTES}}",
        }
        for number in range(MAX_AUDIT_PACKAGE_FILES)
    ]
    return {
        "_type": STATEMENT_TYPE,
        "subject": files,
        "predicateType": AUDIT_PACKAGE_PREDICATE_TYPE,
        "predicate": {
            "package_id": UUID,
            "server": LONGEST_SERVER,
            "organization_id": UUID,
            "period_start": "2026-01-01T00:00:00.123456789Z",
            "period_end": "2026-01-02T00:00:00.123456789Z",
            "issued_at": "2026-01-03T00:00:00.123456789Z",
            "replaces": {"digest": "sha256:" + "0" * 64, "key_id": "k" * 128, "reason": "signing_key_revoked"},
        },
    }


def test_the_statement_cap_is_the_envelope_of_the_largest_statement() -> None:
    payload = canonical_bytes(_largest_statement())
    assert len(payload) == largest_payload_bytes()
    assert envelope_size(len(payload)) == MAX_AUDIT_PACKAGE_STATEMENT_BYTES


def test_the_envelope_of_the_largest_statement_is_the_size_the_cap_names() -> None:
    payload = canonical_bytes(_largest_statement())
    written = envelope(payload, key_id="k" * 128, signature=SIGNER.raw_signature(dsse_signing_input(payload)))
    assert len(written) <= MAX_AUDIT_PACKAGE_STATEMENT_BYTES
    assert MAX_AUDIT_PACKAGE_STATEMENT_BYTES - len(written) < 4 * 3


def test_the_statement_cap_fits_what_a_reader_is_asked_to_hold() -> None:
    assert MAX_AUDIT_PACKAGE_STATEMENT_BYTES <= READER_LIMIT


def test_the_next_round_number_of_files_would_not_fit_what_a_reader_is_asked_to_hold() -> None:
    per_file = (largest_payload_bytes() - len(canonical_bytes({**_largest_statement(), "subject": []}))) // (
        MAX_AUDIT_PACKAGE_FILES
    )
    next_round = MAX_AUDIT_PACKAGE_FILES + 10_000
    assert envelope_size(next_round * (per_file + 1) + 1000) > READER_LIMIT


def test_the_payload_cap_is_the_largest_payload_of_the_statement_cap() -> None:
    assert max_payload_bytes(MAX_AUDIT_PACKAGE_STATEMENT_BYTES) == MAX_AUDIT_PACKAGE_PAYLOAD_BYTES
    assert MAX_AUDIT_PACKAGE_PAYLOAD_BYTES >= largest_payload_bytes()


def test_a_statement_of_the_most_files_at_the_longest_path_is_read_and_fits_the_payload_cap() -> None:
    document = _largest_statement(size=1)
    payload = canonical_bytes(AuditPackageStatement.model_validate(document).model_dump(mode="json", by_alias=True))
    assert payload == canonical_bytes(document)
    assert len(payload) <= largest_payload_bytes() <= MAX_AUDIT_PACKAGE_PAYLOAD_BYTES


def test_a_payload_over_the_cap_is_refused_before_it_is_signed() -> None:
    with pytest.raises(AuditPackageError) as refused:
        check_payload_size(b"x" * (MAX_AUDIT_PACKAGE_PAYLOAD_BYTES + 1))
    assert refused.value.reason == TOO_LARGE
    assert (
        str(refused.value) == f"an audit package statement's payload is at most {MAX_AUDIT_PACKAGE_PAYLOAD_BYTES} bytes"
    )
    check_payload_size(b"x" * MAX_AUDIT_PACKAGE_PAYLOAD_BYTES)


def test_an_envelope_over_the_cap_is_refused_in_the_audit_packages_words() -> None:
    with pytest.raises(AuditPackageError) as refused:
        read_envelope(b"x" * (MAX_AUDIT_PACKAGE_STATEMENT_BYTES + 1))
    assert refused.value.reason == TOO_LARGE
    assert str(refused.value) == f"an audit package statement is at most {MAX_AUDIT_PACKAGE_STATEMENT_BYTES} bytes"


def test_an_envelope_that_is_not_an_envelope_is_refused_in_the_audit_packages_words() -> None:
    with pytest.raises(AuditPackageError) as refused:
        read_envelope(b"[]")
    assert str(refused.value) == (
        "an audit package statement is an envelope with exactly payloadType, payload and signatures"
    )


def test_an_envelope_written_over_the_cap_is_refused() -> None:
    with pytest.raises(AuditPackageError) as refused:
        envelope(b"x" * (MAX_AUDIT_PACKAGE_PAYLOAD_BYTES + 1), key_id="k", signature=SIGNER.raw_signature(b"x"))
    assert refused.value.reason == TOO_LARGE


def test_an_envelope_written_is_read_back() -> None:
    payload = b"{}"
    written = envelope(payload, key_id="key", signature=SIGNER.raw_signature(dsse_signing_input(payload)))
    read = read_envelope(written)
    assert (read.payload, read.key_id) == (payload, "key")
