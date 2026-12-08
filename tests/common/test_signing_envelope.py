"""The shared envelope takes its size limit and the name of the statement it holds from the caller."""

from __future__ import annotations

import pytest

from iltero_schemas.signing.envelope import (
    NOT_AN_ENVELOPE,
    TOO_LARGE,
    EnvelopeError,
    check_payload_size,
    dsse_signing_input,
    envelope,
    envelope_size,
    max_payload_bytes,
    read_envelope,
)
from tests.statements import Signer

SIGNER = Signer()
WHAT = "a test statement"
MAX_BYTES = 1024


def _signed(payload: bytes) -> bytes:
    return envelope(
        payload,
        what=WHAT,
        key_id="k" * 128,
        signature=SIGNER.raw_signature(dsse_signing_input(payload)),
        max_bytes=MAX_BYTES,
    )


def test_the_reader_refuses_an_envelope_over_the_callers_limit_in_the_callers_words() -> None:
    with pytest.raises(EnvelopeError) as refused:
        read_envelope(b"x" * (MAX_BYTES + 1), what=WHAT, max_bytes=MAX_BYTES)
    assert (refused.value.reason, str(refused.value)) == (TOO_LARGE, f"{WHAT} is at most {MAX_BYTES} bytes")


def test_the_reader_names_the_callers_statement_in_a_refusal_of_the_envelopes_shape() -> None:
    with pytest.raises(EnvelopeError) as refused:
        read_envelope(b"[]", what=WHAT, max_bytes=MAX_BYTES)
    assert refused.value.reason == NOT_AN_ENVELOPE
    assert str(refused.value) == f"{WHAT} is an envelope with exactly payloadType, payload and signatures"


def test_the_largest_payload_for_a_limit_makes_an_envelope_a_reader_with_that_limit_reads() -> None:
    largest = b"x" * max_payload_bytes(MAX_BYTES)
    written = _signed(largest)
    assert len(written) <= MAX_BYTES
    assert read_envelope(written, what=WHAT, max_bytes=MAX_BYTES).payload == largest


def test_the_signer_refuses_a_payload_one_byte_over_the_largest_for_its_limit() -> None:
    with pytest.raises(EnvelopeError) as refused:
        _signed(b"x" * (max_payload_bytes(MAX_BYTES) + 1))
    assert refused.value.reason == TOO_LARGE


def test_the_payload_size_check_names_the_callers_statement() -> None:
    check_payload_size(b"x" * 10, what=WHAT, limit=10)
    with pytest.raises(EnvelopeError, match=f"^{WHAT}'s payload is at most 10 bytes$"):
        check_payload_size(b"x" * 11, what=WHAT, limit=10)


def test_an_envelope_refusal_is_a_value_error_that_keeps_its_reason() -> None:
    error = EnvelopeError(TOO_LARGE, "a sentence")
    assert isinstance(error, ValueError)
    assert (error.reason, str(error)) == (TOO_LARGE, "a sentence")


def test_the_envelope_size_of_a_payload_is_what_the_writer_writes_at_the_longest_key_and_signature() -> None:
    payload = b"x" * 3000
    assert len(_signed_unbounded(payload)) <= envelope_size(len(payload))
    assert envelope_size(len(payload)) - len(_signed_unbounded(payload)) < 64


def test_the_largest_payload_of_a_limit_fits_the_envelope_size_it_gives() -> None:
    assert envelope_size(max_payload_bytes(MAX_BYTES)) <= MAX_BYTES


def _signed_unbounded(payload: bytes) -> bytes:
    return envelope(
        payload,
        what=WHAT,
        key_id="k" * 128,
        signature=SIGNER.raw_signature(dsse_signing_input(payload)),
        max_bytes=10 * len(payload),
    )
