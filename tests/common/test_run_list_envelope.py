"""The run list's envelope is read and written with its own size cap, derived from the cap on runs, and refused with
``RunListError``."""

from __future__ import annotations

import json
from typing import Any

import pytest

from iltero_schemas.canonical import canonical_bytes
from iltero_schemas.models.common.in_toto import STATEMENT_TYPE
from iltero_schemas.models.common.run_list import MAX_LISTED_RUNS, RUN_LIST_PREDICATE_TYPE
from iltero_schemas.run_list import (
    MAX_RUN_LIST_PAYLOAD_BYTES,
    MAX_RUN_LIST_STATEMENT_BYTES,
    RunListError,
    check_payload_size,
    envelope,
    read_envelope,
)
from iltero_schemas.run_list.envelope import largest_payload_bytes
from iltero_schemas.run_list.reasons import TOO_LARGE
from iltero_schemas.signing.envelope import dsse_signing_input, envelope_size, max_payload_bytes
from tests.statements import Signer

SIGNER = Signer()
LONGEST_SERVER = ".".join("a" * length for length in (63, 63, 63, 61))
UUID = "0a0a0a0a-0a0a-4a0a-8a0a-0a0a0a0a0a0a"
LONGEST_TIME = "2026-01-01T00:00:00.123456789Z"
MONTH = "2026-01-01T00:00:00Z"
DIGEST = "sha256:" + "0" * 64
# The longest an activity name is, and a reason of each kind.
LONGEST_ACTIVITY = "external_image_scan"


def _largest_payload() -> bytes:
    """The payload of a run list of the most runs, each with every field at its longest and a run statement."""
    run = {
        "run_id": UUID,
        "activity": LONGEST_ACTIVITY,
        "environment": "e" * 50,
        "production": False,
        "opened_at": LONGEST_TIME,
        "end": {
            "ended_at": LONGEST_TIME,
            "ending": "abandoned",
            "ending_reason": "environment_became_production",
            "statement_content_digest": DIGEST,
            "no_statement_reason": "statement_not_decided_at_the_cut",
        },
    }
    subject = {"name": UUID, "digest": {"sha256": "0" * 64}}
    document: dict[str, Any] = {
        "_type": STATEMENT_TYPE,
        "subject": [subject] * MAX_LISTED_RUNS,
        "predicateType": RUN_LIST_PREDICATE_TYPE,
        "predicate": {
            "server": LONGEST_SERVER,
            "organization_id": UUID,
            "first_period_start": MONTH,
            "period_start": MONTH,
            "period_end": MONTH,
            "statements_read_at": LONGEST_TIME,
            "issued_at": LONGEST_TIME,
            "previous": {"period_start": MONTH, "content_digest": DIGEST},
            "ledger_head": {"sequence": 2**53 - 1, "keyed_hash": "0" * 64},
            "listing": "too_many_runs_to_list",
            "run_count": 2**53 - 1,
            "runs": [run] * MAX_LISTED_RUNS,
            "replaces": {"digest": DIGEST, "key_id": "k" * 128, "reason": "signing_key_revoked"},
        },
    }
    return canonical_bytes(document)


def test_the_cap_is_the_envelope_of_the_largest_run_list() -> None:
    payload = _largest_payload()
    assert len(payload) == largest_payload_bytes()
    assert envelope_size(largest_payload_bytes()) == MAX_RUN_LIST_STATEMENT_BYTES
    assert max_payload_bytes(MAX_RUN_LIST_STATEMENT_BYTES) == MAX_RUN_LIST_PAYLOAD_BYTES


def test_the_cap_is_about_forty_megabytes() -> None:
    assert 30 * 1024 * 1024 < MAX_RUN_LIST_STATEMENT_BYTES < 48 * 1024 * 1024


def test_the_envelope_of_a_run_list_is_read_and_written() -> None:
    payload = canonical_bytes({"a": 1})
    signature = SIGNER.raw_signature(dsse_signing_input(payload))
    written = envelope(payload, key_id="dev-key", signature=signature)
    read = read_envelope(written)
    assert (read.payload, read.key_id, read.signature) == (payload, "dev-key", signature)
    assert json.loads(written)["payloadType"] == "application/vnd.in-toto+json"


def test_a_payload_over_the_cap_is_refused_before_it_is_signed() -> None:
    with pytest.raises(RunListError) as refused:
        check_payload_size(b"0" * (MAX_RUN_LIST_PAYLOAD_BYTES + 1))
    assert refused.value.reason == TOO_LARGE
    assert "a run list" in str(refused.value)
    check_payload_size(b"0" * 10)


def test_an_envelope_over_the_cap_is_refused_when_read() -> None:
    with pytest.raises(RunListError) as refused:
        read_envelope(b"0" * (MAX_RUN_LIST_STATEMENT_BYTES + 1))
    assert refused.value.reason == TOO_LARGE


def test_a_payload_that_is_not_an_envelope_is_refused_as_a_run_list() -> None:
    with pytest.raises(RunListError) as refused:
        read_envelope(b"{}")
    assert refused.value.reason == "not_an_envelope"
