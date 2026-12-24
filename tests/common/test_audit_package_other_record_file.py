"""A file held or given for an accepted record is that record only when it is small enough, strict JSON in the canonical
form, a record whose integrity checks hold, and the record its digest names."""

from __future__ import annotations

import json
import sys
from typing import Any

import pytest

from iltero_schemas.audit_package.other_record_file import record_in, why_not_that_record
from iltero_schemas.audit_package.reasons import OTHER_RECORD_PROBLEMS
from iltero_schemas.canonical import canonical_bytes
from iltero_schemas.models.common.car import CAR
from iltero_schemas.verifier.unit_records import record_digest_of
from tests.conftest import VECTORS

module_of_other_record_file = sys.modules["iltero_schemas.audit_package.other_record_file"]
_RECORDS = VECTORS / "records" / "image"


def _document(name: str) -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads((_RECORDS / name).read_bytes())
    return loaded


def _digest(name: str) -> str:
    return record_digest_of(CAR.model_validate(_document(name)))


def test_a_file_that_holds_the_record_its_digest_names_is_that_record() -> None:
    found = record_in(canonical_bytes(_document("local_run_build.json")), _digest("local_run_build.json"))
    assert isinstance(found, CAR) and record_digest_of(found) == _digest("local_run_build.json")


def test_a_file_larger_than_a_record_may_be_is_too_large(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(module_of_other_record_file, "MAX_OTHER_RECORD_BYTES", 10)
    data = canonical_bytes(_document("local_run_build.json"))
    assert record_in(data, _digest("local_run_build.json")) == "other_record_too_large"


@pytest.mark.parametrize("data", [b"{}", b"not json", b"[]", b"\xef\xbb\xbf{}", b'{"a": 1, "a": 2}'])
def test_a_file_that_is_not_strict_json_holding_a_record_is_not_a_record(data: bytes) -> None:
    assert record_in(data, _digest("local_run_build.json")) == "other_record_not_a_record"


def test_a_record_that_is_not_in_its_canonical_form_is_not_a_record() -> None:
    pretty = json.dumps(_document("local_run_build.json"), indent=2).encode()
    assert record_in(pretty, _digest("local_run_build.json")) == "other_record_not_a_record"


def test_a_record_that_fails_its_own_integrity_checks_is_named_so() -> None:
    forged = _document("local_run_deploy_rolled_out.json")
    forged["change"]["digest"] = "sha256:" + "e" * 64
    assert record_in(canonical_bytes(forged), "sha256:" + "0" * 64) == "other_record_fails_its_integrity_checks"


def test_a_file_that_holds_another_record_is_named_so() -> None:
    data = canonical_bytes(_document("local_run_build.json"))
    assert record_in(data, _digest("local_run_deploy_rolled_out.json")) == "other_record_is_another_record"


@pytest.mark.parametrize("code", sorted(OTHER_RECORD_PROBLEMS))
def test_every_way_a_file_is_not_its_record_has_its_own_plain_reason(code: str) -> None:
    reason = why_not_that_record(code)
    assert reason.startswith("it ") and "other_record" not in reason


def test_the_reasons_of_the_ways_a_file_is_not_its_record_differ() -> None:
    assert len({why_not_that_record(code) for code in OTHER_RECORD_PROBLEMS}) == len(OTHER_RECORD_PROBLEMS)


def test_the_reason_for_a_file_too_large_gives_the_most_bytes_read_when_it_is_asked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(module_of_other_record_file, "MAX_OTHER_RECORD_BYTES", 10)
    assert "larger than 10 bytes" in why_not_that_record("other_record_too_large")
