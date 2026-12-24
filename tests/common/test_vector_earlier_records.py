"""The records the vectors list for the stages before a record's latest, and the records a later upload replaced."""

from __future__ import annotations

import json
from typing import Any

import pytest

from iltero_schemas.canonical import digest
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.vectors.earlier_records import (
    NOT_A_RECORD,
    earlier_record,
    earlier_records_by_digest,
    replaced_records_by_digest,
)
from iltero_schemas.vectors.vector_run_statement_cases import case_record
from tests.conftest import VECTORS

DEPLOY = {"record": "image/tracked_run_deploy_rolled_out.json"}


def _deploy() -> CAR:
    return case_record(DEPLOY)


def test_a_record_cut_after_a_stage_holds_every_integrity_check_of_a_record() -> None:
    cut = earlier_record(_deploy(), "pre_deploy")
    assert [stage.value for stage in cut.stages] == ["pre_deploy"]
    CAR.model_validate(cut.model_dump(mode="json", by_alias=True))


def test_a_stage_the_record_has_not_reported_is_a_key_error() -> None:
    with pytest.raises(KeyError):
        earlier_record(_deploy(), "plan")


def test_every_stage_before_the_latest_has_its_record_named_by_its_digest() -> None:
    found = earlier_records_by_digest(_deploy())
    assert len(found) == 2 and all(digest(data) == name for name, data in found.items())


def test_a_record_that_breaks_its_integrity_checks_is_cut_into_one_read_with_them_skipped() -> None:
    document: dict[str, Any] = json.loads((VECTORS / "records" / DEPLOY["record"]).read_bytes())
    document["change"]["digest"] = "sha256:" + "e" * 64
    forged = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    assert earlier_record(forged, "pre_deploy").stages


def test_a_replaced_record_that_adds_an_evidence_entry_holds_every_integrity_check_and_has_its_own_digest() -> None:
    car = _deploy()
    spec = {"stage": "pre_deploy", "file": "a_record", "set": {}, "adds_an_evidence_entry": True}
    ((named, data),) = replaced_records_by_digest(car, [spec]).items()
    assert named == digest(data) and named not in earlier_records_by_digest(car)
    CAR.model_validate(json.loads(data))


def test_a_replaced_file_that_is_no_record_is_the_bytes_of_no_record() -> None:
    found = replaced_records_by_digest(_deploy(), [{"stage": "pre_deploy", "file": "not_a_record", "set": {}}])
    assert found == {digest(NOT_A_RECORD): NOT_A_RECORD}


def test_a_replaced_record_that_breaks_an_integrity_check_is_refused() -> None:
    spec = {
        "stage": "pre_deploy",
        "file": "a_record",
        "set": {"/metadata/uuid": "c0ffee00-0000-4000-8000-00000000000a"},
    }
    with pytest.raises(ValueError, match="metadata.uuid"):
        replaced_records_by_digest(_deploy(), [spec])
