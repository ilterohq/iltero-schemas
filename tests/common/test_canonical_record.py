"""The id of a record: derived from its run and unit, the same on every machine."""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any

import pytest

from iltero_schemas.canonical import (
    LOCAL_RUN_UUID_NAMESPACE,
    RECORD_UUID_NAMESPACE,
    local_iac_change_run_id,
    local_run_id,
    local_runtime_check_run_id,
    record_uuid,
)
from tests.conftest import VECTORS

RUN = "8f14e45f-ceea-467a-9575-1a1ad1d5e6f2"


def test_a_records_id_is_a_name_based_uuid_of_its_run_and_unit() -> None:
    expected = str(uuid.uuid5(RECORD_UUID_NAMESPACE, f"iltero-car:{RUN}:root"))
    assert record_uuid(RUN, "root") == expected
    assert uuid.UUID(expected).version == 5


def test_another_unit_or_run_gives_another_id() -> None:
    assert len({record_uuid(RUN, "root"), record_uuid(RUN, "app"), record_uuid(RUN[:-1] + "3", "root")}) == 3


# The run id of a run the tool opened is the contract's definition of it; the shipped local-run vectors hold the values
# the Iltero CLI writes.
LOCAL_RECORDS = sorted((VECTORS / "records" / "iac").glob("local_run*.json"))
MAPPING_FILE_NAMES = {"scanner-check-mapping.json", "project-scanner-check-mapping.json"}


def _vector(path: Path) -> dict[str, Any]:
    document: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return document


def _runtime_key(document: dict[str, Any]) -> dict[str, Any]:
    stage = document["stages"]["runtime"]
    return {
        "reading_digest": stage["redaction"]["input"]["digest"],
        "environment": document["subject"]["environment"]["name"],
        "commit": document["subject"]["source"]["commit"]["sha"],
        "assertions_digest": stage["coverage"]["assertions_required"]["required_assertion_digest"],
        "scanner_check_mapping_digests": [
            ref["digest"] for ref in document["evidence_refs"] if ref["ref_id"] in MAPPING_FILE_NAMES
        ],
        "observed_at": stage["observed_at"],
    }


def test_a_local_run_id_is_a_name_based_uuid_in_the_local_run_namespace() -> None:
    digest = "sha256:" + "a" * 64
    assert local_run_id(digest) == str(uuid.uuid5(LOCAL_RUN_UUID_NAMESPACE, f"iltero-run:{digest}"))
    assert str(LOCAL_RUN_UUID_NAMESPACE) == "6f1b3e0a-5c1e-4d9a-9a8f-2b7c4e1d0a53"


@pytest.mark.parametrize(
    "path",
    [path for path in LOCAL_RECORDS if _vector(path)["change"]["activity"] == "iac_change"],
    ids=lambda path: path.name,
)
def test_a_local_iac_change_vector_has_the_run_id_its_first_plan_digest_gives(path: Path) -> None:
    document = _vector(path)
    assert document["run"]["id"] == local_iac_change_run_id(document["change"]["plan"]["digest"])


@pytest.mark.parametrize(
    "path",
    [
        path
        for path in LOCAL_RECORDS
        if _vector(path)["change"]["activity"] == "iac_runtime_check" and _vector(path)["subject"]["environment"]
    ],
    ids=lambda path: path.name,
)
def test_a_local_runtime_check_vector_has_the_run_id_its_reading_environment_and_time_give(path: Path) -> None:
    document = _vector(path)
    assert document["run"]["id"] == local_runtime_check_run_id(**_runtime_key(document))


def test_another_plan_digest_gives_another_local_iac_change_run_id() -> None:
    assert local_iac_change_run_id("sha256:" + "a" * 64) != local_iac_change_run_id("sha256:" + "b" * 64)


def test_the_order_of_the_scanner_check_mapping_digests_does_not_change_a_runtime_check_run_id() -> None:
    key = _runtime_key(_vector(VECTORS / "records" / "iac" / "local_run_runtime_check.json"))
    mappings = ["sha256:" + "b" * 64, "sha256:" + "a" * 64]
    first = local_runtime_check_run_id(**{**key, "scanner_check_mapping_digests": mappings})
    second = local_runtime_check_run_id(**{**key, "scanner_check_mapping_digests": mappings[::-1]})
    assert first == second


@pytest.mark.parametrize(
    "field",
    ["reading_digest", "environment", "commit", "assertions_digest", "scanner_check_mapping_digests", "observed_at"],
)
def test_changing_any_part_of_a_runtime_check_key_changes_its_run_id(field: str) -> None:
    key = _runtime_key(_vector(VECTORS / "records" / "iac" / "local_run_runtime_check.json"))
    changed = {**key, field: ["sha256:" + "0" * 64] if field == "scanner_check_mapping_digests" else "other"}
    assert local_runtime_check_run_id(**changed) != local_runtime_check_run_id(**key)
