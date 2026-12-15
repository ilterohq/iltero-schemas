"""Where the record vectors come from, and what a reader is given with each: every record vector but the hand-made
ones is the Iltero CLI's canonical output, every record vector and valid case can be reported on, and a saved plan
file a record names by its digest is held beside the vectors."""

from __future__ import annotations

import hashlib
import json
from typing import Any

import pytest

from iltero_schemas.canonical import canonical_bytes
from iltero_schemas.vectors.paths import HAND_MADE_RECORDS
from iltero_schemas.vectors.vector_reports import vector_report
from tests.conftest import CHANGE_TYPES, VECTORS
from tests.server_runs import verify_es256

RECORDS = sorted(
    f"{path.parent.name}/{path.name}"
    for change_type in CHANGE_TYPES
    for path in (VECTORS / "records" / change_type).glob("*.json")
)
VALID_CASES = [
    (change_type, case)
    for change_type in CHANGE_TYPES
    for case in json.loads((VECTORS / "records_valid" / change_type / "cases.json").read_text(encoding="utf-8"))
]
# The saved plan file each record of a run that applies it names by its digest, as the pipeline gave it.
SAVED_PLANS = {
    "iac/tracked_run_deployed.json": "iac/tracked_run_deployed.tfplan",
    "iac/tracked_run_met_and_closed.json": "iac/tracked_run_met_and_closed.tfplan",
}


def test_every_hand_made_record_is_a_record_vector() -> None:
    assert HAND_MADE_RECORDS <= set(RECORDS)


@pytest.mark.parametrize("name", sorted(set(RECORDS) - HAND_MADE_RECORDS))
def test_every_record_vector_but_the_hand_made_ones_is_written_as_canonical_json(name: str) -> None:
    # The Iltero CLI writes a record as its canonical JSON, so a record in any other form was not written by it.
    data = (VECTORS / "records" / name).read_bytes()
    assert data == canonical_bytes(json.loads(data))


@pytest.mark.parametrize("name", RECORDS)
def test_every_record_vector_is_reported_on_and_holds_unless_it_is_hand_made(name: str) -> None:
    report = vector_report(name.split("/")[0], {"record": {"vector": name}}, verify_es256)
    expected = "failed" if name in HAND_MADE_RECORDS else "claimed_by_record"
    assert report.properties.integrity.state == expected


@pytest.mark.parametrize(("change_type", "case"), VALID_CASES, ids=[case["name"] for _, case in VALID_CASES])
def test_every_valid_case_is_reported_on_and_holds(change_type: str, case: dict[str, Any]) -> None:
    # Each valid case keeps the files it changes, so a reader's integrity check of it holds.
    report = vector_report(change_type, {"record": {"case": case["name"]}}, verify_es256)
    assert report.properties.integrity.state == "claimed_by_record"


@pytest.mark.parametrize(("record", "saved_plan"), SAVED_PLANS.items())
def test_a_held_saved_plan_file_is_the_one_its_record_names_by_its_digest(record: str, saved_plan: str) -> None:
    document = json.loads((VECTORS / "records" / record).read_text(encoding="utf-8"))
    plan = document["change"]["plan"]
    assert plan["artifact_digest_source"] == "saved_plan"
    data = (VECTORS / "saved_plans" / saved_plan).read_bytes()
    assert f"sha256:{hashlib.sha256(data).hexdigest()}" == plan["artifact_digest"]
    assert document["change"]["deployment"]["plan"]["artifact_digest"] == plan["artifact_digest"]


def test_every_saved_plan_file_held_is_named_by_a_record() -> None:
    folder = VECTORS / "saved_plans"
    held = {path.relative_to(folder).as_posix() for path in folder.rglob("*.tfplan")}
    assert held == set(SAVED_PLANS.values())


@pytest.mark.parametrize("name", sorted(set(RECORDS) - HAND_MADE_RECORDS))
def test_a_record_vector_lists_the_inputs_its_events_name_in_the_order_of_those_events(name: str) -> None:
    """The register lists the input documents a stage's evaluator read in the order it read them, which is the order
    of the events that name them; an input no event names (a check decided by a scanner) has no place to compare."""
    record = json.loads((VECTORS / "records" / name).read_text(encoding="utf-8"))
    first_event: dict[str, int] = {}
    for position, event in enumerate(record["events"] or []):
        first_event.setdefault(event["provenance"]["input_digest"], position)
    listed = [ref["digest"] for ref in record["evidence_refs"] if "/contexts/" in ref["path"]]
    named = [digest for digest in listed if digest in first_event]
    assert named == sorted(named, key=first_event.__getitem__)
