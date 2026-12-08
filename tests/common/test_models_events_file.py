"""The events file of a stage: its kind, its bytes and the digest of one event."""

from __future__ import annotations

import json

from iltero_schemas.canonical import canonical_bytes, digest_of
from iltero_schemas.models.common.base import API_VERSION
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.common.events_file import EVENTS_FILE_KIND, event_digest, events_file_bytes
from tests.conftest import VECTORS

EVENT = json.loads((VECTORS / "events" / "iac" / "plan_pass.json").read_text(encoding="utf-8"))


def test_the_kind_of_an_events_file_is_the_one_its_document_name_gives() -> None:
    assert EVENTS_FILE_KIND == "AssuranceEvents"


def test_an_events_file_is_the_canonical_json_of_its_events_in_order() -> None:
    events = [AssuranceEvent.model_validate(EVENT)]
    expected = {"apiVersion": API_VERSION, "kind": EVENTS_FILE_KIND, "events": [EVENT]}
    assert events_file_bytes(events) == canonical_bytes(expected)
    assert json.loads(events_file_bytes([]))["events"] == []


def test_an_events_digest_is_the_digest_of_its_canonical_json() -> None:
    assert event_digest(AssuranceEvent.model_validate(EVENT)) == digest_of(EVENT)
