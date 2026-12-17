"""The runtime check record with four applied identities documents that several test files read."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from tests.common.script_loader import load_script

documents = load_script("large_runtime_documents.py")
records = load_script("large_runtime_records.py")
reading = load_script("large_runtime_reading.py")

RESOURCES_IN_AN_OTHER_DOCUMENT = 50


@pytest.fixture
def four_documents(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Any, list[int]]:
    """A runtime check record served four applied identities documents, and how many resources each names: its own
    unit's and three of other units, of 50 resources each."""
    monkeypatch.setattr(records, "MAX_RESOURCES", RESOURCES_IN_AN_OTHER_DOCUMENT)
    shape = documents.Shape(evaluations=1000, checks=2, resources=500, applied_documents=4, dense_documents=True)
    records.generate(shape, tmp_path)
    read = reading.read_generated(tmp_path, applied_documents_held=True)
    counts = []
    for entry in read.change.applied_identities:
        body = json.loads(read.files.identities[entry.digest])
        counts.append(len(body["resolved"]) + len(body.get("removed") or []) + len(body["unresolved"]))
    assert len(counts) == 4
    return read, counts
