"""Every policy evaluator outcome a record vector or a valid case states is the one its kept input gives: the pinned
evaluator, run on each evaluation's kept input with the module the event names by its compiled digest, gives the
event's status, policy reason and observations, and, for a result that is not unknown, its status reason. An unknown
result's reason is the record's own: the contract checks it against the values the record keeps (``change_types``). The
hand-made records are left out: they keep no inputs."""

from __future__ import annotations

import io
import json
import tarfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest

from iltero_schemas.canonical import digest
from iltero_schemas.vectors.kept_files import kept_files_of, kept_files_of_case
from iltero_schemas.vectors.paths import HAND_MADE_RECORDS
from iltero_schemas.vectors.record_cases import case_document
from tests.common.test_record_vector_sources import RECORDS, VALID_CASES
from tests.conftest import VECTORS, evaluate_with_opa

# The statuses the policy evaluator decides; an evaluation that did not run or ended in an error names no outcome.
DECIDED = frozenset({"pass", "fail", "unknown", "not_applicable"})
# Every record vector but the hand-made ones, and every valid case, by name.
SOURCES = [f"records/{name}" for name in RECORDS if name not in HAND_MADE_RECORDS] + [
    f"records_valid/{change_type}/{case['name']}" for change_type, case in VALID_CASES
]


def _source(name: str) -> tuple[dict[str, Any], Mapping[str, bytes]]:
    """The record ``name`` names and the files it kept, by path."""
    folder, *rest = name.split("/")
    if folder == "records":
        vector = "/".join(rest)
        return json.loads((VECTORS / "records" / vector).read_text(encoding="utf-8")), kept_files_of(vector)
    case = next(case for change_type, case in VALID_CASES if [change_type, case["name"]] == rest)
    return case_document(case), kept_files_of_case(case)


def _modules(files: Mapping[str, bytes]) -> dict[str, bytes]:
    """Every compiled module the vectors hold or ``files`` keep, as a file or in a served bundle, by its digest."""
    found = [path.read_bytes() for path in (VECTORS / "compiler").glob("*.rego")]
    for path, data in files.items():
        if path.endswith(".rego"):
            found.append(data)
        elif path.endswith(".tar.gz"):
            with tarfile.open(fileobj=io.BytesIO(data)) as bundle:
                for member in bundle.getmembers():
                    extracted = bundle.extractfile(member) if member.name.endswith(".rego") else None
                    if extracted is not None:
                        found.append(extracted.read())
    return {digest(data): data for data in found}


def _status_reason(status: str) -> str | None:
    """The status reason a policy answer of ``status``, other than unknown, gives: none for a pass or a failure, and
    the excluding guard for a check that does not apply."""
    return "when_guard_excluded" if status == "not_applicable" else None


def _decided(document: Mapping[str, Any]) -> list[tuple[int, dict[str, Any]]]:
    """Each event of ``document`` the policy evaluator decided over an input it names, by its index."""
    return [
        (index, event)
        for index, event in enumerate(document["events"] or [])
        if (event["provenance"].get("evaluator") or {}).get("engine") == "opa"
        and event["provenance"]["input_digest"] is not None
        and event["evaluation"]["status"] in DECIDED
    ]


def test_the_outcome_check_has_policy_evaluations_to_check() -> None:
    assert sum(len(_decided(_source(name)[0])) for name in SOURCES) > 0


@pytest.mark.parametrize("name", SOURCES)
def test_every_policy_outcome_is_the_one_its_kept_input_gives(
    opa: Path, capabilities: Path, tmp_path: Path, name: str
) -> None:
    document, files = _source(name)
    modules = _modules(files)
    inputs = {ref["digest"]: files[ref["path"]] for ref in document["evidence_refs"] if ref["path"] in files}
    for index, event in _decided(document):
        provenance, evaluation = event["provenance"], event["evaluation"]
        module = tmp_path / f"{provenance['compiled_digest'].removeprefix('sha256:')}.rego"
        module.write_bytes(modules[provenance["compiled_digest"]])
        package = f'iltero.assertions["{event["assertion"]["id"]}"]'
        result = evaluate_with_opa(opa, capabilities, module, package, json.loads(inputs[provenance["input_digest"]]))
        stated = (evaluation["status"], evaluation["policy_reason"], evaluation["observations"])
        assert (result["status"], result["reason"], result["observations"]) == stated, f"events.{index}"
        if result["status"] != "unknown":
            assert evaluation["status_reason"] == _status_reason(result["status"]), f"events.{index}"
