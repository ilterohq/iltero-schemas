"""The kept attestation check's conformance cases: each names an image build record, the values it sets in it, the
attestation its reader is given and the problems ``kept_attestation_problems`` lists."""

from __future__ import annotations

import base64
import copy
import dataclasses
import json
from typing import Any

import pytest

from iltero_schemas.canonical import digest
from iltero_schemas.change_types.image.build import ImageBuild
from iltero_schemas.change_types.image.kept_attestation import kept_attestation_problems
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.vectors.kept_files import kept_files_of
from iltero_schemas.vectors.plans import set_pointer
from iltero_schemas.vectors.reader_files import reader_kept_files
from iltero_schemas.vectors.record_cases import case_document
from tests.conftest import VECTORS

CASES: list[dict[str, Any]] = json.loads(
    (VECTORS / "kept_attestations" / "image" / "cases.json").read_text(encoding="utf-8")
)


def _given(case: dict[str, Any], kept: bytes) -> bytes | None:
    """The attestation the reader is given: the one the record kept, none, or the kept bundle with the values of
    ``set_statement`` changed in the statement it carries and those of ``set_bundle`` changed in the bundle (both by
    JSON Pointer)."""
    given = case["attestation"]
    if given == "kept":
        return kept
    if given == "none":
        return None
    bundle = json.loads(kept)
    statement = json.loads(base64.b64decode(bundle["dsseEnvelope"]["payload"]))
    for pointer, value in given["set_statement"].items():
        set_pointer(statement, pointer, copy.deepcopy(value))
    bundle["dsseEnvelope"]["payload"] = base64.b64encode(json.dumps(statement).encode("utf-8")).decode("ascii")
    for pointer, value in given["set_bundle"].items():
        set_pointer(bundle, pointer, copy.deepcopy(value))
    return json.dumps(bundle, indent=2).encode("utf-8")


def _problems(case: dict[str, Any]) -> list[list[str]]:
    """What the check lists for ``case``: its record with ``set`` applied, read without its integrity checks, and the
    attestation it is given, under the digest its register entry names; with ``register_follows``, that entry names
    the given bytes' digest and size."""
    document = json.loads((VECTORS / "records" / case["vector"]).read_text(encoding="utf-8"))
    files = reader_kept_files(document, kept_files_of(case["vector"]))
    ((named, kept),) = files.attestations.items()
    for pointer, value in case["set"].items():
        set_pointer(document, pointer, copy.deepcopy(value))
    data = _given(case, kept)
    if isinstance(case["attestation"], dict) and case["attestation"]["register_follows"]:
        assert data is not None
        entry = next(ref for ref in document["evidence_refs"] if ref["digest"] == named)
        entry.update(digest=digest(data), size_bytes=len(data))
        entry["source"] = {**entry["source"], "digest": digest(data)}
        named = digest(data)
    files = dataclasses.replace(files, attestations={} if data is None else {named: data})
    car = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    assert isinstance(car.change, ImageBuild)
    return [list(problem) for problem in kept_attestation_problems(car, car.change, files)]


@pytest.mark.parametrize("case", CASES, ids=[case["name"] for case in CASES])
def test_the_kept_attestation_check_lists_the_problems_each_case_names(case: dict[str, Any]) -> None:
    assert case["attestation"] in ("kept", "none") or set(case["attestation"]) == {
        "set_bundle",
        "set_statement",
        "register_follows",
    }
    assert _problems(case) == case["problems"]


def test_a_build_that_keeps_no_attestation_has_no_problem_with_one() -> None:
    case = next(
        case
        for case in json.loads((VECTORS / "records_valid" / "image" / "cases.json").read_text(encoding="utf-8"))
        if case["name"] == "image_build_with_no_tag_no_build_commit_and_no_attestation"
    )
    car = CAR.model_validate(case_document(case))
    assert isinstance(car.change, ImageBuild)
    files = reader_kept_files(case_document(case), kept_files_of(case["vector"]))
    assert files.attestations == {}
    assert kept_attestation_problems(car, car.change, files) == []
