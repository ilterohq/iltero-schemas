"""A record lists its evidence register in order of its entries' paths, compared as bytes of their UTF-8 text, each path
once; a record package lists its own paths in that order, and any other order is refused."""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest
from pydantic import ValidationError

from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.register_order import (
    REGISTER_OUT_OF_ORDER,
    REGISTER_REPEATS_A_PATH,
    has_a_repeated_path,
    is_in_register_order,
    register_order_key,
)
from iltero_schemas.statement import package_record, unpackaged_record
from iltero_schemas.vectors.vector_run_statements import PACKAGED_RECORD, UNPACKAGED_RECORD
from tests.common.test_statement_packaged import _document, _moved
from tests.conftest import VECTORS, documents

RECORD = "iac/local_run_runtime_check_empty_reading.json"
PACKAGED = {SKIP_INTEGRITY_CHECKS: True}


def _record() -> dict[str, Any]:
    return _document(RECORD)


def test_a_register_in_order_of_its_paths_is_accepted() -> None:
    CAR.model_validate(_record())


def test_a_register_out_of_order_of_its_paths_is_refused() -> None:
    document = _record()
    document["evidence_refs"][0], document["evidence_refs"][1] = (
        document["evidence_refs"][1],
        document["evidence_refs"][0],
    )
    with pytest.raises(ValidationError, match=REGISTER_OUT_OF_ORDER):
        CAR.model_validate(document)
    with pytest.raises(ValidationError, match=REGISTER_OUT_OF_ORDER):
        CAR.model_validate(document, context=PACKAGED)


def test_a_register_that_repeats_a_path_is_refused_as_uploaded() -> None:
    document = _record()
    entry = copy.deepcopy(document["evidence_refs"][0])
    entry["ref_id"] = "a-second-name-for-the-first-file"
    document["evidence_refs"].insert(1, entry)
    with pytest.raises(ValidationError, match=REGISTER_REPEATS_A_PATH):
        CAR.model_validate(document)


def test_paths_are_ordered_by_the_bytes_of_their_utf_8_text() -> None:
    # In UTF-16 order "\U00010000" sorts before "￿"; in UTF-8 bytes it sorts after.
    assert is_in_register_order(["a", "b", "￿", "\U00010000"], lambda path: (path, ""))
    assert not is_in_register_order(["\U00010000", "￿"], lambda path: (path, ""))
    assert register_order_key("a/b", "") < register_order_key("a0", "")
    assert has_a_repeated_path(["a", "b", "a"]) and not has_a_repeated_path(["a", "b"])


def test_a_packaged_record_whose_entries_of_one_path_are_not_in_order_of_their_names_is_refused() -> None:
    document = _document(PACKAGED_RECORD)
    refs = document["evidence_refs"]
    paths = [ref["path"] for ref in refs]
    shared = next(path for path in paths if paths.count(path) > 1)
    tied = [i for i, path in enumerate(paths) if path == shared]
    assert len(tied) > 1
    refs[tied[0]], refs[tied[-1]] = refs[tied[-1]], refs[tied[0]]
    with pytest.raises(ValidationError, match=REGISTER_OUT_OF_ORDER):
        CAR.model_validate(document, context=PACKAGED)


def test_a_packaged_record_lists_its_register_in_order_of_its_new_paths() -> None:
    car = CAR.model_validate(_document(UNPACKAGED_RECORD))
    packaged = package_record(car, _moved(UNPACKAGED_RECORD)).record
    paths = [ref.path for ref in packaged.evidence_refs]
    assert is_in_register_order(packaged.evidence_refs, lambda ref: (ref.path, ref.ref_id))
    assert paths != [ref.path for ref in car.evidence_refs]


def test_a_record_unpackaged_again_lists_its_register_as_the_record_it_came_from_does() -> None:
    car = CAR.model_validate(_document(UNPACKAGED_RECORD))
    result = package_record(car, _moved(UNPACKAGED_RECORD))
    assert [ref.ref_id for ref in unpackaged_record(result.record, result.unpackaged_paths).evidence_refs] == [
        ref.ref_id for ref in car.evidence_refs
    ]


@pytest.mark.parametrize("path", sorted(documents("records")), ids=lambda path: path.name)
def test_every_record_vector_lists_its_register_in_order_of_its_paths(path: Any) -> None:
    refs = json.loads(path.read_text(encoding="utf-8"))["evidence_refs"]
    assert is_in_register_order(refs, lambda ref: (ref["path"], ref["ref_id"]))


def test_a_refused_record_vector_holds_each_register_order_case() -> None:
    cases = json.loads((VECTORS / "records_invalid" / "iac" / "cases.json").read_text(encoding="utf-8"))
    messages = {case.get("message") for case in cases}
    assert {REGISTER_OUT_OF_ORDER, REGISTER_REPEATS_A_PATH} <= messages
