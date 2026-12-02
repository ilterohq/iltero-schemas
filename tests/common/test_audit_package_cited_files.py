"""The files a record cites, checked against the files an audit package holds."""

from __future__ import annotations

import json
from typing import Any

import pytest

from iltero_schemas.audit_package import CITED_FILE_PROBLEMS
from iltero_schemas.vectors.audit_package_run_inputs import cited_files_of, sample_record
from tests.conftest import VECTORS

CASES = json.loads((VECTORS / "audit_package_runs" / "cases.json").read_text(encoding="utf-8"))


def _cited(left_out: Any = (), **changed: dict[str, Any]) -> dict[str, Any]:
    return cited_files_of({"left_out": left_out, "changed": changed})


def _paths() -> list[str]:
    return list(dict.fromkeys(ref.path for ref in sample_record().evidence_refs))


def test_a_cited_file_in_the_package_with_the_digest_and_size_the_record_names_is_no_problem() -> None:
    found = _cited()
    assert found["problems"] == [] and found["not_packaged"] == []


def test_a_cited_file_with_another_digest_is_not_the_file_the_record_names() -> None:
    path = _paths()[0]
    found = _cited(**{path: {"digest": "sha256:" + "1" * 64}})
    assert [(p["reason"], p["path"]) for p in found["problems"]] == [("cited_file_differs", path)]
    assert found["problems"][0]["reason"] in CITED_FILE_PROBLEMS


def test_a_cited_file_with_another_size_is_not_the_file_the_record_names() -> None:
    path = _paths()[0]
    assert [p["path"] for p in _cited(**{path: {"size": 1}})["problems"]] == [path]


def test_a_cited_file_the_package_does_not_hold_is_given_as_the_record_names_it_and_is_no_problem() -> None:
    everything = cited_files_of({"left_out": "all", "changed": {}})
    assert everything["problems"] == []
    by_path = {ref.path: ref for ref in sample_record().evidence_refs}
    assert [(f["path"], f["digest"], f["size"]) for f in everything["not_packaged"]] == [
        (path, by_path[path].digest, by_path[path].size_bytes) for path in _paths()
    ]


def test_a_cited_file_is_looked_for_under_its_runs_folder() -> None:
    path = _paths()[0]
    left = [file["path"] for file in cited_files_of({"left_out": [path], "changed": {}})["not_packaged"]]
    assert left == [path]


def test_the_listing_of_the_files_not_held_is_each_path_digest_and_size_separated_by_commas() -> None:
    found = cited_files_of({"left_out": _paths()[:2], "changed": {}})
    first, second = found["not_packaged"]
    assert (
        found["listing"]
        == f"{first['path']} {first['digest']} {first['size']}, {second['path']} {second['digest']} {second['size']}"
    )


@pytest.mark.parametrize("case", CASES["cited_files"], ids=lambda case: case["name"])
def test_the_vectors_give_the_problems_and_the_missing_files_of_each_cited_files_case(case: dict[str, Any]) -> None:
    assert {k: case[k] for k in ("problems", "not_packaged", "listing")} == cited_files_of(case)
