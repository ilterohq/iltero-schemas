"""The sample files of runtime checks, the files that are refused, and the cuts and sequences of numbered files."""

from __future__ import annotations

import json
from typing import Any, get_args

import pytest

from iltero_schemas.canonical import canonical_bytes, digest, digest_of
from iltero_schemas.models.common.numbered_files import FileProblem, FileProblemType, read_numbered_file
from iltero_schemas.models.iac.runtime_evaluation_files import EVALUATION_FILES, RuntimeEvaluationFile
from iltero_schemas.vectors.runtime_evaluation_file_cases import (
    FILES,
    INVALID_FILES,
    NUMBERED,
    inputs_of,
    invalid_file_case,
    listing_case,
    sample_files,
    sequence_case,
    split_case,
)
from tests.conftest import VECTORS

SAMPLES = sorted((VECTORS / FILES).glob("*.json"))
SAMPLES = [path for path in SAMPLES if path.name != "digests.json"]
DIGESTS = json.loads((VECTORS / FILES / "digests.json").read_text(encoding="utf-8"))
INVALID = json.loads((VECTORS / INVALID_FILES / "cases.json").read_text(encoding="utf-8"))["cases"]
NUMBERED_CASES = json.loads((VECTORS / NUMBERED / "cases.json").read_text(encoding="utf-8"))["cases"]


def test_there_is_a_sample_file_for_each_runtime_check_record_that_has_an_evaluation() -> None:
    records = sorted((VECTORS / "records" / "iac").glob("*runtime_check*.json"))
    with_evaluations = [
        path.name for path in records if json.loads(path.read_text(encoding="utf-8"))["change"]["evaluations"]["files"]
    ]
    assert [path.name for path in SAMPLES] == with_evaluations
    assert sorted(sample_files()) == with_evaluations


@pytest.mark.parametrize("path", SAMPLES, ids=lambda path: path.name)
def test_a_sample_file_is_the_one_its_digest_names_and_is_read_as_a_file_of_its_list(path: Any) -> None:
    document = json.loads(path.read_text(encoding="utf-8"))
    RuntimeEvaluationFile.model_validate(document)
    assert DIGESTS[path.name] == digest_of(document)
    data = canonical_bytes(document)
    identity = {name: document[name] for name in ("checks_digest", "reading_digest", "run", "unit")}
    read = read_numbered_file(EVALUATION_FILES, identity, data, digest(data), 1)
    assert not isinstance(read, FileProblem)


@pytest.mark.parametrize("case", INVALID, ids=lambda case: case["name"])
def test_a_file_is_read_or_refused_as_its_case_says(case: dict[str, Any]) -> None:
    files = {path.name: json.loads(path.read_text(encoding="utf-8")) for path in SAMPLES}
    assert invalid_file_case({key: value for key, value in case.items() if key != "problem"}, files) == case


def test_the_cases_name_each_kind_of_problem_there_is() -> None:
    kinds = {case["problem"]["type"] for case in INVALID if case["problem"]}
    kinds |= {problem["type"] for case in NUMBERED_CASES if case["kind"] != "split" for problem in case["problems"]}
    assert kinds == set(get_args(FileProblemType))
    assert any(case["problem"] is None for case in INVALID)
    assert [case["name"] for case in INVALID] == [case["name"] for case in inputs_of(INVALID_FILES)]


def test_the_name_of_a_case_says_whether_its_file_is_refused_or_read() -> None:
    refused = [case for case in INVALID if case["problem"]]
    assert all(case["name"].endswith(("refused", "absent")) or "is_found" in case["name"] for case in refused)
    assert all(case["name"].endswith("is_read") for case in INVALID if not case["problem"])


@pytest.mark.parametrize("case", NUMBERED_CASES, ids=lambda case: case["name"])
def test_a_list_is_cut_and_checked_as_its_case_says(case: dict[str, Any]) -> None:
    inputs = {key: value for key, value in case.items() if key not in ("cut_files", "problems")}
    made = {"split": split_case, "sequence": sequence_case, "listing": listing_case}
    assert made[case["kind"]](inputs) == case


def test_5000_evaluations_fill_a_file_and_5001_need_a_second() -> None:
    counts = {
        case["evaluations"]: [each["entries"] for each in case["cut_files"]]
        for case in NUMBERED_CASES
        if case["kind"] == "split" and case["entries_per_file"] is None and case["bytes_per_file"] is None
    }
    assert counts == {0: [], 1: [1], 5000: [5000], 5001: [5000, 1]}


def test_every_sequence_that_is_not_in_order_gives_a_problem_and_the_one_that_is_gives_none() -> None:
    problems = {case["change"]: case["problems"] for case in NUMBERED_CASES if case["kind"] == "sequence"}
    assert problems.pop("none") == []
    assert all(problems.values())
