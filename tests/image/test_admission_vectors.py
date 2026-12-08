"""The admission decision vectors: each case gives the decision it records, and together they give every reason."""

from __future__ import annotations

import json
from typing import Any

import pytest

from iltero_schemas.admission import ADMISSION_REASONS, admit_image, expectations_digest
from iltero_schemas.canonical import digest
from iltero_schemas.models.image.attached_build_record import read_attached_build_record
from iltero_schemas.vectors.vector_admission import ADMISSION_CASES, case_inputs, expectations_of
from iltero_schemas.vectors.vector_trust_sets import RUN_STATEMENT_TRUST_SETS, vector_trust_sets
from tests.server_runs import verify_es256

CASES: list[dict[str, Any]] = json.loads(ADMISSION_CASES.read_text(encoding="utf-8"))
TRUST_SETS = vector_trust_sets(RUN_STATEMENT_TRUST_SETS)
FIELDS = [
    "admitted",
    "reason",
    "sentence",
    "image_digest",
    "expectations_digest",
    "run_id",
    "record_digest",
    "key_id",
    "run_ended_at",
    "matched",
]


@pytest.mark.parametrize("case", CASES, ids=lambda case: case["name"])
def test_each_case_gives_the_decision_it_records(case: dict[str, Any]) -> None:
    manifest, record, statement = case_inputs(case)
    decision = admit_image(
        case["image_digest"],
        manifest,
        record,
        statement,
        expectations_of(case["expectations"]),
        iltero=TRUST_SETS[case["trust_set"]],
        operator=None,
        signature_check=verify_es256,
    )
    assert {field: getattr(decision, field) for field in FIELDS} == case["expected"]
    assert list(case["expected"]) == FIELDS


def test_every_admission_reason_has_a_vector_case() -> None:
    assert {case["expected"]["reason"] for case in CASES} == set(ADMISSION_REASONS)


def test_the_cases_hold_two_admits_one_of_each_kind_of_image_and_one_that_names_nothing_open() -> None:
    admitted = [case for case in CASES if case["expected"]["admitted"]]
    assert sorted(case["expected"]["matched"] for case in admitted) == ["image", "image", "platform_image"]
    assert any(case["expectations"]["required_assertions"] is None for case in admitted)
    assert any(case["expectations"]["allowed_pipeline_definitions"] is None for case in admitted)


def test_a_case_that_fails_two_checks_is_decided_by_the_first() -> None:
    (case,) = (each for each in CASES if each["name"] == "the_first_failing_check_decides")
    assert case["expected"]["reason"] == "source_not_allowed"
    other = next(each for each in CASES if each["name"] == "build_whose_checks_were_not_all_met")
    assert other["expected"]["reason"] == "verdict_not_met"
    assert case["record"] == other["record"]


def test_each_case_records_the_digest_of_its_expectations() -> None:
    for case in CASES:
        assert case["expected"]["expectations_digest"] == expectations_digest(expectations_of(case["expectations"]))


def test_each_case_but_one_attaches_the_record_and_the_statement_its_manifest_names() -> None:
    mismatched = []
    for case in CASES:
        manifest, record, statement = case_inputs(case)
        try:
            read = read_attached_build_record(manifest, case["image_digest"])
        except ValueError:
            continue
        if (read.record.digest, read.run_statement.digest) != (digest(record), digest(statement)):
            mismatched.append(case["name"])
    assert mismatched == ["record_that_is_not_the_layer_the_manifest_names"]


def test_a_case_names_its_record_by_a_vector_or_holds_it_but_never_both() -> None:
    for case in CASES:
        assert ("record_vector" in case) != ("record" in case)
