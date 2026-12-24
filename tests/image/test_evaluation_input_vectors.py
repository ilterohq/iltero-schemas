"""The evaluation input conformance cases: each names a sample image record, the edits that break it, what the server
served, and either the parts that are the pipeline's word, the reason the inputs of a stage cannot be worked out, or the
error of a call that names another run, unit or stage."""

from __future__ import annotations

import base64
import json
from typing import Any

import pytest

from iltero_schemas.change_types.image.evaluation_input import EVALUATION_INPUT_PROBLEMS, NotBuilt, StageInputs
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.json_of import json_of
from iltero_schemas.models.common.unknown_markers import NotSuppliedByTheServer
from iltero_schemas.statement.payload import served_part_digest
from iltero_schemas.vectors.evaluation_input_cases import digests_the_record_names, run_case, served_of
from iltero_schemas.vectors.kept_files import kept_files_of
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.reader_files import reader_kept_files

CASES: list[dict[str, Any]] = json.loads(
    (VECTORS / "evaluation_inputs" / "image" / "cases.json").read_text(encoding="utf-8")
)


@pytest.mark.parametrize("case", CASES, ids=[case["name"] for case in CASES])
def test_the_inputs_of_a_stage_are_what_the_case_says(case: dict[str, object]) -> None:
    expect = case["expect"]
    assert isinstance(expect, dict)
    if "error" in expect:
        with pytest.raises(RuntimeError) as raised:
            run_case(case)
        assert str(raised.value) == expect["error"]
        return
    result = run_case(case)
    if "built" in expect:
        assert isinstance(result, StageInputs)
        assert sorted(result.parts_by_the_pipelines_word) == expect["parts_by_the_pipelines_word"]
        expected = expect["input_digests"]
        assert expected == digests_the_record_names(case)
        rebuilt = {key: result.digest_of(*key.split("@")) for key in expected}
        assert (rebuilt == expected) is expect["input_digests_match_the_record"]
    else:
        assert isinstance(result, NotBuilt)
        assert (str(result.reason), result.where) == (expect["reason"], expect["where"])


def test_every_reason_an_input_cannot_be_worked_out_has_a_case() -> None:
    named = {str(case["expect"]["reason"]) for case in CASES if "reason" in case["expect"]}
    assert named == {reason.value for reason in EVALUATION_INPUT_PROBLEMS}


def test_the_case_names_are_each_used_once() -> None:
    names = [case["name"] for case in CASES]
    assert len(names) == len(set(names))


def _signed_served_parts(vector: str, stage: str) -> dict[str, str | None]:
    envelope = json.loads((VECTORS / "run_statements" / vector).read_bytes())
    statement = json.loads(base64.b64decode(envelope["payload"]))
    unit = statement["predicate"]["units"][0]
    return dict(next(each for each in unit["stages"] if each["stage"] == stage)["served_parts"])


def test_the_parts_a_case_copies_from_the_kept_input_are_the_digests_the_run_statement_signs() -> None:
    checked = 0
    for case in CASES:
        unedited = not case["record_set"] and not case["served_set"] and case["served"] == "kept"
        has_statement = (VECTORS / "run_statements" / case["vector"]).exists()
        if not unedited or not has_statement or "built" not in case["expect"]:
            continue
        document = json.loads((VECTORS / "records" / case["vector"]).read_bytes())
        car = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
        served = served_of(
            car,
            reader_kept_files(document, kept_files_of(case["vector"].removesuffix(".json"))),
            Stage(case["stage"]),
            {},
        )
        assert served is not None
        signed = _signed_served_parts(case["vector"], case["stage"])
        for part in ("approvals", "commit_review", "evaluations", "attestation_outcome"):
            value = getattr(served, part)
            held = (
                None
                if value is None or isinstance(value, NotSuppliedByTheServer)
                else served_part_digest(json_of(value))
            )
            assert held == signed[part], (case["name"], part)
        checked += 1
    assert checked >= 5
