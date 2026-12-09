"""Checking the two layers a build attaches to its image: each reason, and the same answer image admission gives."""

from __future__ import annotations

import dataclasses
import json
from collections.abc import Mapping
from typing import Any, get_args

import pytest

from iltero_schemas.admission import (
    AttachedLayers,
    AttachedLayersReason,
    AttachedLayersRefusedError,
    admit_image,
    check_attached_layers,
)
from iltero_schemas.admission.image.attached_layers import check_build_listed
from iltero_schemas.canonical import digest
from iltero_schemas.models.common.sent_documents import RECORD_LIMITS
from iltero_schemas.models.image.attached_build_record import (
    AttachedBuildRecordError,
    LayerRef,
    read_attached_build_record,
)
from iltero_schemas.statement import MAX_RUN_STATEMENT_BYTES
from iltero_schemas.trust import SigningKey
from iltero_schemas.vectors.vector_admission import ADMISSION_CASES, case_inputs, expectations_of
from iltero_schemas.vectors.vector_trust_sets import RUN_STATEMENT_TRUST_SETS, vector_trust_sets
from tests.server_runs import verify_es256

CASES: dict[str, dict[str, Any]] = {
    case["name"]: case for case in json.loads(ADMISSION_CASES.read_text(encoding="utf-8"))
}
TRUST_SETS = vector_trust_sets(RUN_STATEMENT_TRUST_SETS)
LAYER_REASONS = set(get_args(AttachedLayersReason))


def _check(record: bytes, statement: bytes, trust: Mapping[str, SigningKey]) -> AttachedLayers:
    return check_attached_layers(record, statement, iltero=trust, operator=None, signature_check=verify_es256)


def _layers(name: str) -> tuple[bytes, bytes, Mapping[str, SigningKey]]:
    case = CASES[name]
    _manifest, record, statement = case_inputs(case)
    return record, statement, TRUST_SETS[case["trust_set"]]


def _refusal(record: bytes, statement: bytes, trust: Mapping[str, SigningKey]) -> tuple[str, str]:
    with pytest.raises(AttachedLayersRefusedError) as refused:
        _check(record, statement, trust)
    return refused.value.reason, refused.value.sentence


def test_the_layers_of_an_admitted_build_are_read_with_the_digest_of_the_records_bytes() -> None:
    record, statement, trust = _layers("admitted_by_the_index_digest")
    layers = _check(record, statement, trust)
    expected = CASES["admitted_by_the_index_digest"]["expected"]
    assert layers.record_digest == digest(record) == expected["record_digest"]
    assert layers.statement.key.key_id == expected["key_id"]
    assert layers.record.run.id == expected["run_id"]


def test_a_record_that_is_not_canonical_json_is_unreadable() -> None:
    record, statement, trust = _layers("admitted_by_the_index_digest")
    assert _refusal(record + b" ", statement, trust)[0] == "record_unreadable"


def test_a_statement_no_trusted_key_signed_does_not_verify() -> None:
    record, statement, _trust = _layers("admitted_by_the_index_digest")
    reason, sentence = _refusal(record, statement, {})
    assert reason == "run_statement_not_verified"
    assert sentence.startswith("the run statement does not verify: ")


def test_the_statement_of_another_run_does_not_hold_for_the_record() -> None:
    record, _statement, trust = _layers("admitted_by_the_index_digest")
    other = _layers("record_of_a_run_the_tool_opened")[1]
    reason, sentence = _refusal(record, other, trust)
    assert reason == "run_statement_does_not_hold"
    assert sentence.endswith("the run statement is the statement of another run")


@pytest.mark.parametrize("name", sorted(CASES), ids=str)
def test_the_layers_get_the_answer_image_admission_gives_them(name: str) -> None:
    """Where the manifest names exactly the attached bytes, admission refuses for a layer reason exactly when the check
    of the layers refuses, for the same reason; otherwise the check of the layers holds."""
    case = CASES[name]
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
    try:
        named = read_attached_build_record(manifest, case["image_digest"])
    except AttachedBuildRecordError:
        pytest.skip("the manifest is unreadable, so it names no layers")
    if (named.record, named.run_statement) != (
        LayerRef(digest(record), len(record)),
        LayerRef(digest(statement), len(statement)),
    ):
        pytest.skip("the manifest does not name these bytes as the layers")
    if decision.reason in LAYER_REASONS:
        assert _refusal(record, statement, TRUST_SETS[case["trust_set"]]) == (decision.reason, decision.sentence)
    else:
        assert _check(record, statement, TRUST_SETS[case["trust_set"]]).record_digest == decision.record_digest


def test_every_reason_of_the_layers_is_a_reason_an_admission_vector_gives() -> None:
    assert {case["expected"]["reason"] for case in CASES.values()} >= LAYER_REASONS


def test_a_record_the_model_refuses_is_unreadable() -> None:
    _record, statement, trust = _layers("admitted_by_the_index_digest")
    assert _refusal(b"{}", statement, trust)[0] == "record_unreadable"


def test_layers_larger_than_a_reader_reads_are_refused_before_they_are_hashed() -> None:
    record, statement, trust = _layers("admitted_by_the_index_digest")
    assert _refusal(b" " * (RECORD_LIMITS.max_bytes + 1), statement, trust)[0] == "record_unreadable"
    reason, sentence = _refusal(record, b" " * (MAX_RUN_STATEMENT_BYTES + 1), trust)
    assert (reason, sentence) == (
        "run_statement_not_verified",
        "the run statement does not verify: it is larger than a run statement may be",
    )


def test_a_statement_whose_plan_stage_accepted_no_record_with_the_digest_lists_no_record_that_counts() -> None:
    record, statement, trust = _layers("admitted_by_the_index_digest")
    layers = _check(record, statement, trust)
    verified = layers.statement
    predicate = verified.statement.predicate
    stage = predicate.units[0].stages[0].model_copy(update={"accepted_records": []})
    unit = predicate.units[0].model_copy(update={"stages": [stage]})
    changed = verified.statement.model_copy(update={"predicate": predicate.model_copy(update={"units": [unit]})})
    with pytest.raises(AttachedLayersRefusedError) as refused:
        check_build_listed(layers.record, dataclasses.replace(verified, statement=changed), trust, layers.record_digest)
    assert refused.value.reason == "not_the_record_that_counts"


def test_the_check_of_the_attached_layers_decides_before_the_check_of_the_server() -> None:
    case = CASES["the_check_of_the_attached_layers_decides_before_the_server"]
    assert case["expected"]["reason"] == "not_the_record_that_counts"
    assert case["expectations"]["server"] != CASES["an_earlier_copy_a_later_record_replaced"]["expectations"]["server"]
