"""Checking an evaluation input against the redaction policy its record writes out."""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest

from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.context import AssuranceContext
from iltero_schemas.models.common.evaluation_batches import is_decided_again
from iltero_schemas.models.common.kept_input_reader import read_kept_input_document
from iltero_schemas.models.common.redaction import RedactionPolicyDocument, path_order
from iltero_schemas.models.iac.tool_names import IAC_TOOLS
from iltero_schemas.redaction.common.apply import MAX_CHECKED_DEPTH, RedactionError, redact
from iltero_schemas.redaction.common.git_names import evaluation_input_git_names
from iltero_schemas.redaction.common.policy import BUILT_IN_REDACTION_POLICY, policy_from_document
from iltero_schemas.redaction.common.words import names_by_value_key
from iltero_schemas.redaction.iac import evaluation_inputs
from iltero_schemas.redaction.iac.evaluation_inputs import (
    evaluation_input_reading,
    evaluation_input_redaction_problems,
)
from iltero_schemas.vectors.evaluation_input_redaction_cases import input_of_case, written_shown_settings
from iltero_schemas.vectors.kept_files import kept_files_by_digest
from tests.conftest import VECTORS

CASES = json.loads((VECTORS / "evaluation_input_redaction" / "cases.json").read_text(encoding="utf-8"))["cases"]


def _inputs_of(name: str) -> tuple[CAR, list[dict[str, Any]]]:
    """The record ``name`` and the JSON of each input it kept for the policy evaluator."""
    car = CAR.model_validate(json.loads((VECTORS / "records" / f"{name}.json").read_text(encoding="utf-8")))
    kept = kept_files_by_digest(name)
    documents = []
    for event in car.events_if_listed:
        named = event.provenance.input_digest
        if named is not None and is_decided_again(event):
            read = read_kept_input_document(kept[named], named)
            assert not isinstance(read, str)
            documents.append(read[1])
    return car, documents


@pytest.mark.parametrize("case", CASES, ids=[case["name"] for case in CASES])
def test_every_evaluation_input_redaction_vector_gives_its_anchors_and_problems(case: dict[str, Any]) -> None:
    document = input_of_case(case)
    assert [list(anchor) for anchor in evaluation_input_reading(document).anchors] == case["anchors"]
    assert written_shown_settings(evaluation_input_reading(document).shown_settings) == case["shown_settings"]
    assert [list(place) for place in evaluation_input_git_names(document)] == case["git_names"]
    found = evaluation_input_redaction_problems(RedactionPolicyDocument.model_validate(case["policy"]), document)
    shown = [{"path": list(each.path), "at": each.at, "rule": each.rule} for each in found.problems]
    assert (shown, found.count) == (case["problems"], case["count"])


@pytest.mark.parametrize(
    "name",
    [
        "iac/local_run_scanned",
        "iac/tracked_run_deployed",
        "iac/tracked_run_post_verify",
        "iac/local_run",
        "iac/local_run_postponed_settled",
    ],
)
def test_the_inputs_a_record_keeps_hold_nothing_its_own_policy_would_hide(name: str) -> None:
    car, documents = _inputs_of(name)
    assert documents
    for document in documents:
        assert evaluation_input_redaction_problems(car.redaction_policy, document).count == 0


def test_an_input_nested_deeper_than_a_check_reads_is_refused() -> None:
    car, documents = _inputs_of("iac/local_run")
    deep: Any = "end"
    for _ in range(MAX_CHECKED_DEPTH + 1):
        deep = [deep]
    documents[0]["resource"]["after"]["deep"] = deep
    with pytest.raises(RedactionError, match="nests deeper"):
        evaluation_input_redaction_problems(car.redaction_policy, documents[0])


def test_every_iac_tool_says_where_values_start_in_its_own_data() -> None:
    assert set(evaluation_inputs._TOOL_DATA_ANCHORS) == set(IAC_TOOLS)


def test_a_project_path_is_found_wherever_an_inputs_resource_values_start() -> None:
    values = {"before": {"object_name": "a"}, "after": {"object_name": "b"}}
    document = {
        "resource": {
            **values,
            "object_name": "outside the values",
            "tool_data": {"tool": "terraform", "importing": {"id": "c", "identity": {"object_name": "d"}}},
            "related": [{"resource": None}, {"resource": values}],
        }
    }
    of_the_resource: list[tuple[str | int, ...]] = [
        ("resource", "before"),
        ("resource", "after"),
        ("resource", "tool_data", "importing", "identity"),
        ("resource", "related", 1, "resource", "before"),
        ("resource", "related", 1, "resource", "after"),
    ]
    assert evaluation_input_reading(document).anchors == of_the_resource
    policy = RedactionPolicyDocument(
        id="iltero.redaction", version="1", additional_paths=["object_name"], exempt_paths=[]
    )
    found = evaluation_input_redaction_problems(policy, document)
    assert {each.path for each in found.problems} == {(*place, "object_name") for place in of_the_resource}
    assert found.count == len(of_the_resource)


def test_an_input_redacted_with_its_own_anchors_has_nothing_left_to_hide() -> None:
    _car, documents = _inputs_of("iac/local_run_scanned")
    document = next(each for each in documents if each["resource"]["related"])
    document["resource"]["before"] = {"object_name": "a"}
    document["resource"]["after"]["object_name"] = "b"
    document["resource"]["tool_data"]["importing"] = {"id": "c", "identity": {"object_name": "d"}}
    document["resource"]["related"][0]["resource"]["after"]["object_name"] = "e"
    policy = RedactionPolicyDocument(
        id="iltero.redaction", version="1", additional_paths=["object_name"], exempt_paths=[]
    )
    assert evaluation_input_redaction_problems(policy, document).count == 4
    redacted = redact(
        document,
        [],
        policy_from_document(policy),
        subject="vector",
        anchors=evaluation_input_reading(document).anchors,
        names=[],
    )
    assert evaluation_input_redaction_problems(policy, redacted.tree).count == 0


def test_an_input_whose_branch_holds_a_name_and_a_value_is_kept_whole_by_redaction() -> None:
    _car, documents = _inputs_of("iac/local_run")
    document = documents[0]
    document["source"]["ref"]["name"] = "fix/token=refresh"

    def redacted(**given: Any) -> Any:
        return redact(document, [], BUILT_IN_REDACTION_POLICY, subject="vector", names=[], **given).tree

    assert redacted(git_names=evaluation_input_git_names(document)) == document
    # Without the places of its Git names, the branch is judged as any text is.
    assert redacted()["source"]["ref"]["name"]["reason"] == "deny_key"


def test_a_marker_where_a_git_name_was_is_no_git_name_and_is_kept() -> None:
    _car, documents = _inputs_of("iac/local_run")
    document = documents[0]
    marker = {"__redacted": True, "reason": "value_shape", "present": True, "type": "string"}
    document["source"]["ref"]["name"] = marker
    assert evaluation_input_git_names(document) == []
    assert evaluation_input_redaction_problems(BUILT_IN_REDACTION_POLICY.document(), document).count == 0


def _with_a_credential_in_each_object(value: Any) -> Any:
    """``value`` with a value a rule hides added to every object in it."""
    if isinstance(value, dict):
        changed = {key: _with_a_credential_in_each_object(child) for key, child in value.items()}
        return {**changed, "password": "not-a-real-value"}
    if isinstance(value, list):
        return [_with_a_credential_in_each_object(child) for child in value]
    return value


@pytest.mark.parametrize(
    ("name", "fields"),
    [
        ("iac/local_run_scanned", {"resource", "change", "source"}),
        ("iac/tracked_run_deployed", {"change", "source"}),
        ("iac/tracked_run_post_verify", {"change", "source"}),
    ],
)
def test_checking_each_top_field_of_an_input_finds_what_checking_the_whole_input_finds(
    name: str, fields: set[str]
) -> None:
    _car, documents = _inputs_of(name)
    policy = RedactionPolicyDocument(
        id="iltero.redaction", version="1", additional_paths=["storage_encrypted", "tags"], exempt_paths=[]
    )
    fields_with_problems = set()
    for original in documents:
        for field in original:
            document = copy.deepcopy(original)
            document[field] = _with_a_credential_in_each_object(document[field])
            whole = evaluation_input_redaction_problems(policy, document)
            parts = [evaluation_input_redaction_problems(policy, {key: value}) for key, value in document.items()]
            assert whole.count == sum(part.count for part in parts)
            listed = [problem for part in parts for problem in part.problems]
            listed.sort(key=lambda each: (path_order(each.path), each.at, each.rule))
            assert list(whole.problems) == listed[: len(whole.problems)]
            fields_with_problems |= {problem.path[0] for problem in whole.problems}
    assert fields <= fields_with_problems


def test_no_field_at_the_top_of_an_input_names_another_as_a_credential() -> None:
    """A rule that reads a name written beside a value never joins two top fields, so each can be checked alone."""
    assert names_by_value_key(dict.fromkeys(AssuranceContext.model_fields, "DB_PASSWORD")) == {}
