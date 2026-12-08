"""Pipeline definitions: the file a CI system runs, as its identity token names it, and the definitions an environment
allows a run's job to come from."""

from __future__ import annotations

import json
from typing import Any

import pytest
from pydantic import TypeAdapter, ValidationError

from iltero_schemas.models.common.pipeline_definitions import (
    MAX_ALLOWED_PIPELINE_DEFINITIONS,
    AllowedPipelineDefinition,
    AllowedPipelineDefinitions,
    PipelineDefinition,
    definition_allowed,
)
from tests.conftest import VECTORS

BY_REFERENCE = {
    "repository": "acme/infra",
    "path": ".github/workflows/deploy.yml",
    "ref": "refs/heads/main",
    "commit": None,
}
BY_COMMIT = {**BY_REFERENCE, "ref": None, "commit": "a" * 40}
ALLOWED_LIST: TypeAdapter[list[AllowedPipelineDefinition]] = TypeAdapter(AllowedPipelineDefinitions)


def test_a_pipeline_definition_names_its_commit_and_the_git_reference_it_was_read_at_when_there_is_one() -> None:
    assert PipelineDefinition.model_validate({**BY_REFERENCE, "commit": "a" * 40}).ref == "refs/heads/main"
    assert PipelineDefinition.model_validate(BY_COMMIT).ref is None
    with pytest.raises(ValidationError, match="Input should be a valid string"):
        PipelineDefinition.model_validate(BY_REFERENCE)


def test_a_pipeline_definitions_path_is_relative_to_its_repository() -> None:
    for path in ("/.github/workflows/deploy.yml", "../deploy.yml", "C:/deploy.yml"):
        with pytest.raises(ValidationError, match="relative path"):
            PipelineDefinition.model_validate({**BY_COMMIT, "path": path})


def test_an_allowed_pipeline_definition_names_exactly_one_of_a_git_reference_or_a_commit() -> None:
    assert AllowedPipelineDefinition.model_validate(BY_REFERENCE).commit is None
    assert AllowedPipelineDefinition.model_validate(BY_COMMIT).ref is None
    for both_or_neither in ({**BY_REFERENCE, "commit": "a" * 40}, {**BY_REFERENCE, "ref": None}):
        with pytest.raises(ValidationError, match="names exactly one of a Git reference or a commit"):
            AllowedPipelineDefinition.model_validate(both_or_neither)


@pytest.mark.parametrize(
    "entries",
    [[BY_REFERENCE, BY_COMMIT], [BY_COMMIT, BY_COMMIT], [{**BY_COMMIT, "repository": "acme/z"}, BY_COMMIT]],
    ids=["a reference before a commit", "an entry twice", "repositories out of order"],
)
def test_a_list_of_allowed_pipeline_definitions_is_sorted_each_entry_once(entries: list[dict[str, Any]]) -> None:
    with pytest.raises(ValidationError, match="sorted by repository, path, Git reference and commit, each entry once"):
        ALLOWED_LIST.validate_python(entries)


def test_an_empty_list_of_allowed_pipeline_definitions_is_read_and_the_list_is_bounded() -> None:
    assert ALLOWED_LIST.validate_python([]) == []
    assert len(ALLOWED_LIST.validate_python([BY_COMMIT, BY_REFERENCE])) == 2
    many = [{**BY_COMMIT, "commit": f"{index:040x}"} for index in range(MAX_ALLOWED_PIPELINE_DEFINITIONS + 1)]
    with pytest.raises(ValidationError, match="at most"):
        ALLOWED_LIST.validate_python(many)


STARTER = "ILT.COMMON.CHANGE.SOURCE.JOB_RAN_FROM_AN_ALLOWED_PIPELINE_DEFINITION"
STARTER_CASES = [
    case
    for case in json.loads((VECTORS / "evaluation" / "cases.json").read_text(encoding="utf-8"))
    if case["assertion"] == STARTER and case["expected"]["status"] in ("pass", "fail")
]


def test_the_starters_evaluation_vectors_hold_a_pass_and_a_fail_of_every_kind() -> None:
    assert len(STARTER_CASES) == 10
    assert {case["expected"]["status"] for case in STARTER_CASES} == {"pass", "fail"}


@pytest.mark.parametrize("case", STARTER_CASES, ids=[case["name"] for case in STARTER_CASES])
def test_definition_allowed_agrees_with_the_starters_evaluation_vectors(case: dict[str, Any]) -> None:
    source = case["input"]["verified_source"]
    entries = case["input"]["organization_scope"]["environment"]["allowed_pipeline_definitions"]
    admitted = source["job_definition_admitted_by_protected_tag"]
    found = definition_allowed(
        PipelineDefinition.model_validate(source["job_definition"]),
        None if admitted is None else AllowedPipelineDefinition.model_validate(admitted),
        [AllowedPipelineDefinition.model_validate(entry) for entry in entries],
    )
    assert found == (case["expected"]["status"] == "pass")


def test_a_definition_admitted_by_a_protected_tag_is_allowed_only_when_the_admitting_branch_is_listed() -> None:
    tag = PipelineDefinition.model_validate({**BY_REFERENCE, "ref": "refs/tags/v1", "commit": "a" * 40})
    admitting = AllowedPipelineDefinition.model_validate(BY_REFERENCE)
    other = AllowedPipelineDefinition.model_validate({**BY_REFERENCE, "ref": "refs/heads/release"})
    assert definition_allowed(tag, admitting, [admitting])
    assert not definition_allowed(tag, admitting, [other])
    assert not definition_allowed(tag, None, [admitting])
    assert not definition_allowed(tag, admitting, [])
