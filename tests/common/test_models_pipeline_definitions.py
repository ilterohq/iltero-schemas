"""Pipeline definitions: the file a CI system runs, as its identity token names it, and the definitions an environment
allows a run's job to come from."""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import TypeAdapter, ValidationError

from iltero_schemas.models.common.pipeline_definitions import (
    MAX_ALLOWED_PIPELINE_DEFINITIONS,
    AllowedPipelineDefinition,
    AllowedPipelineDefinitions,
    PipelineDefinition,
)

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
