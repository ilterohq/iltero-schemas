"""What an admission check expects of a build: required fields, at least one source, and a canonical digest."""

from __future__ import annotations

import json
from typing import Any

import pytest
from pydantic import ValidationError

from iltero_schemas.admission import AdmissionExpectations, AllowedSource, expectations_digest
from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.models.common.pipeline_definitions import AllowedPipelineDefinition

SOURCE = AllowedSource(ci_provider="github_actions", ci_instance="github.com", repository_id="7001")
ANOTHER_SOURCE = AllowedSource(ci_provider="github_actions", ci_instance="github.com", repository_id="7002")
DEFINITION = AllowedPipelineDefinition.model_validate(
    {"repository": "acme/app", "path": ".github/workflows/build.yml", "ref": "refs/heads/main", "commit": None}
)
ANOTHER_DEFINITION = AllowedPipelineDefinition.model_validate(
    {"repository": "acme/app", "path": ".github/workflows/release.yml", "ref": None, "commit": "a" * 40}
)
ASSERTIONS = ["sha256:" + "b" * 64, "sha256:" + "a" * 64]
EXPECTATIONS = AdmissionExpectations(
    server="iltero.example",
    organization_id="c4b2a9e1-3f58-4d6a-b7c0-1e8d5a2f9c46",
    allowed_sources=frozenset({SOURCE, ANOTHER_SOURCE}),
    allowed_pipeline_definitions=frozenset({DEFINITION, ANOTHER_DEFINITION}),
    required_assertions=frozenset(ASSERTIONS),
    require_policy_results_decided_again=True,
)


def _with(**fields: Any) -> AdmissionExpectations:
    """The expectations of ``EXPECTATIONS`` with ``fields`` changed, read again by the model."""
    return AdmissionExpectations.model_validate({**dict(EXPECTATIONS), **fields})


def test_expectations_allow_at_least_one_source() -> None:
    with pytest.raises(ValidationError, match="an admission check allows at least one source repository"):
        _with(allowed_sources=frozenset())


def test_every_field_of_the_expectations_is_required() -> None:
    assert all(field.is_required() for field in AdmissionExpectations.model_fields.values())
    assert list(AdmissionExpectations.model_fields) == [
        "server",
        "organization_id",
        "allowed_sources",
        "allowed_pipeline_definitions",
        "required_assertions",
        "require_policy_results_decided_again",
    ]
    with pytest.raises(ValidationError, match="Field required"):
        AdmissionExpectations.model_validate({"server": "iltero.example"})


def test_a_flag_that_is_not_a_boolean_is_refused() -> None:
    for flag in (1, "true", None):
        with pytest.raises(ValidationError, match="valid boolean"):
            _with(require_policy_results_decided_again=flag)


def test_an_unknown_field_is_refused() -> None:
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        _with(allow_everything=True)


def test_an_empty_list_of_definitions_or_assertions_is_not_the_same_as_none() -> None:
    emptied = _with(allowed_pipeline_definitions=frozenset(), required_assertions=frozenset())
    assert (emptied.allowed_pipeline_definitions, emptied.required_assertions) == (frozenset(), frozenset())
    assert _with(allowed_pipeline_definitions=None).allowed_pipeline_definitions is None
    assert _with(required_assertions=None).required_assertions is None
    with pytest.raises(ValidationError, match="Field required"):
        AdmissionExpectations.model_validate(
            {key: value for key, value in dict(EXPECTATIONS).items() if key != "required_assertions"}
        )


def test_a_digest_a_server_name_and_an_organization_are_checked_for_their_shape() -> None:
    for fields in (
        {"required_assertions": ["not a digest"]},
        {"server": "Not A Host"},
        {"organization_id": "acme"},
    ):
        with pytest.raises(ValidationError):
            _with(**fields)


def test_expectations_are_read_from_json_with_lists_for_sets() -> None:
    document = {
        "server": "iltero.example",
        "organization_id": "c4b2a9e1-3f58-4d6a-b7c0-1e8d5a2f9c46",
        "allowed_sources": [{"ci_provider": "github_actions", "ci_instance": "github.com", "repository_id": "7001"}],
        "allowed_pipeline_definitions": None,
        "required_assertions": None,
        "require_policy_results_decided_again": False,
    }
    read = AdmissionExpectations.model_validate_json(json.dumps(document))
    assert read.allowed_sources == frozenset({SOURCE})
    emptied = AdmissionExpectations.model_validate_json(
        json.dumps({**document, "allowed_pipeline_definitions": [], "required_assertions": []})
    )
    assert (emptied.allowed_pipeline_definitions, emptied.required_assertions) == (frozenset(), frozenset())


def test_the_expectations_digest_is_canonical() -> None:
    expected = canonical_bytes(
        {
            "server": "iltero.example",
            "organization_id": "c4b2a9e1-3f58-4d6a-b7c0-1e8d5a2f9c46",
            "allowed_sources": [
                {"ci_provider": "github_actions", "ci_instance": "github.com", "repository_id": "7001"},
                {"ci_provider": "github_actions", "ci_instance": "github.com", "repository_id": "7002"},
            ],
            "allowed_pipeline_definitions": [
                {
                    "repository": "acme/app",
                    "path": ".github/workflows/build.yml",
                    "ref": "refs/heads/main",
                    "commit": None,
                },
                ANOTHER_DEFINITION.model_dump(mode="json"),
            ],
            "required_assertions": ["sha256:" + "a" * 64, "sha256:" + "b" * 64],
            "require_policy_results_decided_again": True,
        }
    )
    assert expectations_digest(EXPECTATIONS) == digest(expected)


def test_the_expectations_digest_does_not_depend_on_the_order_of_a_set() -> None:
    again = _with(
        allowed_sources=frozenset({ANOTHER_SOURCE, SOURCE}),
        required_assertions=frozenset(sorted(EXPECTATIONS.required_assertions or ())),
    )
    assert expectations_digest(again) == expectations_digest(EXPECTATIONS)


def test_the_expectations_digest_tells_an_open_field_from_an_empty_one() -> None:
    open_ones = _with(allowed_pipeline_definitions=None, required_assertions=None)
    empty = _with(allowed_pipeline_definitions=frozenset(), required_assertions=frozenset())
    assert len({expectations_digest(each) for each in (EXPECTATIONS, open_ones, empty)}) == 3


@pytest.mark.parametrize(
    "changed",
    [
        {"server": "other.example"},
        {"organization_id": "d5c3b0f2-4a69-4e7b-8c11-2f9e6b3a0d57"},
        {"allowed_sources": frozenset({SOURCE})},
        {"allowed_pipeline_definitions": frozenset({DEFINITION})},
        {"required_assertions": frozenset({"sha256:" + "a" * 64})},
        {"require_policy_results_decided_again": False},
    ],
    ids=["server", "organization", "sources", "definitions", "assertions", "decided again"],
)
def test_the_expectations_digest_changes_with_each_field(changed: dict[str, Any]) -> None:
    assert expectations_digest(_with(**changed)) != expectations_digest(EXPECTATIONS)
