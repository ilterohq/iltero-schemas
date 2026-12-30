"""Where an evaluation input names a Git branch or tag, for every change type."""

from __future__ import annotations

from typing import Any, get_args, get_origin

from pydantic import BaseModel

from iltero_schemas.models.common.context import AssuranceContext
from iltero_schemas.models.common.context_parts import GitRef
from iltero_schemas.models.common.pipeline_definitions import AllowedPipelineDefinition, PipelineDefinition
from iltero_schemas.models.common.server_held_parts import VerifiedAttestation
from iltero_schemas.redaction.common.git_names import evaluation_input_git_names

# The field of each model that holds a Git reference.
_GIT_REFERENCES: dict[type[BaseModel], str] = {
    GitRef: "name",
    PipelineDefinition: "ref",
    AllowedPipelineDefinition: "ref",
    VerifiedAttestation: "source_ref",
}


def _git_references_in(annotation: Any, at: tuple[str, ...], found: set[tuple[str, ...]]) -> set[tuple[str, ...]]:
    """Every place under ``at`` a value of ``annotation`` may hold a Git reference, an item of a list written ``*``."""
    if isinstance(annotation, type) and issubclass(annotation, BaseModel):
        if annotation in _GIT_REFERENCES:
            found.add((*at, _GIT_REFERENCES[annotation]))
        for name, field in annotation.model_fields.items():
            _git_references_in(field.annotation, (*at, name), found)
        return found
    for part in get_args(annotation):
        _git_references_in(part, (*at, "*") if get_origin(annotation) is list else at, found)
    return found


def _holding(places: set[tuple[str, ...]]) -> dict[str, Any]:
    """A document that holds the text ``main`` at each of ``places``."""
    document: dict[str, Any] = {}
    for place in places:
        node: Any = document
        for key, following in zip(place, (*place[1:], None), strict=True):
            if key == "*":
                node = node[0]
                continue
            node = node.setdefault(key, "main" if following is None else [{}] if following == "*" else {})
    return document


def test_every_place_an_input_can_name_a_git_reference_is_listed() -> None:
    places = _git_references_in(AssuranceContext, (), set())
    assert len(places) > len(_GIT_REFERENCES)
    listed = evaluation_input_git_names(_holding(places))
    assert {tuple("*" if isinstance(key, int) else key for key in place) for place in listed} == places


def test_a_place_that_holds_no_text_is_not_listed() -> None:
    assert evaluation_input_git_names({}) == []
    unknown = {"__unknown": True, "reason": "not_supplied_by_the_server"}
    document = {
        "source": {"ref": None},
        "organization_scope": {"environment": {"allowed_pipeline_definitions": unknown}},
        "verified_source": {"pipeline_definition": {"ref": None}, "job_definition_admitted_by_protected_tag": None},
        "attestation_outcome": unknown,
    }
    assert evaluation_input_git_names(document) == []
