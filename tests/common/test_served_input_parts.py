"""The parts of an evaluation input that only the server holds are the ones the server served the stage."""

from __future__ import annotations

import json
from typing import Any

import pytest

from iltero_schemas.models.common.context import AssuranceContext
from iltero_schemas.models.common.kept_input_reader import read_kept_input
from iltero_schemas.models.common.served_input_parts import served_input_part_problems
from iltero_schemas.profiles.stage import SERVER_HELD_PARTS
from iltero_schemas.vectors.kept_files import kept_files_by_digest
from tests.conftest import VECTORS


def _inputs(name: str) -> list[AssuranceContext]:
    document = json.loads((VECTORS / "records" / name).read_bytes())
    files = kept_files_by_digest(name)
    found = []
    for event in document["events"]:
        named = event["provenance"]["input_digest"]
        context = read_kept_input(files[named], named) if named in files else None
        if isinstance(context, AssuranceContext):
            found.append(context)
    return found


DEPLOYED = _inputs("iac/tracked_run_deployed.json")
BUILD = _inputs("image/tracked_run_build.json")
WITHOUT_REPLY = _inputs("iac/tracked_run_deployed_without_server_reply.json")
SENTENCE = "names an evaluation input whose {part} is not the one the server served the stage"


def _carrying(contexts: list[AssuranceContext], part: str) -> AssuranceContext:
    return next(context for context in contexts if getattr(context, part, None) is not None)


def _served(context: AssuranceContext) -> dict[str, Any]:
    """What the server served the stage: each part the input carries, as the input carries it."""
    document = context.model_dump(mode="json", by_alias=True)
    return {part: document[part] for part in SERVER_HELD_PARTS if document.get(part) is not None}


def test_an_input_holding_what_the_server_served_holds() -> None:
    for context in [*DEPLOYED, *BUILD]:
        assert served_input_part_problems(context, _served(context)) == []


@pytest.mark.parametrize("part", ["approvals", "commit_review", "verified_source", "apply_job_details"])
def test_a_part_that_is_not_the_one_served_is_refused(part: str) -> None:
    context = _carrying(DEPLOYED, part)
    served = _served(context)
    served[part] = {"another": "value"}
    assert served_input_part_problems(context, served) == [SENTENCE.format(part=part)]


def test_the_evaluations_part_is_compared() -> None:
    context = _carrying(WITHOUT_REPLY, "evaluations")
    served = _served(context)
    served["evaluations"] = []
    assert served_input_part_problems(context, served) == [SENTENCE.format(part="evaluations")]


def test_the_attestation_outcome_is_compared() -> None:
    context = _carrying(BUILD, "attestation_outcome")
    served = _served(context)
    served["attestation_outcome"] = {"outcome": "verified"}
    assert served_input_part_problems(context, served) == [SENTENCE.format(part="attestation_outcome")]


def test_a_part_the_server_served_none_of_holds_the_marker() -> None:
    context = _carrying(WITHOUT_REPLY, "approvals")
    assert served_input_part_problems(context, {}) == []


def test_a_part_the_server_served_none_of_may_not_hold_a_value() -> None:
    context = _carrying(DEPLOYED, "approvals")
    served = _served(context)
    del served["approvals"]
    assert served_input_part_problems(context, served) == [SENTENCE.format(part="approvals")]


def test_each_part_that_differs_is_listed_in_the_order_of_the_part_names() -> None:
    context = _carrying(DEPLOYED, "apply_job_details")
    assert served_input_part_problems(context, {}) == [
        SENTENCE.format(part=part)
        for part in sorted(SERVER_HELD_PARTS)
        if getattr(context, part, None) is not None
        and not type(getattr(context, part)).__name__.startswith("NotSupplied")
    ]


def test_a_run_the_tool_opened_checks_nothing() -> None:
    for context in [*DEPLOYED, *BUILD]:
        assert served_input_part_problems(context, None) == []
