"""Whose an assertion is (``assertion_origin``), against the vectors in ``assertion_origins/``: Iltero's only when it is
the document this contract ships, with its module."""

from __future__ import annotations

import copy
import json
import re
from typing import Any

import pytest
from pydantic import ValidationError

from iltero_schemas.models.common.assertion_origin import assertion_origin
from iltero_schemas.models.common.event import AssuranceEvent
from tests.conftest import VECTORS
from tests.json_pointer import change_at_pointer

FOLDER = VECTORS / "assertion_origins"
CASES: list[dict[str, Any]] = json.loads((FOLDER / "cases.json").read_text(encoding="utf-8"))["cases"]
BY_NAME = {case["name"]: case for case in CASES}


def _event_document(case: dict[str, Any]) -> dict[str, Any]:
    document: dict[str, Any] = json.loads((VECTORS / "events" / case["event"]).read_text(encoding="utf-8"))
    for pointer, value in case["set"].items():
        change_at_pointer(document, pointer, copy.deepcopy(value), remove=False)
    return document


def _origin(name: str) -> str:
    case = BY_NAME[name]
    event = AssuranceEvent.model_validate(_event_document(case))
    return assertion_origin(event)


@pytest.mark.parametrize("case", [case for case in CASES if "origin" in case], ids=lambda case: case["name"])
def test_an_events_origin_is_the_one_the_vector_names(case: dict[str, Any]) -> None:
    event = AssuranceEvent.model_validate(_event_document(case))
    assert assertion_origin(event) == case["origin"]


@pytest.mark.parametrize("case", [case for case in CASES if "refused" in case], ids=lambda case: case["name"])
def test_an_event_the_vector_refuses_is_refused_with_its_message(case: dict[str, Any]) -> None:
    with pytest.raises(ValidationError, match=re.escape(case["refused"])):
        AssuranceEvent.model_validate(_event_document(case))


def test_the_shipped_document_named_as_the_starter_is_iltero_s() -> None:
    assert _origin("the_shipped_document_named_as_this_contracts_starter") == "iltero"


def test_a_starter_that_ran_another_module_than_the_shipped_one_is_refused_before_its_origin_is_worked_out() -> None:
    case = BY_NAME["a_starter_that_ran_another_module_than_the_one_compiled_from_the_shipped_document_is_refused"]
    with pytest.raises(ValidationError, match=re.escape(case["refused"])):
        AssuranceEvent.model_validate(_event_document(case))


def test_a_starter_the_policy_evaluator_ran_with_no_compiled_module_is_refused() -> None:
    case = BY_NAME["a_starter_the_policy_evaluator_ran_with_no_compiled_module_is_refused"]
    with pytest.raises(ValidationError, match=re.escape(case["refused"])):
        AssuranceEvent.model_validate(_event_document(case))


def test_the_shipped_document_served_with_no_module_the_policy_evaluator_ran_is_not_iltero_s() -> None:
    name = "the_shipped_document_served_with_no_compiled_module_the_policy_evaluator_ran"
    assert _origin(name) == "iltero_namespace_served"


def test_the_shipped_document_of_an_evaluation_that_ran_no_module_is_iltero_s() -> None:
    assert _origin("the_shipped_document_of_an_evaluation_that_ran_no_module") == "iltero"


def test_the_shipped_document_served_is_iltero_s_whichever_server_served_it() -> None:
    assert _origin("the_shipped_document_served") == "iltero"


def test_the_shipped_document_served_with_another_module_is_not_iltero_s() -> None:
    assert _origin("the_shipped_document_served_with_another_module") == "iltero_namespace_served"


def test_a_served_shipped_id_with_another_digest_is_in_iltero_s_namespace_served_not_iltero_s() -> None:
    assert _origin("a_served_shipped_id_with_another_digest") == "iltero_namespace_served"


def test_an_id_in_iltero_s_namespace_that_is_not_shipped_is_never_iltero_s() -> None:
    assert _origin("an_id_in_iltero_s_namespace_that_is_not_shipped") == "iltero_namespace_served"
    assert _origin("an_id_in_iltero_s_namespace_that_is_not_shipped_decided_by_a_scanner") == "iltero_namespace_served"


def test_an_organizations_id_is_the_organizations() -> None:
    assert _origin("an_organizations_id") == "organization"


def test_an_assertion_from_the_projects_own_files_is_the_projects() -> None:
    assert _origin("a_project_s_own_id_from_local") == "project_files"
    assert _origin("a_project_s_own_id_from_custom_rego") == "project_files"


def test_an_id_whose_namespace_starts_like_iltero_s_is_refused_before_its_origin_is_worked_out() -> None:
    case = BY_NAME["an_id_whose_namespace_starts_like_iltero_s_is_refused"]
    with pytest.raises(ValidationError, match=re.escape("an assertion's namespace is ILT or one not starting ILT")):
        AssuranceEvent.model_validate(_event_document(case))
