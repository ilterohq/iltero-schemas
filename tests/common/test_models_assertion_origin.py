"""Whose an assertion is (``assertion_origin``), and which stages' bundles were signed with a key of Iltero's own
(``stages_with_bundles_signed_by_iltero``), against the vectors in ``assertion_origins/``: Iltero's only when it is the
document this contract ships, with its module, or came in a bundle signed with a key of Iltero's own."""

from __future__ import annotations

import copy
import json
import re
from dataclasses import fields
from typing import Any

import pytest
from pydantic import ValidationError

from iltero_schemas.models.common.assertion_origin import assertion_origin
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.common.kept_bundles import stages_with_bundles_signed_by_iltero
from iltero_schemas.trust import SigningKey
from iltero_schemas.trust.operator import ListedIn, TrustedKey
from tests.conftest import VECTORS
from tests.json_pointer import change_at_pointer
from tests.kept_bundle_cases import TRUST_SETS, case_inputs
from tests.server_runs import verify_es256

FOLDER = VECTORS / "assertion_origins"
CASES: list[dict[str, Any]] = json.loads((FOLDER / "cases.json").read_text(encoding="utf-8"))["cases"]
SIGNER_CASES: list[dict[str, Any]] = json.loads((FOLDER / "bundle_signers.json").read_text(encoding="utf-8"))["cases"]
BY_NAME = {case["name"]: case for case in CASES}


def _event_document(case: dict[str, Any]) -> dict[str, Any]:
    document: dict[str, Any] = json.loads((VECTORS / "events" / case["event"]).read_text(encoding="utf-8"))
    for pointer, value in case["set"].items():
        change_at_pointer(document, pointer, copy.deepcopy(value), remove=False)
    return document


def _origin(name: str) -> str:
    case = BY_NAME[name]
    event = AssuranceEvent.model_validate(_event_document(case))
    return assertion_origin(event, frozenset(case["stages_with_bundles_signed_by_iltero"]))


@pytest.mark.parametrize("case", [case for case in CASES if "origin" in case], ids=lambda case: case["name"])
def test_an_events_origin_is_the_one_the_vector_names(case: dict[str, Any]) -> None:
    event = AssuranceEvent.model_validate(_event_document(case))
    assert assertion_origin(event, frozenset(case["stages_with_bundles_signed_by_iltero"])) == case["origin"]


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
    name = (
        "the_shipped_document_served_with_no_compiled_module_the_policy_evaluator_ran_"
        "in_a_bundle_signed_by_an_operators_key"
    )
    assert _origin(name) == "iltero_namespace_served"


def test_the_shipped_document_of_an_evaluation_that_ran_no_module_is_iltero_s() -> None:
    assert _origin("the_shipped_document_of_an_evaluation_that_ran_no_module") == "iltero"


def test_the_shipped_document_served_in_an_operators_bundle_is_still_iltero_s() -> None:
    assert _origin("the_shipped_document_served_in_a_bundle_signed_by_an_operators_key") == "iltero"


def test_the_shipped_document_served_with_another_module_in_a_bundle_signed_by_an_operators_key_is_not_iltero_s() -> (
    None
):
    name = "the_shipped_document_served_with_another_module_in_a_bundle_signed_by_an_operators_key"
    assert _origin(name) == "iltero_namespace_served"


def test_a_served_shipped_id_with_another_digest_is_in_iltero_s_namespace_served_not_iltero_s() -> None:
    name = "a_served_shipped_id_with_another_digest_in_a_bundle_signed_by_an_operators_key"
    assert _origin(name) == "iltero_namespace_served"


def test_an_id_in_iltero_s_namespace_in_a_bundle_signed_by_iltero_is_iltero_s() -> None:
    assert _origin("an_id_in_iltero_s_namespace_that_is_not_shipped_in_a_bundle_signed_by_iltero") == "iltero"


def test_a_bundle_signed_by_an_operators_key_never_gives_iltero_for_a_document_this_contract_does_not_ship() -> None:
    name = "an_id_in_iltero_s_namespace_that_is_not_shipped_in_a_bundle_signed_by_an_operators_key"
    assert _origin(name) == "iltero_namespace_served"


def test_where_the_bundle_signature_is_not_verified_a_changed_document_in_iltero_s_namespace_is_not_iltero_s() -> None:
    name = "a_served_shipped_id_with_another_digest_where_the_bundle_signature_is_not_verified"
    assert _origin(name) == "iltero_namespace_served"


def test_another_stages_bundle_signed_by_iltero_does_not_make_this_stages_assertion_iltero_s() -> None:
    name = "an_id_in_iltero_s_namespace_that_is_not_shipped_where_another_stage_s_bundle_was_signed_by_iltero"
    assert _origin(name) == "iltero_namespace_served"


def test_a_scanners_result_is_never_iltero_s_through_the_stages_signature() -> None:
    assert _origin("an_id_in_iltero_s_namespace_that_is_not_shipped_decided_by_a_scanner") == "iltero_namespace_served"


def test_an_organizations_id_is_the_organizations_whoever_signed_the_bundle() -> None:
    assert _origin("an_organizations_id_in_a_bundle_signed_by_iltero") == "organization"
    assert _origin("an_organizations_id_in_a_bundle_signed_by_an_operators_key") == "organization"


def test_an_assertion_from_the_projects_own_files_is_the_projects_whatever_the_signature() -> None:
    assert _origin("a_project_s_own_id_from_local") == "project_files"
    assert _origin("a_project_s_own_id_from_custom_rego") == "project_files"
    assert _origin("a_project_s_own_id_from_local_beside_a_bundle_signed_by_iltero") == "project_files"


def test_an_id_whose_namespace_starts_like_iltero_s_is_refused_before_its_origin_is_worked_out() -> None:
    case = BY_NAME["an_id_whose_namespace_starts_like_iltero_s_is_refused"]
    with pytest.raises(ValidationError, match=re.escape("an assertion's namespace is ILT or one not starting ILT")):
        AssuranceEvent.model_validate(_event_document(case))


def _trusted(keys: dict[str, SigningKey], listed_in: ListedIn, *, revoked_by_operator: bool) -> dict[str, TrustedKey]:
    """Every key of ``keys`` as a key of a trust set that ``listed_in`` lists."""
    return {
        key_id: TrustedKey(
            **{field.name: getattr(key, field.name) for field in fields(SigningKey)},
            listed_in=listed_in,
            revoked_by_operator=revoked_by_operator,
        )
        for key_id, key in keys.items()
    }


def _signed_stages(case: dict[str, Any]) -> list[str]:
    record, bundles, keys = case_inputs(case)
    car = CAR.model_validate(record, context={SKIP_INTEGRITY_CHECKS: True})
    trusted = _trusted(dict(keys), case["listed_in"], revoked_by_operator=case["revoked_by_operator"])
    return sorted(stages_with_bundles_signed_by_iltero(car, bundles, trusted, verify_es256))


@pytest.mark.parametrize("case", SIGNER_CASES, ids=lambda case: case["name"])
def test_the_stages_signed_by_iltero_are_those_the_vector_names(case: dict[str, Any]) -> None:
    assert _signed_stages(case) == case["stages_with_bundles_signed_by_iltero"]


def test_the_signer_vectors_name_trust_sets_the_kept_bundle_vectors_define() -> None:
    assert {case["trust_set"] for case in SIGNER_CASES} <= set(TRUST_SETS)
