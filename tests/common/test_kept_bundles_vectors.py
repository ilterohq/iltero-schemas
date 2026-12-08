"""The kept-bundle check's conformance cases: each names a record, the values it sets in it, the tarballs its reader is
given and the problems ``served_bundle_problems`` lists under the vectors' trust set."""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

import pytest

from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.kept_bundles import served_bundle_problems
from iltero_schemas.trust import SigningKey
from tests.conftest import CHANGE_TYPES, VECTORS
from tests.kept_bundle_cases import TRUST_SETS, case_inputs
from tests.server_runs import verify_es256

CASES: list[dict[str, Any]] = [
    case
    for change_type in CHANGE_TYPES
    for case in json.loads((VECTORS / "kept_bundles" / change_type / "cases.json").read_text(encoding="utf-8"))
]


def problems_over(
    record: dict[str, Any], bundles: Mapping[str, bytes], keys: Mapping[str, SigningKey]
) -> list[list[str]]:
    """The problems the check lists for ``record``, read without its integrity checks, with an ES256 signature check."""
    car = CAR.model_validate(record, context={SKIP_INTEGRITY_CHECKS: True})
    return [list(problem) for problem in served_bundle_problems(car, bundles, keys, verify_es256)]


def problems_of(case: dict[str, Any]) -> list[list[str]]:
    """The problems the check lists for ``case``."""
    return problems_over(*case_inputs(case))


@pytest.mark.parametrize("case", CASES, ids=[f"{case['vector'].split('/')[0]}:{case['name']}" for case in CASES])
def test_the_kept_bundle_check_lists_the_problems_each_case_names(case: dict[str, Any]) -> None:
    assert case["trust_set"] in TRUST_SETS
    assert case["tarballs"] in ("kept", "none") or set(case["tarballs"]) in ({"base64"}, {"base64", "digest"})
    assert problems_of(case) == case["problems"]


def test_a_tarball_pinned_with_an_audit_package_key_is_refused_as_not_for_signing_assertion_bundles() -> None:
    (case,) = [case for case in CASES if case["name"] == "tarball_pinned_with_an_audit_package_key"]
    assert {key.purpose for key in TRUST_SETS[case["trust_set"]].values()} == {"audit_package"}
    refused = "is the stage's served bundle tarball, and the key the stage names is not for signing assertion bundles"
    assert {message for _, message in problems_of(case)} == {refused}


def test_every_change_type_has_a_record_whose_kept_bundles_hold_every_module_its_events_ran() -> None:
    assert {case["vector"].split("/")[0] for case in CASES if case["problems"] == []} == set(CHANGE_TYPES)


def test_the_trust_sets_file_defines_exactly_the_trust_sets_the_cases_name() -> None:
    assert set(TRUST_SETS) == {case["trust_set"] for case in CASES}
