"""The kept-bundle check's conformance cases: each names a record, the values it sets in it, the tarballs its reader is
given and the problems ``served_bundle_problems`` lists under the vectors' trust set."""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

import pytest

from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.kept_bundles import (
    ANOTHER_MANIFEST_ENTRY_OF_AN_EXCLUDED_ASSERTION,
    EXCLUDED_NOT_IN_THE_MANIFEST,
    served_bundle_problems,
    served_bundle_results,
)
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


def test_an_assertion_a_stage_excluded_is_one_the_signed_manifest_of_its_kept_bundle_lists() -> None:
    by_name = {case["name"]: case for case in CASES}
    assert problems_of(by_name["record_whose_excluded_assertions_its_signed_manifest_lists"]) == []
    (not_listed,) = problems_of(by_name["excluded_assertion_its_signed_manifest_does_not_list"])
    assert not_listed == ["stages.plan.excluded_assertions.25.id", EXCLUDED_NOT_IN_THE_MANIFEST]
    other = problems_of(
        by_name["excluded_assertion_naming_another_version_and_document_digest_than_its_signed_manifest"]
    )
    assert {message for _, message in other} == {ANOTHER_MANIFEST_ENTRY_OF_AN_EXCLUDED_ASSERTION}


def test_a_stage_that_excluded_an_assertion_its_signed_manifest_does_not_hold_is_not_verified() -> None:
    by_name = {case["name"]: case for case in CASES}
    for name, verified in (
        ("record_whose_excluded_assertions_its_signed_manifest_lists", True),
        ("excluded_assertion_its_signed_manifest_does_not_list", False),
        ("excluded_assertion_naming_another_version_and_document_digest_than_its_signed_manifest", False),
    ):
        record, bundles, keys = case_inputs(by_name[name])
        car = CAR.model_validate(record, context={SKIP_INTEGRITY_CHECKS: True})
        assert ("plan" in served_bundle_results(car, bundles, keys, verify_es256).verified_stages) is verified
