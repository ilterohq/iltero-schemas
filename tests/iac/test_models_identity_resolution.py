"""Resolving a cloud identity a runtime check read: every outcome and reason of ``identity_resolution/cases.json``."""

from __future__ import annotations

from typing import Any

import pytest

from iltero_schemas.models.iac.identity_resolution import (
    IDENTIFIED_KINDS,
    KIND_OF_IDENTITY,
    MatchedByIdentifier,
    NotResolved,
    index_applied_documents,
    kind_an_identifier_tells,
    resolve_cloud_identity,
    resolve_in_index,
)
from iltero_schemas.models.providers.aws import AwsReadIdentity
from tests.iac.identity_resolution import CASES, applied_documents, identity_of

NAMES = [case["name"] for case in CASES["cases"]]


@pytest.mark.parametrize("case", CASES["cases"], ids=NAMES)
def test_a_case_of_the_vectors_resolves_as_the_vector_says(case: dict[str, Any]) -> None:
    identity = AwsReadIdentity.model_validate(identity_of(case["identity_parts"]))
    found = resolve_cloud_identity(identity, applied_documents(case["applied"]), case["read_at"])
    expected = case["expected"]
    assert found.model_dump(mode="json") == expected
    assert isinstance(found, MatchedByIdentifier if expected["outcome"] == "matched_by_identifier" else NotResolved)


def test_every_outcome_and_every_reason_is_in_the_vectors() -> None:
    expected = [case["expected"] for case in CASES["cases"]]
    assert {each["outcome"] for each in expected} == {"matched_by_identifier", "unresolved"}
    assert {each["reason"] for each in expected if each["outcome"] == "unresolved"} == {
        "no_applied_identities_served",
        "withheld_by_the_server",
        "read_before_the_binding_was_recorded",
        "deleted_by_the_latest_tracked_apply",
        "possibly_managed_identity_unknown",
        "not_in_any_applied_identities_served",
    }


def test_no_applied_identities_served_is_never_reported_as_not_listed_in_one() -> None:
    identity = AwsReadIdentity.model_validate(identity_of(CASES["cases"][0]["identity_parts"]))
    found = resolve_cloud_identity(identity, [], "2026-11-27T10:00:00.000Z")
    assert found == NotResolved(outcome="unresolved", reason="no_applied_identities_served")


def test_resolving_many_identities_in_one_index_gives_the_outcomes_of_resolving_each_alone() -> None:
    for case in CASES["cases"]:
        documents = applied_documents(case["applied"])
        index = index_applied_documents(documents)
        for other in CASES["cases"]:
            identity = AwsReadIdentity.model_validate(identity_of(other["identity_parts"]))
            assert resolve_in_index(identity, index, case["read_at"]) == resolve_cloud_identity(
                identity, documents, case["read_at"]
            )


def _case_named(name: str) -> dict[str, Any]:
    return next(case for case in CASES["cases"] if case["name"] == name)


def test_a_resource_another_unit_withheld_still_resolves_to_the_unit_that_holds_it() -> None:
    case = _case_named("identifier_the_tracked_change_bound")
    holder = case["applied"][0]
    other = {**holder, "unit": "second", "bound_at": "2026-11-26T10:00:00.000Z"}
    other["withheld_addresses"] = [holder["resolved"][0]["address"]]
    identity = AwsReadIdentity.model_validate(identity_of(case["identity_parts"]))
    found = resolve_cloud_identity(identity, applied_documents([holder, other]), case["read_at"])
    assert isinstance(found, MatchedByIdentifier)
    assert (found.unit, found.address) == (holder["unit"], holder["resolved"][0]["address"])


@pytest.mark.parametrize(
    ("provider", "kind", "told"),
    [
        ("aws", "rds_instance", "rds_instance"),
        ("aws", "iam_user", None),
        ("aws", "rds_cluster", None),
        ("aws", None, None),
        ("google", "rds_instance", None),
    ],
)
def test_a_kind_is_told_by_an_identifier_only_when_its_provider_has_a_rule_for_it(
    provider: str, kind: str | None, told: str | None
) -> None:
    assert kind_an_identifier_tells(provider, kind) == told


def test_every_provider_whose_identifiers_name_a_kind_lists_the_kinds_they_can_name() -> None:
    assert IDENTIFIED_KINDS.keys() == KIND_OF_IDENTITY.keys()
