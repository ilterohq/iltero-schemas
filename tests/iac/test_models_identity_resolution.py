"""Resolving a cloud identity a runtime check read: every outcome and reason of ``identity_resolution/cases.json``."""

from __future__ import annotations

from typing import Any

import pytest

from iltero_schemas.categories.common.shipped import SHIPPED_CATEGORY_TABLE, categories_of_digest
from iltero_schemas.models.iac.identity_resolution import (
    MatchedByIdentifier,
    NotResolved,
    index_applied_documents,
    resolve_cloud_identity,
    resolve_in_index,
)
from iltero_schemas.models.providers.aws import AwsReadIdentity
from tests.common.category_tables import ship_earlier
from tests.iac.identity_resolution import CASES, applied_documents, identity_of

NAMES = [case["name"] for case in CASES["cases"]]


@pytest.mark.parametrize("case", CASES["cases"], ids=NAMES)
def test_a_case_of_the_vectors_resolves_as_the_vector_says(case: dict[str, Any]) -> None:
    identity = AwsReadIdentity.model_validate(identity_of(case["identity_parts"]))
    found = resolve_cloud_identity(
        identity, applied_documents(case["applied"]), case["read_at"], SHIPPED_CATEGORY_TABLE
    )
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
    found = resolve_cloud_identity(identity, [], "2026-11-27T10:00:00.000Z", SHIPPED_CATEGORY_TABLE)
    assert found == NotResolved(outcome="unresolved", reason="no_applied_identities_served")


def test_resolving_many_identities_in_one_index_gives_the_outcomes_of_resolving_each_alone() -> None:
    for case in CASES["cases"]:
        documents = applied_documents(case["applied"])
        index = index_applied_documents(documents, SHIPPED_CATEGORY_TABLE)
        for other in CASES["cases"]:
            identity = AwsReadIdentity.model_validate(identity_of(other["identity_parts"]))
            assert resolve_in_index(identity, index, case["read_at"]) == resolve_cloud_identity(
                identity, documents, case["read_at"], SHIPPED_CATEGORY_TABLE
            )


def _case_named(name: str) -> dict[str, Any]:
    return next(case for case in CASES["cases"] if case["name"] == name)


def test_a_resource_another_unit_withheld_still_resolves_to_the_unit_that_holds_it() -> None:
    case = _case_named("identifier_the_tracked_change_bound")
    holder = case["applied"][0]
    other = {**holder, "unit": "second", "bound_at": "2026-11-26T10:00:00.000Z"}
    other["withheld_addresses"] = [holder["resolved"][0]["address"]]
    identity = AwsReadIdentity.model_validate(identity_of(case["identity_parts"]))
    found = resolve_cloud_identity(
        identity, applied_documents([holder, other]), case["read_at"], SHIPPED_CATEGORY_TABLE
    )
    assert isinstance(found, MatchedByIdentifier)
    assert (found.unit, found.address) == (holder["unit"], holder["resolved"][0]["address"])


def test_a_resource_is_possibly_managed_by_the_categories_its_record_names(monkeypatch: pytest.MonkeyPatch) -> None:
    """A unit lists a resource of a type nobody had reviewed when the record was written: it could then be in any
    category, and is in another category than the identifier's now."""
    case = _case_named("identifier_the_tracked_change_bound")
    holder = case["applied"][0]
    unbound = {
        **holder,
        "resolved": [],
        "unresolved": [{"address": "aws_iam_role.app", "reason": "identifier_sensitive"}],
    }
    identity = AwsReadIdentity.model_validate(identity_of(case["identity_parts"]))
    documents = applied_documents([unbound])
    earlier = categories_of_digest(ship_earlier(monkeypatch, "aws_iam_role"))
    now = resolve_in_index(identity, index_applied_documents(documents, SHIPPED_CATEGORY_TABLE), case["read_at"])
    then = resolve_in_index(identity, index_applied_documents(documents, earlier), case["read_at"])
    assert now == NotResolved(outcome="unresolved", reason="not_in_any_applied_identities_served")
    assert then == NotResolved(outcome="unresolved", reason="possibly_managed_identity_unknown")
