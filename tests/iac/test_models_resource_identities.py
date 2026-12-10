"""The identity binding contract: an ARN of the right kind and nothing more, one entry per resource, never state."""

from __future__ import annotations

import copy
from typing import Any

import pytest
from pydantic import ValidationError

from iltero_schemas.models.common.base import API_VERSION
from iltero_schemas.models.iac.resource_identities import KIND, ResourceIdentities
from tests.conftest import binding, identity_record, removed
from tests.iac.identity_resolution import CASES as RESOLUTION_CASES
from tests.iac.identity_resolution import identities_document

DOCUMENT: dict[str, Any] = {
    "apiVersion": API_VERSION,
    "kind": KIND,
    "metadata": {"generator": {"name": "iltero", "version": "0.1.0"}},
    "unit": "root",
    **identity_record(
        resolved=[binding("aws_db_instance.payments"), binding("aws_s3_bucket.logs", "s3_bucket")],
        unresolved=[{"address": "aws_lambda_function.worker", "reason": "no_resolver"}],
        removed=[removed("aws_db_instance.payments")],
        removed_unresolved=[{"address": "aws_kms_key.old", "reason": "identifier_missing", "removal": "forgotten"}],
        tool_data={"tool": "terraform", "deposed_deleted": 0, "deposed_remaining": 1},
    ),
}


def test_a_document_of_bound_and_unresolved_resources_validates() -> None:
    identities = ResourceIdentities.model_validate(DOCUMENT)
    addresses = [entry.iac.address for entry in identities.resolved]
    assert addresses == ["aws_db_instance.payments", "aws_s3_bucket.logs"]
    assert identities.unresolved[0].reason == "no_resolver"
    assert identities.sources.state.tool_version == "1.14.0" and identities.tool_data.deposed_remaining == 1


def test_a_replacement_old_object_is_removed_while_its_new_one_is_bound() -> None:
    """One address and one cloud identity in both halves: resolved and removed are never compared."""
    document = ResourceIdentities.model_validate(DOCUMENT)
    assert document.removed is not None
    assert document.removed[0].iac.address == document.resolved[0].iac.address
    assert document.removed[0].cloud == document.resolved[0].cloud


@pytest.mark.parametrize("half", ["resolved", "removed"])
def test_two_entries_of_one_list_never_name_one_cloud_identity(half: str) -> None:
    """Two addresses on one cloud resource would make its address depend on the order of the list."""
    document = copy.deepcopy(DOCUMENT)
    # Sorted after aws_db_instance.payments, which names the same instance.
    duplicate = removed("aws_db_instance.reports") if half == "removed" else binding("aws_db_instance.reports")
    document[half].insert(1, duplicate)
    with pytest.raises(ValidationError, match=f"no two entries of {half} name the same cloud identity"):
        ResourceIdentities.model_validate(document)


def test_two_resources_of_one_type_with_their_own_identities_are_both_bound() -> None:
    document = copy.deepcopy(DOCUMENT)
    other = binding("aws_db_instance.reports")
    other["cloud"]["identifier"]["value"] = other["cloud"]["identifier"]["value"].replace("db:payments", "db:reports")
    document["resolved"].insert(1, other)
    assert len(ResourceIdentities.model_validate(document).resolved) == 3


def test_identities_read_from_a_refresh_only_plan_name_no_applied_plan() -> None:
    document = copy.deepcopy(DOCUMENT)
    document["sources"]["read_from"] = "refresh_plan"
    with pytest.raises(ValidationError, match="identities read from a refresh-only plan name no applied plan"):
        ResourceIdentities.model_validate(document)
    document["sources"]["plan"] = None
    document.update(removed=None, removed_unresolved=None)
    document["tool_data"]["deposed_deleted"] = None
    assert ResourceIdentities.model_validate(document).sources.read_from == "refresh_plan"


def test_what_left_the_state_is_null_exactly_when_no_applied_plan_was_read() -> None:
    """Without the applied plan nothing was checked, so the document says "not checked", never "none"."""
    document = copy.deepcopy(DOCUMENT)
    document["sources"]["plan"] = None
    with pytest.raises(ValidationError, match="exactly when the applied plan was read"):
        ResourceIdentities.model_validate(document)
    document.update(removed=None, removed_unresolved=None)
    document["tool_data"]["deposed_deleted"] = None
    assert ResourceIdentities.model_validate(document).removed is None
    document["removed"] = []
    with pytest.raises(ValidationError, match="exactly when the applied plan was read"):
        ResourceIdentities.model_validate(document)
    checked = copy.deepcopy(DOCUMENT)
    checked["tool_data"]["deposed_deleted"] = None
    with pytest.raises(ValidationError, match="exactly when the applied plan was read"):
        ResourceIdentities.model_validate(checked)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda d: d["resolved"].reverse(), "sorted by address"),
        (lambda d: d["resolved"].append(binding("aws_s3_bucket.logs", "s3_bucket")), "name each resource once"),
        (lambda d: d["unresolved"].insert(0, {"address": "zz.x", "reason": "no_resolver"}), "sorted by address"),
        (lambda d: d["unresolved"].append({"address": "aws_s3_bucket.logs", "reason": "no_resolver"}), "never both"),
        (lambda d: d["resolved"][0]["iac"].update(unit="network"), "belongs to the unit"),
        (lambda d: d["resolved"][0]["cloud"].update(resource_type="kms_key"), "not the ARN of a kms_key"),
        (lambda d: d["resolved"][0]["cloud"]["identifier"].update(value="x" * 2049), "at most 2048"),
        (lambda d: d["resolved"][0].update(resolution="heuristic"), "Input should be 'resolved'"),
        (lambda d: d["resolvers"][0].update(version="latest build"), "String should match pattern"),
        (lambda d: d["metadata"]["generator"].update(name="terraform"), "Input should be 'iltero'"),
        (lambda d: d["metadata"].pop("generator"), "Field required"),
        (
            lambda d: d["resolvers"][0].update(supported_resource_types=["s3_bucket"]),
            "only a resource type its provider's resolver supports",
        ),
        (
            lambda d: d["resolvers"][0].update(supported_resource_types=[]),
            "only a resource type its provider's resolver supports",
        ),
        (
            lambda d: d["resolvers"][0].update(supported_resource_types=["s3_bucket", "rds_instance"]),
            "sorted and named once",
        ),
        (
            lambda d: d["resolvers"][0].update(supported_resource_types=["rds_instance", "rds_instance"]),
            "sorted and named once",
        ),
        (lambda d: d["resolved"][0].update(resolver={"provider": "aws", "version": "1.0.0"}), "Extra inputs"),
        (lambda d: d["unresolved"][0].update(reason="guessed"), "Input should be"),
        (lambda d: d["resolved"][0].update(state={"password": "x"}), "Extra inputs are not permitted"),
        (lambda d: d.update(unresolved=[{"address": "x", "reason": "no_resolver"}] * 100_001), "at most 100000"),
        (lambda d: d["removed"].append(removed("aws_db_instance.payments")), "name each resource once"),
        (
            lambda d: d["removed_unresolved"].insert(
                0, {"address": "aws_db_instance.payments", "reason": "no_resolver", "removal": "deleted"}
            ),
            "never both",
        ),
        (lambda d: d["tool_data"].update(deposed_remaining=-1), "greater than or equal to 0"),
        (lambda d: d["tool_data"].update(deposed_remaining=100_001), "less than or equal to 100000"),
        (lambda d: d["removed"][0].update(removal="vanished"), "Input should be"),
        (lambda d: d["removed"][0].pop("removal"), "Field required"),
        (lambda d: d["removed"][0]["iac"].update(unit="network"), "belongs to the unit"),
        (lambda d: d["sources"]["state"].update(digest="sha256:abc"), "String should match pattern"),
        (lambda d: d.update(resolvers=[]), "only a resource type its provider's resolver supports"),
        (lambda d: d["resolvers"].append(d["resolvers"][0]), "sorted by provider, one for each"),
        (lambda d: d["resolved"][0]["cloud"].update(provider="gcp"), "'aws'"),
        (lambda d: d["resolved"][0]["iac"].update(tool="pulumi"), "Input should be 'terraform'"),
        (lambda d: d["sources"]["state"].pop("tool"), "Field required"),
    ],
    ids=[
        "unsorted",
        "twice",
        "unresolved unsorted",
        "resolved and unresolved",
        "other unit",
        "wrong type",
        "long identifier",
        "heuristic",
        "resolver version",
        "another generator",
        "no generator",
        "a type resolved that is not supported",
        "resolved with nothing supported",
        "verified types unsorted",
        "verified type twice",
        "a resolver on a binding",
        "reason",
        "state carried",
        "too many",
        "removed twice",
        "removed and unresolved",
        "negative deposed count",
        "too many deposed",
        "unknown removal",
        "no removal",
        "removed from another unit",
        "state digest",
        "no resolver for a resolved provider",
        "a resolver twice",
        "an unknown cloud provider",
        "an unknown IaC tool",
        "a state that names no tool",
    ],
)
def test_a_document_that_does_not_hold_together_is_refused(change: Any, message: str) -> None:
    document = copy.deepcopy(DOCUMENT)
    change(document)
    with pytest.raises(ValidationError, match=message):
        ResourceIdentities.model_validate(document)


MALFORMED_ADDRESS = 'aws_zz_unclosed.name["key'


@pytest.mark.parametrize("half", ["resolved", "unresolved", "removed", "removed_unresolved"])
def test_an_address_that_names_no_managed_resource_type_is_refused(half: str) -> None:
    document = copy.deepcopy(DOCUMENT)
    unlisted = {"address": MALFORMED_ADDRESS, "reason": "no_resolver"}
    entries: dict[str, dict[str, Any]] = {
        "resolved": binding(MALFORMED_ADDRESS),
        "unresolved": unlisted,
        "removed": removed(MALFORMED_ADDRESS),
        "removed_unresolved": {**unlisted, "removal": "forgotten"},
    }
    document[half].append(entries[half])
    with pytest.raises(ValidationError, match="names a managed resource of its tool"):
        ResourceIdentities.model_validate(document)


@pytest.mark.parametrize("half", ["resolved", "removed"])
def test_an_entry_of_another_cloud_resource_type_than_its_address_is_refused(half: str) -> None:
    """The address says a database instance; the cloud side names a bucket, with a valid bucket ARN."""
    document = copy.deepcopy(DOCUMENT)
    document[half][0]["cloud"] = binding("aws_s3_bucket.logs", "s3_bucket")["cloud"]
    with pytest.raises(ValidationError, match="of the cloud resource type its address's type is of"):
        ResourceIdentities.model_validate(document)


def test_a_resource_that_was_not_resolved_may_be_of_a_type_outside_the_kind_table() -> None:
    document = copy.deepcopy(DOCUMENT)
    document["unresolved"] = [{"address": "Example-Widget.worker", "reason": "no_resolver"}]
    assert ResourceIdentities.model_validate(document).unresolved[0].address == "Example-Widget.worker"


def test_an_entry_of_the_cloud_resource_type_its_address_names_is_accepted() -> None:
    assert ResourceIdentities.model_validate(DOCUMENT).resolved[1].cloud.resource_type == "s3_bucket"


@pytest.mark.parametrize(
    "case", RESOLUTION_CASES["refused_documents"], ids=[case["name"] for case in RESOLUTION_CASES["refused_documents"]]
)
def test_a_document_the_vector_refuses_is_refused_for_the_reason_it_gives(case: dict[str, Any]) -> None:
    with pytest.raises(ValidationError) as refused:
        ResourceIdentities.model_validate(identities_document(case["applied"]))
    assert [error["msg"] for error in refused.value.errors()] == [f"Value error, {case['message']}"]
