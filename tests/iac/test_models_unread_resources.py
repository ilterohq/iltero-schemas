"""What a runtime check's reading left unread of its unit's applied identities document, and which resources of the
document an assertion's target selects."""

from __future__ import annotations

import json
from typing import Any

import pytest

from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.categories.common.shipped import SHIPPED_CATEGORY_TABLE
from iltero_schemas.models.iac.applied_identities import AppliedIdentities
from iltero_schemas.models.iac.identity_resolution import AppliedDocument, index_applied_documents
from iltero_schemas.models.iac.resource_identities import ResourceIdentities
from iltero_schemas.models.iac.unread_resources import UnreadResources, selects_type, unread_resources
from iltero_schemas.vectors.kept_files import kept_files_of
from tests.conftest import ACCOUNT
from tests.iac.test_models_runtime_resolutions import READ_AT, TARGET, TRACKED, _document


def _unit_document(unit: str, **changes: Any) -> dict[str, Any]:
    """The applied identities document of ``unit`` the base record kept, with ``changes`` made to it."""
    path = f"units/database/runtime/applied-identities-{unit}.json"
    document: dict[str, Any] = json.loads(kept_files_of(TRACKED)[path])
    return {**document, **changes}


def _served(*documents: tuple[str, dict[str, Any]], bound_at: str = "2026-12-03T10:00:00.000Z") -> Any:
    served = [
        AppliedDocument(
            AppliedIdentities.model_validate(
                {
                    "unit": unit,
                    "digest": digest(canonical_bytes(each)),
                    "bound_by_run": "bc55b5d0-8c51-58c2-95c5-696009fd7d35",
                    "bound_at": bound_at,
                    "withheld_addresses": [],
                    "later_apply_without_a_document": None,
                }
            ),
            ResourceIdentities.model_validate(each),
        )
        for unit, each in documents
    ]
    return served, index_applied_documents(served, SHIPPED_CATEGORY_TABLE)


def _unread(read_at: str | None, named: set[tuple[str, str, str]] | None = None, **changes: Any) -> UnreadResources:
    served, index = _served(
        ("database", _unit_document("database", **changes)), ("left-out", _unit_document("left-out"))
    )
    return unread_resources(served[0], index, named or set(), read_at, [TARGET])


def test_bound_resources_are_split_by_whether_an_assertion_selects_their_type() -> None:
    found = _unread(READ_AT)
    # Two RDS instances are of the selected type; the security group is the twin.
    assert (found.not_named_selected, found.not_named, found.read_before, found.read_before_selected) == (2, 1, 0, 0)


def test_an_entry_without_a_cloud_identifier_matches_by_the_state_tool_and_type() -> None:
    unresolved = [
        *_unit_document("database")["unresolved"],
        {"address": "aws_db_instance.unmanaged", "reason": "no_resolver"},
    ]
    unresolved.sort(key=lambda entry: entry["address"])
    assert _unread(READ_AT, unresolved=unresolved).without_a_cloud_identifier_selected == 1


@pytest.mark.parametrize(
    "reason",
    [
        "no_resolver",
        "provider_untrusted",
        "resolver_unverified",
        "identifier_sensitive",
        "identifier_invalid",
        "identifier_missing",
        "identifier_ambiguous",
    ],
)
def test_an_entry_without_a_cloud_identifier_counts_whatever_its_reason(reason: str) -> None:
    unresolved = [{"address": "aws_db_instance.unmanaged", "reason": reason}]
    assert _unread(READ_AT, unresolved=unresolved).without_a_cloud_identifier_selected == 1


def test_an_entry_of_a_type_no_selector_names_is_not_counted() -> None:
    # The document's own unresolved entries are a subnet group, subnets and a network: no selector names their types.
    assert _unit_document("database")["unresolved"]
    assert _unread(READ_AT).without_a_cloud_identifier_selected == 0


def test_a_provider_is_not_compared_for_an_entry_without_a_cloud_identifier() -> None:
    assert selects_type(TARGET, "terraform", None, "aws_db_instance")
    assert selects_type(TARGET, "terraform", "aws", "aws_db_instance")
    assert not selects_type(TARGET, "terraform", "azure", "aws_db_instance")
    assert not selects_type(TARGET, "terraform", None, "aws_vpc")


def test_an_empty_reading_counts_every_bound_resource_as_not_named() -> None:
    found = _unread(None)
    assert (found.not_named_selected, found.not_named) == (2, 1)


def test_an_empty_reading_counts_none_as_read_before_the_applied_identities() -> None:
    found = _unread(None)
    assert (found.read_before, found.read_before_selected) == (0, 0)


def test_a_bound_instance_named_only_by_a_hidden_identifier_makes_the_stage_incomplete() -> None:
    hidden = {("aws", "aws_arn", "arn:" + f"aws:rds:us-east-1:{ACCOUNT}:db:hidden")}
    found = _unread(READ_AT, hidden)
    assert found.not_named_selected == 2
    assert _document("iac/tracked_run_runtime_check_missed_instance")["verdict"]["value"] == "incomplete"


def _unread_withholding(address: str) -> UnreadResources:
    """What the reading, which names no resource, leaves unread of the base unit's document when the server withholds
    ``address``."""
    document = _unit_document("database")
    entry = AppliedIdentities.model_validate(
        {
            "unit": "database",
            "digest": digest(canonical_bytes(document)),
            "bound_by_run": "bc55b5d0-8c51-58c2-95c5-696009fd7d35",
            "bound_at": "2026-12-03T10:00:00.000Z",
            "withheld_addresses": [address],
            "later_apply_without_a_document": None,
        }
    )
    served = [AppliedDocument(entry, ResourceIdentities.model_validate(document))]
    return unread_resources(
        served[0], index_applied_documents(served, SHIPPED_CATEGORY_TABLE), set(), READ_AT, [TARGET]
    )


def test_a_withheld_resource_of_a_selected_type_is_counted_in_its_own_gap() -> None:
    found = _unread_withholding("aws_db_instance.fails")
    assert (found.withheld_selected, found.not_named_selected) == (1, 1)


def test_a_withheld_resource_of_another_type_is_counted_in_no_gap() -> None:
    found = _unread_withholding("aws_security_group.database")
    assert (found.withheld_selected, found.not_named, found.not_named_selected) == (0, 0, 2)
