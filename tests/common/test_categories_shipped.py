"""The shipped resource categories: their digest, the tables earlier releases shipped, and which a document may name."""

from __future__ import annotations

from dataclasses import fields, replace
from typing import Any

import pytest
from pydantic import TypeAdapter, ValidationError

from iltero_schemas.categories.common.shipped import (
    EARLIER_CATEGORY_TABLES,
    RESOURCE_CATEGORIES_DIGEST,
    SHIPPED_CATEGORY_TABLE,
    ResourceCategoriesDigest,
    categories_of_digest,
    parse_earlier_category_tables,
)
from iltero_schemas.categories.common.table import CategoryTable
from iltero_schemas.models.iac.identity_resolution import CATEGORY_OF_IDENTITY
from tests.common.category_tables import ship_earlier

UNKNOWN = "sha256:" + "1" * 64
NAMED: TypeAdapter[str] = TypeAdapter(ResourceCategoriesDigest)
SHIPPED = SHIPPED_CATEGORY_TABLE.document()
EARLIER = {**SHIPPED, "uncategorized_types": {"terraform": {"aws": []}}}


def test_the_list_before_the_first_release_is_empty() -> None:
    assert EARLIER_CATEGORY_TABLES == {}


def test_an_earlier_table_reads_as_the_table_it_was_written_from() -> None:
    ((digest, table),) = parse_earlier_category_tables([EARLIER], RESOURCE_CATEGORIES_DIGEST).items()
    assert (table.digest(), table.document()) == (digest, EARLIER)
    ((digest, table),) = parse_earlier_category_tables([SHIPPED], UNKNOWN).items()
    assert (digest, table) == (RESOURCE_CATEGORIES_DIGEST, SHIPPED_CATEGORY_TABLE)


@pytest.mark.parametrize("raw", [SHIPPED, "sha256", [UNKNOWN], [{}], [{**SHIPPED, "more": {}}], [None]])
def test_the_list_refuses_what_is_not_a_list_of_whole_tables(raw: Any) -> None:
    with pytest.raises(
        ValueError, match="is a list of the whole tables of resource categories earlier releases shipped"
    ):
        parse_earlier_category_tables(raw, RESOURCE_CATEGORIES_DIGEST)


def test_the_list_refuses_a_table_held_twice() -> None:
    with pytest.raises(ValueError, match="holds each table of resource categories once"):
        parse_earlier_category_tables([EARLIER, EARLIER], RESOURCE_CATEGORIES_DIGEST)


def test_the_list_refuses_the_table_this_package_ships() -> None:
    with pytest.raises(ValueError, match="does not hold the table of resource categories this package ships"):
        parse_earlier_category_tables([EARLIER, SHIPPED], RESOURCE_CATEGORIES_DIGEST)


@pytest.mark.parametrize("part", [field.name for field in fields(CategoryTable)])
def test_the_digest_covers_every_part_of_the_table(part: str) -> None:
    emptied: dict[str, Any] = {part: {}}
    assert replace(SHIPPED_CATEGORY_TABLE, **emptied).digest() != RESOURCE_CATEGORIES_DIGEST


def test_a_table_that_has_no_entry_for_a_tool_has_no_category_for_its_types() -> None:
    table = replace(
        SHIPPED_CATEGORY_TABLE, categories_of_types={}, uncategorized_types={}, reviewed_provider_sources={}
    )
    assert table.category_of("terraform", "aws", "aws_s3_bucket") is None
    assert not table.is_uncategorized("terraform", "aws", "aws_placement_group")
    assert not table.is_reviewed_source("terraform", "aws", "registry.terraform.io/hashicorp/aws")


@pytest.mark.parametrize(
    ("provider", "category", "told"),
    [
        ("aws", "rds_instance", "rds_instance"),
        ("aws", "iam_user", None),
        ("aws", "rds_cluster", None),
        ("aws", None, None),
        ("google", "rds_instance", None),
    ],
)
def test_a_category_is_told_by_an_identifier_only_when_its_provider_has_a_rule_for_it(
    provider: str, category: str | None, told: str | None
) -> None:
    assert SHIPPED_CATEGORY_TABLE.category_an_identifier_tells(provider, category) == told


def test_every_provider_whose_identifiers_name_a_category_lists_the_categories_they_can_name() -> None:
    assert SHIPPED_CATEGORY_TABLE.identified_categories.keys() == CATEGORY_OF_IDENTITY.keys()


# The types of a category a cloud identifier can tell. A resource identities document names no digest of the categories
# it was written with, so one that was right when it was written stays right only while these never change. Append only.
TYPES_THAT_KEEP_THEIR_CATEGORY = {
    "aws_db_instance": "rds_instance",
    "aws_default_security_group": "security_group",
    "aws_iam_role": "iam_role",
    "aws_iam_service_linked_role": "iam_role",
    "aws_kms_external_key": "kms_key",
    "aws_kms_key": "kms_key",
    "aws_kms_replica_external_key": "kms_key",
    "aws_kms_replica_key": "kms_key",
    "aws_rds_cluster_instance": "rds_instance",
    "aws_s3_bucket": "s3_bucket",
    "aws_security_group": "security_group",
}


def test_a_type_of_a_category_an_identifier_can_tell_keeps_its_category() -> None:
    identified = SHIPPED_CATEGORY_TABLE.identified_categories["aws"]
    types = SHIPPED_CATEGORY_TABLE.categories_of_types["terraform"]["aws"]
    assert {
        name: category for name, category in types.items() if category in identified
    } == TYPES_THAT_KEEP_THEIR_CATEGORY


def test_a_document_names_the_categories_of_this_release_or_of_an_earlier_one(monkeypatch: pytest.MonkeyPatch) -> None:
    assert NAMED.validate_python(RESOURCE_CATEGORIES_DIGEST) == RESOURCE_CATEGORIES_DIGEST
    assert categories_of_digest(RESOURCE_CATEGORIES_DIGEST) is SHIPPED_CATEGORY_TABLE
    with pytest.raises(ValidationError, match="this release of the contract or an earlier one shipped"):
        NAMED.validate_python(UNKNOWN)
    earlier = ship_earlier(monkeypatch, "aws_kms_key")
    assert NAMED.validate_python(earlier) == earlier
    assert categories_of_digest(earlier).category_of("terraform", "aws", "aws_kms_key") is None
