from __future__ import annotations

import json
import re
from importlib import resources

import pytest

from iltero_schemas.assertions.paths import SHIPPED_DOCUMENTS
from iltero_schemas.ast.document import load_document
from iltero_schemas.categories import (
    RESOURCE_CATEGORIES,
    TOOL_CATEGORIES,
    UNCATEGORIZED,
    UNCATEGORIZED_TYPES,
    category_of,
)
from iltero_schemas.categories.common.shipped import SHIPPED_CATEGORY_TABLE


def test_every_category_a_table_gives_is_one_its_provider_lists() -> None:
    for table in TOOL_CATEGORIES.values():
        assert set(table) <= set(RESOURCE_CATEGORIES)
        for provider, types in table.items():
            assert set(types.values()) <= RESOURCE_CATEGORIES[provider]


def test_every_category_a_provider_lists_is_given_to_some_type() -> None:
    for provider, categories in RESOURCE_CATEGORIES.items():
        given = {category for table in TOOL_CATEGORIES.values() for category in table.get(provider, {}).values()}
        assert given == categories


def test_a_type_the_table_lacks_has_no_category() -> None:
    assert category_of("terraform", "aws", "aws_db_instance") == "rds_instance"
    assert category_of("terraform", "aws", "aws_new_thing") is None
    assert category_of("terraform", "google", "google_kms_key") is None


ACCESS_AND_STORAGE_TYPES = {
    "aws_iam_user_login_profile": "iam_user_console_password",
    "aws_identitystore_user": "identity_center_user",
    "aws_identitystore_group": "identity_center_group",
    "aws_identitystore_group_membership": "identity_center_group_membership",
    "aws_ssoadmin_permission_set": "identity_center_permission_set",
    "aws_ssoadmin_account_assignment": "identity_center_account_assignment",
    "aws_ssoadmin_managed_policy_attachment": "identity_center_policy_attachment",
    "aws_ssoadmin_customer_managed_policy_attachment": "identity_center_policy_attachment",
    "aws_ssoadmin_permission_set_inline_policy": "identity_center_inline_policy",
    "aws_ssoadmin_permissions_boundary_attachment": "identity_center_permissions_boundary",
    "aws_rds_cluster": "rds_cluster",
    "aws_dynamodb_table": "dynamodb_table",
    "aws_ebs_volume": "ebs_volume",
    "aws_ebs_snapshot": "ebs_snapshot",
    "aws_db_snapshot": "rds_instance_snapshot",
    "aws_db_cluster_snapshot": "rds_cluster_snapshot",
}
# A type that is another form of one above has the same category, so a check about the category covers it too.
SIBLING_TYPES = {
    "aws_ebs_snapshot_copy": "ebs_snapshot",
    "aws_ebs_snapshot_import": "ebs_snapshot",
    "aws_ebs_volume_copy": "ebs_volume",
    "aws_db_snapshot_copy": "rds_instance_snapshot",
    "aws_rds_cluster_snapshot_copy": "rds_cluster_snapshot",
    "aws_ssoadmin_managed_policy_attachments_exclusive": "identity_center_policy_attachment",
    "aws_ssoadmin_customer_managed_policy_attachments_exclusive": "identity_center_policy_attachment",
    "aws_rds_cluster_instance": "rds_instance",
}


@pytest.mark.parametrize(("resource_type", "category"), sorted({**ACCESS_AND_STORAGE_TYPES, **SIBLING_TYPES}.items()))
def test_each_access_and_storage_type_has_the_category_its_checks_name(resource_type: str, category: str) -> None:
    assert category_of("terraform", "aws", resource_type) == category


def test_an_uncategorized_type_has_no_category() -> None:
    for tool, listed in UNCATEGORIZED_TYPES.items():
        for provider, types in listed.items():
            assert provider in RESOURCE_CATEGORIES
            assert not types & set(TOOL_CATEGORIES[tool][provider])
            assert all(
                SHIPPED_CATEGORY_TABLE.is_uncategorized(tool, provider, each)
                and category_of(tool, provider, each) is None
                for each in types
            )
    assert not SHIPPED_CATEGORY_TABLE.is_uncategorized("terraform", "aws", "aws_new_thing")
    assert not SHIPPED_CATEGORY_TABLE.is_uncategorized("terraform", "google", "aws_placement_group")


def test_no_provider_lists_the_text_for_an_uncategorized_type_as_a_category() -> None:
    assert all(UNCATEGORIZED not in categories for categories in RESOURCE_CATEGORIES.values())


@pytest.mark.parametrize("tool", sorted(TOOL_CATEGORIES))
def test_each_uncategorized_type_says_why_and_when_it_was_reviewed(tool: str) -> None:
    listed = json.loads(
        (resources.files("iltero_schemas.categories.iac") / f"{tool}_uncategorized.json").read_text("utf-8")
    )
    for types in listed.values():
        assert list(types) == sorted(types)
        for review in types.values():
            assert set(review) == {"provider_version", "reason", "reviewed_on"}
            assert review["reason"].endswith(".")
            assert re.fullmatch(r"\d{4}-\d{2}-\d{2}", review["reviewed_on"])


ACCESS_CHANGE_APPROVED = "ILT.IAC.CHANGE.APPROVAL.ACCESS_CHANGE_APPROVED"
# The categories the check of an access change does not cover: resources that hold data, and the people and groups that
# access is given to.
NOT_COVERED = {
    "dynamodb_table",
    "ebs_snapshot",
    "ebs_volume",
    "iam_group",
    "identity_center_group",
    "identity_center_user",
    "rds_cluster",
    "rds_instance",
    "s3_bucket",
}


def test_the_check_of_an_access_change_names_every_category_that_is_not_listed_as_not_covered() -> None:
    """A category this check does not name leaves a change of only that category out of its scope, so a new category is
    either named by the check or listed here as not covered."""
    document = load_document(SHIPPED_DOCUMENTS[ACCESS_CHANGE_APPROVED].read_text(encoding="utf-8"))
    (selector,) = document["spec"]["target"]["resources"]
    assert selector["provider"] == "aws"
    assert set(selector["categories"]) == RESOURCE_CATEGORIES["aws"] - NOT_COVERED


@pytest.mark.parametrize(
    ("resource_type", "category"),
    [
        ("aws_s3_bucket_policy", "resource_policy"),
        ("aws_kms_key_policy", "resource_policy"),
        ("aws_lambda_permission", "resource_policy"),
        ("aws_s3_bucket_public_access_block", "public_access_setting"),
        ("aws_ram_resource_share", "resource_sharing"),
        ("aws_organizations_policy", "organization_policy"),
        ("aws_eks_access_entry", "workload_identity"),
        ("aws_key_pair", "login_credential"),
        ("aws_default_security_group", "security_group"),
        ("aws_default_network_acl", "network_acl"),
        ("aws_network_interface_sg_attachment", "security_group_association"),
        ("aws_network_acl_association", "network_acl_association"),
    ],
)
def test_a_type_that_decides_access_has_the_category_that_says_how(resource_type: str, category: str) -> None:
    assert category_of("terraform", "aws", resource_type) == category


@pytest.mark.parametrize("resource_type", ["aws_cloudwatch_dashboard", "aws_lb", "aws_lambda_function"])
def test_a_type_nobody_reviewed_has_no_category(resource_type: str) -> None:
    assert category_of("terraform", "aws", resource_type) is None
    assert not SHIPPED_CATEGORY_TABLE.is_uncategorized("terraform", "aws", resource_type)
