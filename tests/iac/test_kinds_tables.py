from __future__ import annotations

import pytest

from iltero_schemas.kinds import RESOURCE_KINDS, TOOL_KINDS, kind_of


def test_every_kind_a_table_gives_is_one_its_provider_lists() -> None:
    for table in TOOL_KINDS.values():
        assert set(table) <= set(RESOURCE_KINDS)
        for provider, types in table.items():
            assert set(types.values()) <= RESOURCE_KINDS[provider]


def test_every_kind_a_provider_lists_is_given_to_some_type() -> None:
    for provider, kinds in RESOURCE_KINDS.items():
        given = {kind for table in TOOL_KINDS.values() for kind in table.get(provider, {}).values()}
        assert given == kinds


def test_a_type_the_table_lacks_has_no_kind() -> None:
    assert kind_of("terraform", "aws", "aws_db_instance") == "rds_instance"
    assert kind_of("terraform", "aws", "aws_new_thing") is None
    assert kind_of("terraform", "google", "google_kms_key") is None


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
# A type that is another form of one above has the same kind, so a check about the kind covers it too.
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


@pytest.mark.parametrize(("resource_type", "kind"), sorted({**ACCESS_AND_STORAGE_TYPES, **SIBLING_TYPES}.items()))
def test_each_access_and_storage_type_has_the_kind_its_checks_name(resource_type: str, kind: str) -> None:
    assert kind_of("terraform", "aws", resource_type) == kind
