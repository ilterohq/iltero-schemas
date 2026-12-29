"""The resource categories a selector may name: per provider, a closed list of tool-independent names.

A category names what a resource is, whichever tool declared it: ``rds_instance``
for an RDS database instance whether Terraform, OpenTofu or Pulumi spells its
type. A tool's table (``categories.iac.tables``) maps each of its resource types to a
category; a selector names categories, so one assertion holds for every tool. A category
with no cloud object of its own, such as an IAM role's inline policy, is a category
of its own. A provider with no list here has no categories a selector can name.

These categories group many resource types by what they decide about access:

- ``resource_policy``: a policy written on a resource, or one statement of it, that says who may use the resource. It
  covers the policies of buckets, keys, queues, topics, secrets, functions and the rest. Deleting one counts as a
  change to access, since it can remove a denial.
- ``public_access_setting``: a setting, other than a policy, that opens or closes a way to reach a resource or an
  account, such as a bucket's public access block, its access control list or a function's web address.
- ``resource_sharing``: a share of a resource, an image or a snapshot with another account, an organization, everyone,
  or a named person, group or role; its acceptance; or a setting that turns such sharing on.
- ``organization_policy``: a policy on the accounts of an organization, who administers the organization or a service
  for all its accounts, or which services may act in all of them.
- ``workload_identity``: which program, device, database or signed-in person may act as which role, which outside
  identities are trusted for that, or who may enter a cluster and what they may do there.
- ``login_credential``: a credential or a user account of a service that a person, a program or a device signs in with.
- ``security_group_association`` and ``network_acl_association``: which resource a security group or a network ACL
  applies to.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType

__all__ = ["RESOURCE_CATEGORIES"]

RESOURCE_CATEGORIES: Mapping[str, frozenset[str]] = MappingProxyType(
    {
        "aws": frozenset(
            {
                "dynamodb_table",
                "ebs_snapshot",
                "ebs_volume",
                "iam_access_key",
                "iam_group",
                "iam_group_membership",
                "iam_group_policy",
                "iam_identity_provider",
                "iam_instance_profile",
                "iam_policy",
                "iam_policy_attachment",
                "iam_role",
                "iam_role_policy",
                "iam_user",
                "iam_user_console_password",
                "iam_user_policy",
                "identity_center_account_assignment",
                "identity_center_group",
                "identity_center_group_membership",
                "identity_center_inline_policy",
                "identity_center_permission_set",
                "identity_center_permissions_boundary",
                "identity_center_policy_attachment",
                "identity_center_user",
                "kms_alias",
                "kms_grant",
                "kms_key",
                "login_credential",
                "network_acl",
                "network_acl_association",
                "network_acl_rule",
                "organization_policy",
                "public_access_setting",
                "rds_cluster",
                "rds_cluster_snapshot",
                "rds_instance",
                "rds_instance_snapshot",
                "resource_policy",
                "resource_sharing",
                "s3_bucket",
                "security_group",
                "security_group_association",
                "security_group_rule",
                "workload_identity",
            }
        ),
    }
)
