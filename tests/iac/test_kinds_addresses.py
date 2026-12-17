"""What a Terraform address says of its resource's kind, for telling which unresolved resources a cloud resource could
be (``kinds.iac.addresses``)."""

from __future__ import annotations

import pytest

from iltero_schemas.kinds.iac.addresses import RESOURCE_TYPE_OF_ADDRESS, type_could_be_of_kind

TYPE_OF = RESOURCE_TYPE_OF_ADDRESS["terraform"]


@pytest.mark.parametrize(
    ("address", "resource_type"),
    [
        ("aws_s3_bucket.logs", "aws_s3_bucket"),
        ("aws_s3_bucket.logs[0]", "aws_s3_bucket"),
        ('aws_s3_bucket.logs["a.b]c"]', "aws_s3_bucket"),
        ("module.data.aws_db_instance.main", "aws_db_instance"),
        ('module.a["x.y"].module.b[1].aws_kms_key.k', "aws_kms_key"),
        ("data.aws_caller_identity.current", None),
        ("aws_s3_bucket", None),
        ('aws_s3_bucket.logs["open', None),
        ("aws_s3_bucket.logs[0", None),
        ('aws_s3_bucket.logs["a\\"b"]', "aws_s3_bucket"),
        ('aws_s3_bucket.x["a\\"]b"]', "aws_s3_bucket"),
        ('aws_s3_bucket.logs["\\"].module.x"]', "aws_s3_bucket"),
        ('aws_s3_bucket.logs["a\\\\"]', "aws_s3_bucket"),
        ("", None),
    ],
)
def test_the_resource_type_of_a_terraform_address(address: str, resource_type: str | None) -> None:
    assert TYPE_OF(address) == resource_type


@pytest.mark.parametrize(
    ("address", "kind", "could_be"),
    [
        ("aws_db_instance.main", "rds_instance", True),
        ("aws_kms_key.main", "rds_instance", False),
        ("aws_rds_cluster_instance.main", "rds_instance", True),
        ("aws_rds_cluster.main", "rds_instance", False),
        ("aws_rds_cluster.main", None, True),
        ("aws_lambda_function.worker", None, True),
        ("google_sql_database_instance.main", "rds_instance", False),
        ("data.aws_caller_identity.current", "rds_instance", True),
        ("aws_kms_key.main", None, True),
    ],
)
def test_an_address_could_be_of_a_kind_unless_its_own_kind_or_provider_says_otherwise(
    address: str, kind: str | None, could_be: bool
) -> None:
    assert type_could_be_of_kind("terraform", "aws", TYPE_OF(address), kind) is could_be
