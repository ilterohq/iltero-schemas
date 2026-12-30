"""The AWS naming rules: an ARN of the right kind and nothing more, and the rules cannot be changed."""

from __future__ import annotations

import re
from typing import get_args

import pytest
from pydantic import ValidationError

from iltero_schemas.categories.common.vocabulary import RESOURCE_CATEGORIES
from iltero_schemas.models.iac.resource_identities import CloudSide, Resolver
from iltero_schemas.models.providers.aws import (
    ARN_SHAPES,
    SCHEME_AWS_ARN,
    ArnIdentifier,
    AwsAccounts,
    AwsAccountsRead,
    AwsReadIdentity,
    AwsResourceType,
    account_and_region_of_arn,
    arn_matches,
    is_arn,
    resource_type_of_arn,
)
from tests.conftest import ACCOUNT, ARNS, REGION, arn, variant_providers


def test_every_resource_type_has_a_naming_rule_and_a_stand_in() -> None:
    assert set(ARN_SHAPES) == set(ARNS) == set(get_args(AwsResourceType))


@pytest.mark.parametrize("resource_type", sorted(ARNS))
def test_each_type_accepts_its_own_arn_and_no_other(resource_type: AwsResourceType) -> None:
    assert arn_matches(resource_type, ARNS[resource_type])
    for other, value in ARNS.items():
        if other != resource_type:
            assert not arn_matches(resource_type, value)


@pytest.mark.parametrize(
    ("resource_type", "value"),
    [
        ("iam_role", arn("iam", "", ACCOUNT, "role/deployer")),
        ("kms_key", arn("kms", REGION, ACCOUNT, "key/mrk-" + "0" * 32)),
        ("security_group", arn("ec2", REGION, ACCOUNT, "security-group/sg-0123abcd")),
        ("s3_bucket", arn("s3", "", "", "logs-bucket", partition="aws-us-gov")),
        ("rds_instance", arn("rds", "ap-southeast-12", ACCOUNT, "db:payments", partition="aws-cn")),
    ],
    ids=["role without path", "multi-region key", "short group id", "government partition", "two-digit region"],
)
def test_an_arn_of_every_documented_form_is_accepted(resource_type: AwsResourceType, value: str) -> None:
    assert arn_matches(resource_type, value)


@pytest.mark.parametrize(
    ("resource_type", "value"),
    [
        ("rds_instance", arn("rds", REGION, "12345", "db:payments")),
        ("rds_instance", arn("rds", REGION, ACCOUNT + "\n", "db:payments")),
        ("rds_instance", arn("rds", "", ACCOUNT, "db:payments")),
        ("rds_instance", arn("rds", REGION + "\n", ACCOUNT, "db:payments")),
        ("rds_instance", arn("rds", REGION, ACCOUNT, "db:")),
        ("rds_instance", arn("rds", REGION, ACCOUNT, "db:*")),
        ("rds_instance", arn("rds", REGION, ACCOUNT, "db:a:b")),
        ("s3_bucket", arn("s3", REGION, "", "logs-bucket")),
        ("s3_bucket", arn("s3", "", ACCOUNT, "logs-bucket")),
        ("s3_bucket", arn("s3", "", "", "logs-bucket/key.txt")),
        ("s3_bucket", arn("s3", "", "", "*")),
        ("s3_bucket", arn("s3", "", "", "logs-bucket/secret=hunter2")),
        ("s3_bucket", arn("s3", "", "", "logs bucket")),
        ("iam_role", arn("iam", REGION, ACCOUNT, "role/deployer")),
        ("iam_role", arn("iam", "", ACCOUNT, "user/deployer")),
        ("iam_role", arn("iam", "", ACCOUNT, "role/*")),
        ("iam_role", arn("iam", "", ACCOUNT, "role//")),
        ("iam_role", arn("iam", "", ACCOUNT, "role/déployeur")),
        ("security_group", arn("ec2", REGION, ACCOUNT, "security-group/x/../sg-0123abcd")),
        ("kms_key", arn("kms", REGION, ACCOUNT, "alias/deployer")),
        ("kms_key", arn("kms", REGION, ACCOUNT, "key/*")),
        ("s3_bucket", arn("s3", "", "", "logs-bucket", partition="gcp")),
        ("s3_bucket", arn("s3", "", "", "logs-bucket", partition="aws-evil")),
        ("s3_bucket", arn("s3", "", "", "logs-bucket", partition="aws\n")),
        ("s3_bucket", "logs-bucket"),
        ("s3_bucket", arn("s3", "", "", "192.168.0.1")),
        ("s3_bucket", arn("s3", "", "", "a..b")),
        ("s3_bucket", arn("s3", "", "", "xn--logs")),
        ("s3_bucket", arn("s3", "", "", "logs-s3alias")),
        ("s3_bucket", arn("s3", "", "", "logs.mrap")),
        ("s3_bucket", arn("s3", "", "", "Logs-Bucket")),
        ("rds_instance", arn("rds", REGION, ACCOUNT, "db:payments-")),
        ("rds_instance", arn("rds", REGION, ACCOUNT, "db:pay--ments")),
        ("rds_instance", arn("rds", REGION, ACCOUNT, "db:1payments")),
        ("rds_instance", arn("rds", REGION, ACCOUNT, "db:" + "a" * 64)),
        ("rds_instance", arn("rds", REGION, ACCOUNT, "db:Payments")),
    ],
    ids=[
        "short account",
        "account and newline",
        "no region",
        "region and newline",
        "empty name",
        "wildcard database",
        "extra part",
        "s3 region",
        "s3 account",
        "s3 object",
        "wildcard bucket",
        "free text",
        "non-breaking space",
        "iam region",
        "iam user",
        "wildcard role",
        "empty role name",
        "non-ascii role",
        "path in group",
        "kms alias",
        "wildcard key",
        "other provider",
        "unknown partition",
        "partition and newline",
        "not an arn",
        "bucket like an ip address",
        "two dots in a row",
        "reserved bucket prefix",
        "reserved bucket suffix",
        "multi-region access point suffix",
        "uppercase bucket",
        "rds id ending in a hyphen",
        "rds id with two hyphens",
        "rds id starting with a digit",
        "rds id too long",
        "uppercase rds id",
    ],
)
def test_an_arn_that_is_not_exactly_one_resource_of_the_type_is_refused(
    resource_type: AwsResourceType, value: str
) -> None:
    assert not arn_matches(resource_type, value)


def test_the_naming_rules_cannot_be_changed() -> None:
    with pytest.raises(TypeError):
        ARN_SHAPES["s3_bucket"] = ("s3", False, re.compile(".*"))  # type: ignore[index]


def test_the_resource_identities_writes_the_arn_scheme_as_named() -> None:
    assert get_args(ArnIdentifier.model_fields["scheme"].annotation) == (SCHEME_AWS_ARN,)


def test_every_cloud_provider_has_a_cloud_side_and_a_resolver() -> None:
    """A cloud is added as both variants at once, so the two types always accept the same providers."""
    assert variant_providers(CloudSide) == variant_providers(Resolver) == {"aws"}


def test_every_aws_resource_an_identity_names_is_a_kind_a_selector_can_name() -> None:
    assert set(get_args(AwsResourceType)) <= RESOURCE_CATEGORIES["aws"]


OTHER = "9999" + "8888" + "7777"


def test_accounts_are_twelve_digits_sorted_and_named_once() -> None:
    assert AwsAccounts(provider="aws", accounts=[ACCOUNT, OTHER]).accounts == [ACCOUNT, OTHER]
    for accounts in (["x"], [ACCOUNT[:-1]], [OTHER, ACCOUNT], [ACCOUNT, ACCOUNT]):
        with pytest.raises(ValidationError):
            AwsAccounts(provider="aws", accounts=accounts)


def test_regions_are_sorted_and_named_once() -> None:
    assert AwsAccountsRead(provider="aws", accounts=[], regions=[REGION, "us-east-1"]).regions == [REGION, "us-east-1"]
    for regions in (["us-east-1", REGION], [REGION, REGION], ["nowhere"]):
        with pytest.raises(ValidationError):
            AwsAccountsRead(provider="aws", accounts=[], regions=regions)


@pytest.mark.parametrize(("kind", "value"), sorted(ARNS.items()))
def test_the_resource_type_of_an_arn_is_the_type_whose_rule_it_follows(kind: str, value: str) -> None:
    assert resource_type_of_arn(value) == kind


def test_an_arn_of_a_service_or_kind_no_rule_covers_has_no_resource_type() -> None:
    assert resource_type_of_arn(arn("lambda", REGION, ACCOUNT, "function:worker")) is None
    assert resource_type_of_arn(arn("iam", "", ACCOUNT, "user/someone")) is None
    assert resource_type_of_arn("not an arn") is None


def test_a_read_identity_is_an_arn_of_any_service_and_nothing_else() -> None:
    lambda_arn = arn("lambda", REGION, ACCOUNT, "function:worker")
    assert AwsReadIdentity(provider="aws", scheme="aws_arn", value=lambda_arn).value == lambda_arn
    assert is_arn(lambda_arn) and not is_arn("arn:nowhere:s3:::bucket") and not is_arn(arn("", "", "", "x"))
    with pytest.raises(ValidationError, match="an ARN"):
        AwsReadIdentity(provider="aws", scheme="aws_arn", value="logs-bucket")


def test_the_account_and_region_an_arn_names() -> None:
    assert account_and_region_of_arn(ARNS["rds_instance"]) == (ACCOUNT, REGION)
    assert account_and_region_of_arn(ARNS["iam_role"]) == (ACCOUNT, None)
    assert account_and_region_of_arn(ARNS["s3_bucket"]) == (None, None)
    assert account_and_region_of_arn("not an arn") == (None, None)
