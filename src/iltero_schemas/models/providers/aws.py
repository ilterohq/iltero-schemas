"""Amazon Web Services (AWS), the first cloud provider the contract supports.

AWS names each resource by an Amazon Resource Name (ARN). This module holds
the rules an ARN must follow for each resource type a resolver may resolve. It
also holds the AWS variants of two shared shapes: the cloud side of a
resolved identity, and the resolver that wrote it. Each cloud provider keeps
its own rules and variants in its own module, so another provider adds a
module and changes none here.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from types import MappingProxyType
from typing import Annotated, Final, Literal

from pydantic import Field, model_validator

from iltero_schemas.models.common.assertion import VERSION_MAX_LENGTH, VERSION_PATTERN
from iltero_schemas.models.common.base import StrictModel, sorted_unique

__all__ = [
    "ARN_MAX_LENGTH",
    "ARN_SHAPES",
    "Arn",
    "ArnIdentifier",
    "AwsAccountId",
    "AwsAccounts",
    "AwsAccountsRead",
    "AwsCloudSide",
    "AwsReadIdentity",
    "AwsRegion",
    "AwsResolver",
    "AwsResourceType",
    "KMS_KEY_ID",
    "MAX_ACCOUNTS",
    "PARTITIONS",
    "RESERVED_BUCKET_PREFIXES",
    "RESERVED_BUCKET_SUFFIXES",
    "SCHEME_AWS_ARN",
    "account_and_region_of_arn",
    "arn_matches",
    "is_arn",
    "resource_type_of_arn",
]

# The scheme a cloud identifier is written in when it is an ARN.
SCHEME_AWS_ARN: Final = "aws_arn"
# The AWS resource types a resolver may bind in this version.
AwsResourceType = Literal["s3_bucket", "rds_instance", "security_group", "iam_role", "kms_key"]
# The longest ARN AWS documents for any of these types is well under this.
ARN_MAX_LENGTH = 2048
PARTITIONS = frozenset({"aws", "aws-cn", "aws-us-gov", "aws-iso", "aws-iso-b", "aws-iso-e", "aws-iso-f", "aws-eusc"})
_REGION = re.compile(r"[a-z]{2}(-[a-z]+)+-[0-9]{1,2}")
_ACCOUNT = re.compile(r"[0-9]{12}")
# An IAM path segment: printable ASCII except "/" and the wildcards "*" and "?".
_IAM_PATH_SEGMENT = r"[!-)+-.0->@-~]+"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
# A KMS key id: a UUID, or "mrk-" and 32 hex digits for a key that spans regions.
KMS_KEY_ID = rf"({_UUID}|mrk-[0-9a-f]{{32}})"
# Bucket names S3 keeps for access points, directory buckets and other special kinds. None of them
# is an ordinary bucket, and no ordinary bucket has one.
RESERVED_BUCKET_PREFIXES = ("xn--", "sthree-", "amzn-s3-demo-")
RESERVED_BUCKET_SUFFIXES = ("-s3alias", "--ol-s3", ".mrap", "--x-s3", "--table-s3")
# An S3 bucket name as S3 issues it: 3 to 63 lowercase letters, digits, dots and hyphens, starting and
# ending with a letter or a digit. It never holds two dots in a row, never looks like an IP address, and
# never uses a reserved prefix or suffix.
_S3_BUCKET = (
    r"(?!.*\.\.)"
    r"(?![0-9]{1,3}(\.[0-9]{1,3}){3}$)"
    + "".join(rf"(?!{re.escape(prefix)})" for prefix in RESERVED_BUCKET_PREFIXES)
    + r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]"
    + "".join(rf"(?<!{re.escape(suffix)})" for suffix in RESERVED_BUCKET_SUFFIXES)
)
# An RDS instance identifier as RDS issues it: 1 to 63 lowercase letters, digits and hyphens, starting with a
# letter. RDS stores it in lowercase, so one instance has one ARN. It never ends with a hyphen and never holds
# two hyphens in a row.
_RDS_INSTANCE = r"(?![a-z0-9-]*--)[a-z][a-z0-9-]{0,62}(?<!-)"
# Per type: the service, whether the ARN names a region, and the full rule for its resource part.
# The mapping is read-only, so no consumer can change a rule at run time.
ARN_SHAPES: Mapping[AwsResourceType, tuple[str, bool, re.Pattern[str]]] = MappingProxyType(
    {
        "s3_bucket": ("s3", False, re.compile(_S3_BUCKET)),
        "rds_instance": ("rds", True, re.compile(rf"db:{_RDS_INSTANCE}")),
        "security_group": ("ec2", True, re.compile(r"security-group/sg-[0-9a-f]{8}([0-9a-f]{9})?")),
        "iam_role": ("iam", False, re.compile(rf"role/({_IAM_PATH_SEGMENT}/)*[\w+=,.@-]{{1,64}}", re.ASCII)),
        "kms_key": ("kms", True, re.compile(rf"key/{KMS_KEY_ID}")),
    }
)


def arn_matches(resource_type: AwsResourceType, arn: str) -> bool:
    """Whether ``arn`` is an Amazon Resource Name of the category ``resource_type`` names, and nothing more."""
    parts = arn.split(":", 5)
    if len(parts) != 6 or parts[0] != "arn" or parts[1] not in PARTITIONS:
        return False
    service, regional, resource_rule = ARN_SHAPES[resource_type]
    _, _, arn_service, region, account, resource = parts
    if arn_service != service or not resource_rule.fullmatch(resource):
        return False
    if regional:
        return bool(_REGION.fullmatch(region) and _ACCOUNT.fullmatch(account))
    # S3 names neither a region nor an account; IAM is global but names its account.
    return region == "" and (account == "" if service == "s3" else bool(_ACCOUNT.fullmatch(account)))


Arn = Annotated[str, Field(min_length=1, max_length=ARN_MAX_LENGTH)]
AwsAccountId = Annotated[str, Field(pattern=f"^{_ACCOUNT.pattern}$")]
AwsRegion = Annotated[str, Field(pattern=f"^{_REGION.pattern}$")]
# The most accounts or regions one provider's list names.
MAX_ACCOUNTS = 1024


def resource_type_of_arn(arn: str) -> AwsResourceType | None:
    """The resource type ``arn`` names, one of the types a resolver may bind, or None when it names no such type: an
    ARN of another service or category, or one that is no ARN. Only the types of ``ARN_SHAPES`` are told apart, so a
    None never says the ARN is invalid."""
    return next((category for category in ARN_SHAPES if arn_matches(category, arn)), None)


def account_and_region_of_arn(arn: str) -> tuple[str | None, str | None]:
    """The account and the region an ARN names, each None when the ARN names none (an S3 ARN names neither, an IAM ARN
    only an account)."""
    parts = arn.split(":", 5)
    return (parts[4] or None, parts[3] or None) if len(parts) == 6 else (None, None)


def is_arn(value: str) -> bool:
    """Whether ``value`` has the six parts of an ARN, the first two naming the ARN form and a partition, and names a
    service and a resource: the least a cloud resource read from an account must be."""
    parts = value.split(":", 5)
    return len(parts) == 6 and parts[0] == "arn" and parts[1] in PARTITIONS and bool(parts[2]) and bool(parts[5])


class ArnIdentifier(StrictModel):
    """A cloud resource's identifier, written as an Amazon Resource Name (ARN)."""

    scheme: Literal["aws_arn"]
    """Always ``aws_arn``: the identifier is written as an Amazon Resource Name (ARN)."""
    value: Arn
    """The Amazon Resource Name (ARN) that identifies the resource."""


class AwsReadIdentity(StrictModel):
    """A cloud resource a reading of an account names, by its Amazon Resource Name (ARN), whatever its service or
    category."""

    provider: Literal["aws"]
    """Always ``aws``, which tells this identity apart from those of other cloud providers."""
    scheme: Literal["aws_arn"]
    """Always ``aws_arn``: the identifier is written as an Amazon Resource Name (ARN)."""
    value: Arn
    """The Amazon Resource Name (ARN) of the cloud resource the reading names, whatever its service or category."""

    @model_validator(mode="after")
    def _is_an_arn(self) -> AwsReadIdentity:
        if not is_arn(self.value):
            raise ValueError("an identity read from an AWS account is an ARN")
        return self


class AwsAccounts(StrictModel):
    """The Amazon Web Services (AWS) accounts a run's environment expects its readings to cover, sorted, each once."""

    provider: Literal["aws"]
    """Always ``aws``, which tells these accounts apart from those of other cloud providers."""
    accounts: Annotated[list[AwsAccountId], Field(max_length=MAX_ACCOUNTS)]
    """The 12-digit Amazon Web Services (AWS) account ids, sorted, each once."""

    @model_validator(mode="after")
    def _sorted_once(self) -> AwsAccounts:
        if not sorted_unique(self.accounts):
            raise ValueError("the accounts are sorted and named once")
        return self


class AwsAccountsRead(AwsAccounts):
    """The Amazon Web Services (AWS) accounts and regions a reading covered, each sorted and named once."""

    regions: Annotated[list[AwsRegion], Field(max_length=MAX_ACCOUNTS)]
    """The Amazon Web Services (AWS) regions the reading covered, such as ``eu-west-1``; sorted, each once."""

    @model_validator(mode="after")
    def _regions_sorted_once(self) -> AwsAccountsRead:
        if not sorted_unique(self.regions):
            raise ValueError("the regions are sorted and named once")
        return self


class AwsCloudSide(StrictModel):
    """An Amazon Web Services (AWS) resource, by the one identifier AWS guarantees is unique: its Amazon Resource Name
    (ARN)."""

    provider: Literal["aws"]
    """Always ``aws``, which tells this resource apart from those of other cloud providers."""
    resource_type: AwsResourceType
    """The category of the Amazon Web Services (AWS) resource, such as ``s3_bucket`` or ``iam_role``."""
    identifier: ArnIdentifier
    """The Amazon Resource Name (ARN) of the resource, in the form its resource type requires."""

    @model_validator(mode="after")
    def _arn_is_of_the_type(self) -> AwsCloudSide:
        if not arn_matches(self.resource_type, self.identifier.value):
            raise ValueError(f"primary is not the ARN of a {self.resource_type}")
        return self


class AwsResolver(StrictModel):
    """The Amazon Web Services (AWS) resolver that resolved resources: its version, and the resource types it supported
    at the time.

    Only a supported type is ever resolved, so the list says which resources the
    resolver could have resolved at all. An empty list means it resolved none by
    design.
    """

    provider: Literal["aws"]
    """Always ``aws``, which tells this resolver apart from those of other cloud providers."""
    version: Annotated[str, Field(pattern=VERSION_PATTERN, max_length=VERSION_MAX_LENGTH)]
    """The version of the Amazon Web Services (AWS) resolver, the part of the Iltero CLI that resolves a resource to its
    Amazon Resource Name (ARN)."""
    supported_resource_types: list[AwsResourceType]
    """The resource types the resolver could resolve at the time, such as ``s3_bucket``; sorted, each once, and empty
    when it resolved none by design."""

    @model_validator(mode="after")
    def _sorted_once(self) -> AwsResolver:
        if not sorted_unique(self.supported_resource_types):
            raise ValueError("the verified types are sorted and named once")
        return self
