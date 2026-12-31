"""Every cloud provider the contract supports: the shapes of its documents and the rules of its identifiers.

A new provider adds its own module beside this one, its variant to each union here, one entry to ``CLOUD_PROVIDERS``,
and its resource categories (``categories``). Shared modules import these names, never a provider's own module.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Annotated, TypeAlias

from pydantic import Field

from iltero_schemas.models.providers.aws import (
    ARN_SHAPES,
    SCHEME_AWS_ARN,
    AwsAccounts,
    AwsAccountsRead,
    AwsCloudSide,
    AwsReadIdentity,
    AwsResolver,
    account_and_region_of_arn,
    resource_type_of_arn,
)

__all__ = [
    "AccountsRead",
    "CLOUD_PROVIDERS",
    "CloudProvider",
    "CloudSide",
    "ExpectedAccounts",
    "ReadIdentity",
    "Resolver",
]

# The accounts one provider's readings are expected to cover. One variant per provider.
ExpectedAccounts: TypeAlias = Annotated[AwsAccounts, Field(discriminator="provider")]
# The accounts and regions a reading of one provider covered. One variant per provider.
AccountsRead: TypeAlias = Annotated[AwsAccountsRead, Field(discriminator="provider")]
# The resource in the cloud, by the one identifier its provider guarantees is unique. One variant per provider.
CloudSide: TypeAlias = Annotated[AwsCloudSide, Field(discriminator="provider")]
# The identity of a resource a reading names, whatever its category. One variant per provider.
ReadIdentity: TypeAlias = Annotated[AwsReadIdentity, Field(discriminator="provider")]
# The resolver of one cloud provider: its version, and the resource types verified for it at the time.
Resolver: TypeAlias = Annotated[AwsResolver, Field(discriminator="provider")]


@dataclass(frozen=True)
class CloudProvider:
    """How one provider's identifiers are written and read."""

    read_identity: type[AwsReadIdentity]
    """The model of an identity a reading names."""
    identity_scheme: str
    """The scheme the provider's identifiers are written in."""
    category_of_identity: Callable[[str], str | None]
    """The category of the resource an identifier names; None for one the contract does not know."""
    account_and_region_of_identity: Callable[[str], tuple[str | None, str | None]]
    """The account and the region an identifier names, each None when it names none."""
    identified_categories: frozenset[str]
    """Every category an identifier can name."""


# One entry per provider, by the name its documents give in ``provider``.
CLOUD_PROVIDERS: Mapping[str, CloudProvider] = MappingProxyType(
    {
        "aws": CloudProvider(
            read_identity=AwsReadIdentity,
            identity_scheme=SCHEME_AWS_ARN,
            category_of_identity=resource_type_of_arn,
            account_and_region_of_identity=account_and_region_of_arn,
            identified_categories=frozenset(ARN_SHAPES),
        )
    }
)
