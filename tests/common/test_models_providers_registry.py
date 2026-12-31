"""The registry of cloud providers: one entry for each, whose parts agree with the provider's own shapes."""

from __future__ import annotations

from typing import get_args

import pytest

from iltero_schemas.categories.common.shipped import SHIPPED_CATEGORY_TABLE
from iltero_schemas.categories.common.vocabulary import RESOURCE_CATEGORIES
from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.subjects import CLOUD_IDENTITY_SCHEMES
from iltero_schemas.models.iac.identity_resolution import (
    ACCOUNT_AND_REGION_OF_IDENTITY,
    CATEGORY_OF_IDENTITY,
    READ_IDENTITY_OF_PROVIDER,
    READ_IDENTITY_SCHEME_OF_PROVIDER,
)
from iltero_schemas.models.providers import registry
from iltero_schemas.models.providers.registry import CLOUD_PROVIDERS


def _provider_names(model: type[StrictModel]) -> tuple[str, ...]:
    return get_args(model.model_fields["provider"].annotation)


@pytest.mark.parametrize("union", ["AccountsRead", "CloudSide", "ExpectedAccounts", "ReadIdentity", "Resolver"])
def test_every_shape_has_one_variant_for_each_provider(union: str) -> None:
    joined = get_args(getattr(registry, union))[0]
    variants = get_args(joined) or (joined,)
    assert sorted(name for variant in variants for name in _provider_names(variant)) == sorted(CLOUD_PROVIDERS)


def test_each_providers_read_identity_is_written_in_its_scheme() -> None:
    for name, provider in CLOUD_PROVIDERS.items():
        assert _provider_names(provider.read_identity) == (name,)
        assert get_args(provider.read_identity.model_fields["scheme"].annotation) == (provider.identity_scheme,)


def test_the_categories_an_identifier_can_tell_are_ones_a_selector_may_name() -> None:
    for name, provider in CLOUD_PROVIDERS.items():
        assert provider.identified_categories <= RESOURCE_CATEGORIES[name]


def test_every_table_keyed_by_provider_covers_every_provider() -> None:
    for table in (
        ACCOUNT_AND_REGION_OF_IDENTITY,
        CATEGORY_OF_IDENTITY,
        READ_IDENTITY_OF_PROVIDER,
        READ_IDENTITY_SCHEME_OF_PROVIDER,
        SHIPPED_CATEGORY_TABLE.identified_categories,
    ):
        assert table.keys() == CLOUD_PROVIDERS.keys()
    assert {provider.identity_scheme for provider in CLOUD_PROVIDERS.values()} == CLOUD_IDENTITY_SCHEMES
