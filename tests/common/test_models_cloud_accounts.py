"""The cloud accounts a runtime check's environment expects and the accounts a reading covered."""

from __future__ import annotations

import pytest

from iltero_schemas.models.common.cloud_accounts import accounts_not_expected, check_one_entry_per_provider
from iltero_schemas.models.providers.aws import AwsAccounts, AwsAccountsRead
from tests.conftest import ACCOUNT

OTHER = "9999" + "8888" + "7777"


def test_the_accounts_not_expected_are_those_read_that_the_provider_does_not_name() -> None:
    expected = [AwsAccounts(provider="aws", accounts=[ACCOUNT])]
    read = [AwsAccountsRead(provider="aws", accounts=sorted([ACCOUNT, OTHER]), regions=[])]
    assert accounts_not_expected(expected, read) == [("aws", OTHER)]
    assert accounts_not_expected(expected, [AwsAccountsRead(provider="aws", accounts=[ACCOUNT], regions=[])]) == []
    assert accounts_not_expected([], read) == [("aws", account) for account in sorted([ACCOUNT, OTHER])]


def test_a_provider_is_named_once() -> None:
    entry = AwsAccounts(provider="aws", accounts=[])
    check_one_entry_per_provider([entry], "the entries")
    with pytest.raises(ValueError, match="sorted by provider, one entry for each"):
        check_one_entry_per_provider([entry, entry], "the entries")
