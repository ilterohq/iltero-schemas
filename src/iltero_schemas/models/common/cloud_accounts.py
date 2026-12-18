"""The cloud accounts a runtime check's environment expects its readings to cover, and the accounts a reading covered.

Each cloud provider's shape is one variant, chosen by ``provider`` (``models.providers``); this module holds what holds
for all of them: at most one entry for each provider, sorted, and which accounts a reading covered that the run's
environment does not expect.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Annotated, TypeAlias

from pydantic import Field

from iltero_schemas.models.common.base import sorted_unique
from iltero_schemas.models.providers.aws import AwsAccounts, AwsAccountsRead

__all__ = [
    "AccountsRead",
    "ExpectedAccounts",
    "MAX_CLOUD_PROVIDERS",
    "accounts_not_expected",
    "check_one_entry_per_provider",
]

# More cloud providers than one environment is ever read from.
MAX_CLOUD_PROVIDERS = 16
# The accounts one provider's readings are expected to cover. One variant per provider.
ExpectedAccounts: TypeAlias = Annotated[AwsAccounts, Field(discriminator="provider")]
# The accounts and regions a reading of one provider covered. One variant per provider.
AccountsRead: TypeAlias = Annotated[AwsAccountsRead, Field(discriminator="provider")]


def check_one_entry_per_provider(entries: Sequence[ExpectedAccounts], name: str) -> None:
    """Raise ``ValueError`` unless ``entries`` are sorted by provider, each provider once."""
    if not sorted_unique([entry.provider for entry in entries]):
        raise ValueError(f"{name} are sorted by provider, one entry for each")


def accounts_not_expected(expected: Sequence[ExpectedAccounts], read: Sequence[AccountsRead]) -> list[tuple[str, str]]:
    """Each (provider, account) a reading covered that ``expected`` does not name for that provider, in the order the
    reading lists them. A provider ``expected`` names no entry for expects no account."""
    allowed = {entry.provider: set(entry.accounts) for entry in expected}
    return [
        (entry.provider, account)
        for entry in read
        for account in entry.accounts
        if account not in allowed.get(entry.provider, set())
    ]
