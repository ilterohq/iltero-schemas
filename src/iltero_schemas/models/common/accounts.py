"""The accounts the contract names: who did something, and what kind of account that is.

An account is named by the system that knows it (the git host, the CI system or Iltero): by that system's stable account
id, or for an Iltero user by their Iltero user id in the organization; never by a login, a name or an address. Its
``provider`` is the namespace its id lives in, one of a closed list: ``github``, GitHub's account namespace, where the
server writes the account's numeric GitHub account id as the id; ``iltero_user_id``, an Iltero user, named by their
Iltero user id in the organization. An Iltero user id is a random lowercase UUID, one per organization and user, not
derived from their Iltero account or any other id of theirs, so a person has a different Iltero user id in each
organization. Iltero keeps which person an Iltero user id stands for; the record does not, so naming the person needs
Iltero, and once Iltero erases that link the record still shows which Iltero user id acted but no longer who it was. The
contract compares ids exactly as given. A new git host or CI system adds a value.
Each CI system names its accounts in one namespace (``ACCOUNT_PROVIDER_OF_CI_SYSTEM``): the accounts that started a run
or an attempt, and the accounts that approved a deployment review. A verifier compares such accounts as given and never
rewrites a provider. An account's kind is what the starter assertions treat as a person:

- ``user``: a user account at the git host or the CI system that the organization has not listed as a machine user. For
  an approval made in Iltero, an Iltero user signed in to Iltero. Every starter assertion that asks for "a person" means
  this kind.
- ``machine_user``: a user account the organization listed as a machine user.
- ``app``: an app's account as the git host reports it. For an approval made in Iltero, a token or key of an Iltero
  user, not a signed-in session; the approval names that user's Iltero user id.

The git host does not tell a machine user from a person, so a machine user the organization has not listed is a
``user``.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from types import MappingProxyType
from typing import Annotated, Final, Literal, get_args

from pydantic import Field, model_validator

from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.ci import CiSystem
from iltero_schemas.models.common.fields import UUID_PATTERN, Identifier
from iltero_schemas.models.common.iltero_user import IlteroUserIdProvider

__all__ = [
    "ACCOUNT_KINDS",
    "ACCOUNT_PROVIDERS",
    "ACCOUNT_PROVIDER_OF_CI_SYSTEM",
    "Account",
    "AccountKind",
    "AccountProvider",
    "Actor",
    "CiStarter",
    "CiStarterNamed",
    "CiStarterNotNamed",
    "ILTERO_USER_ID_PROVIDER",
    "check_starter_provider",
]

_UUID = re.compile(UUID_PATTERN)
AccountKind = Literal["user", "machine_user", "app"]
ACCOUNT_KINDS: tuple[str, ...] = get_args(AccountKind)
# The namespaces an account's id may live in; a new git host or CI system adds its name here.
AccountProvider = Literal["github", IlteroUserIdProvider]
ACCOUNT_PROVIDERS: tuple[str, ...] = get_args(AccountProvider)
# The namespace of Iltero user ids, one per organization and user
# (``iltero_user.IlteroUserIdProvider``).
ILTERO_USER_ID_PROVIDER: Final[AccountProvider] = "iltero_user_id"
# The namespace of the accounts a CI system names: who started a run or an attempt, and who approved a deployment
# review.
ACCOUNT_PROVIDER_OF_CI_SYSTEM: Final[Mapping[CiSystem, AccountProvider]] = MappingProxyType(
    {"github_actions": "github"}
)


class Actor(StrictModel):
    """A person or workload, named by the system that knows them."""

    provider: AccountProvider
    """The namespace the account's id lives in: ``github``, GitHub's accounts, or ``iltero_user_id``, the Iltero users
    of the organization."""
    id: Identifier
    """The account's stable id in its namespace, a lowercase universally unique identifier (UUID) for an Iltero user;
    never a login, a name or an address."""

    @model_validator(mode="after")
    def _iltero_user_id_is_a_uuid(self) -> Actor:
        if self.provider == ILTERO_USER_ID_PROVIDER and not _UUID.fullmatch(self.id):
            raise ValueError(
                "an Iltero user is named by their Iltero user id in the organization, which is a lowercase UUID"
            )
        return self


class Account(Actor):
    """An actor and the kind of account it is."""

    account_kind: AccountKind
    """What kind of account it is: ``user``, a user account the organization has not listed as a machine user;
    ``machine_user``, one it listed; ``app``, an app's account."""


class CiStarterNamed(StrictModel):
    """The account the CI system names as the one that started the CI run or one of its attempts."""

    outcome: Literal["named"]
    """Always ``named``, which tells a starter the CI system names apart from one the server holds no account for."""
    account: Account
    """The account the CI system names as the one that started the run or attempt."""


class CiStarterNotNamed(StrictModel):
    """A CI run or attempt whose starter the server holds no account for: ``named_nobody``, the CI system names no one;
    ``could_not_read``, the server could not read the CI system; ``account_of_another_kind``, the CI system names an
    account of a kind the contract does not know."""

    outcome: Literal["named_nobody", "could_not_read", "account_of_another_kind"]
    """Why the server holds no account: ``named_nobody``, the CI system names no one; ``could_not_read``, the server
    could not read the CI system; ``account_of_another_kind``, the CI system names an account of a kind the contract
    does not know."""


CiStarter = Annotated[CiStarterNamed | CiStarterNotNamed, Field(discriminator="outcome")]


def check_starter_provider(ci_system: CiSystem, starter: CiStarter, who_names_it: str) -> None:
    """Raise ``ValueError`` unless a named ``starter`` is an account in the namespace of ``ci_system``'s accounts.
    ``who_names_it`` opens the refusal, such as "a run statement names who started the run"."""
    if not isinstance(starter, CiStarterNamed):
        return
    expected = ACCOUNT_PROVIDER_OF_CI_SYSTEM.get(ci_system)
    if expected is None:
        raise ValueError(f"{who_names_it}, but the contract names no accounts for the CI system {ci_system}")
    if starter.account.provider != expected:
        namespaces = ", ".join(f"{provider} for {system}" for system, provider in ACCOUNT_PROVIDER_OF_CI_SYSTEM.items())
        raise ValueError(f"{who_names_it} by an account of its CI system: {namespaces}")
