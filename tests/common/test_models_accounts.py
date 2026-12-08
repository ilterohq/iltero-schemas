"""Accounts: the provider and kind of each account the contract names, and who started a CI run or its attempt."""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import TypeAdapter, ValidationError

from iltero_schemas.models.common.accounts import (
    ACCOUNT_KINDS,
    ACCOUNT_PROVIDER_OF_CI_SYSTEM,
    ACCOUNT_PROVIDERS,
    Account,
    Actor,
    CiStarter,
    check_starter_provider,
)
from iltero_schemas.models.common.ci import CI_SYSTEMS

ACCOUNT: dict[str, Any] = {"provider": "github", "id": "4410001", "account_kind": "user"}
CI_STARTER: TypeAdapter[Any] = TypeAdapter(CiStarter)


@pytest.mark.parametrize("kind", ["user", "machine_user", "app"])
def test_an_account_names_its_kind(kind: str) -> None:
    assert Account.model_validate({**ACCOUNT, "account_kind": kind}).account_kind == kind
    assert kind in ACCOUNT_KINDS


@pytest.mark.parametrize("kind", ["bot", "organization", "", "User"])
def test_an_account_kind_other_than_user_machine_user_or_app_is_refused(kind: str) -> None:
    with pytest.raises(ValidationError, match="Input should be 'user', 'machine_user' or 'app'"):
        Account.model_validate({**ACCOUNT, "account_kind": kind})


def test_an_account_without_a_kind_is_refused() -> None:
    with pytest.raises(ValidationError, match="account_kind"):
        Account.model_validate({"provider": "github", "id": "4410001"})


def test_a_named_ci_starter_holds_an_account() -> None:
    starter = CI_STARTER.validate_python({"outcome": "named", "account": ACCOUNT})
    assert starter.account.account_kind == "user"
    with pytest.raises(ValidationError, match="account"):
        CI_STARTER.validate_python({"outcome": "named"})


@pytest.mark.parametrize("outcome", ["named_nobody", "could_not_read", "account_of_another_kind"])
def test_a_ci_starter_not_named_holds_no_account(outcome: str) -> None:
    CI_STARTER.validate_python({"outcome": outcome})
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        CI_STARTER.validate_python({"outcome": outcome, "account": ACCOUNT})


def test_a_ci_starter_with_another_outcome_is_refused() -> None:
    with pytest.raises(ValidationError, match="does not match any of the expected tags"):
        CI_STARTER.validate_python({"outcome": "not_read"})


@pytest.mark.parametrize("provider", ["gitlab", "github_actions", "", "GitHub"])
def test_an_account_at_a_provider_the_contract_does_not_know_is_refused(provider: str) -> None:
    with pytest.raises(ValidationError, match="Input should be 'github' or 'iltero'"):
        Actor.model_validate({"provider": provider, "id": "4410001"})
    with pytest.raises(ValidationError, match="Input should be 'github' or 'iltero'"):
        Account.model_validate({**ACCOUNT, "provider": provider})
    assert set(ACCOUNT_PROVIDERS) == {"github", "iltero"}


def test_each_ci_system_names_its_accounts_in_one_namespace() -> None:
    assert set(ACCOUNT_PROVIDER_OF_CI_SYSTEM) == set(CI_SYSTEMS)
    assert set(ACCOUNT_PROVIDER_OF_CI_SYSTEM.values()) <= set(ACCOUNT_PROVIDERS)


def test_a_ci_system_the_contract_names_no_accounts_for_is_refused_in_plain_words() -> None:
    starter = CI_STARTER.validate_python({"outcome": "named", "account": ACCOUNT})
    with pytest.raises(ValueError, match="names no accounts for the CI system gitlab_ci"):
        check_starter_provider("gitlab_ci", starter, "a run statement names who started the run")  # type: ignore[arg-type]
