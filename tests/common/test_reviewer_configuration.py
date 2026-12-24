"""The reviewers an environment required: how they are listed, which accounts may be named, and what they say about
the approver."""

from __future__ import annotations

import json
from typing import Any

import pytest
from pydantic import TypeAdapter, ValidationError

from iltero_schemas.models.common.reviewer_configuration import (
    MAX_REQUIRED_REVIEWERS,
    ApproverAuthority,
    ReviewerConfiguration,
    approver_authority,
)
from iltero_schemas.models.common.server_held_parts import Approval
from tests.conftest import VECTORS

READ_AT = "2026-09-22T13:05:30.000Z"
APPROVER = "583232"
ILTERO_APPROVER = "3f2a1b4c-5d6e-4f70-8a9b-1c2d3e4f5a6b"
ANOTHER_ILTERO_USER = "0c4d9e2a-6b1f-4a37-8e50-7d3f2b9a1c64"
CONFIGURATION: TypeAdapter[Any] = TypeAdapter(ReviewerConfiguration)
APPROVAL: TypeAdapter[Approval] = TypeAdapter(Approval)


def _account(provider: str, account_id: str) -> dict[str, Any]:
    return {"kind": "account", "account": {"provider": provider, "id": account_id}}


def _group(provider: str, group_id: str) -> dict[str, Any]:
    return {"kind": "group", "provider": provider, "id": group_id}


def _required(*reviewers: dict[str, Any], approvals_required: int = 1) -> dict[str, Any]:
    return {
        "outcome": "reviewers_required",
        "read_at": READ_AT,
        "reviewers": list(reviewers),
        "approvals_required": approvals_required,
        "self_review_allowed": False,
    }


def _ci_approval(configuration: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": "apr_0001",
        "actor": {"provider": "github", "id": APPROVER, "account_kind": "user"},
        "roles": [],
        "status": "approved",
        "subject": {"kind": "run", "id": "99b4f87b-c9e7-5eeb-a02b-9849b7f6a5fb"},
        "method": "ci_deployment_review",
        "independence": "independent",
        "authorship": "not_an_author",
        "policy_version": None,
        "timestamp": READ_AT,
        "reviewer_configuration": configuration,
        "bound_to": {"ci_run_id": "11223344", "ci_run_attempt": 1, "ci_job_id": "31400000001"},
    }


def _iltero_approval(configuration: dict[str, Any]) -> dict[str, Any]:
    return {
        **_ci_approval(configuration),
        "actor": {"provider": "iltero_user_id", "id": ILTERO_APPROVER, "account_kind": "user"},
        "roles": ["security"],
        "method": "iltero_review",
        "bound_to": None,
    }


def _authority(approval: dict[str, Any]) -> ApproverAuthority:
    return approver_authority(APPROVAL.validate_python(approval))


def test_a_configuration_of_each_outcome_is_read() -> None:
    for configuration in (
        _required(_account("github", APPROVER)),
        {"outcome": "no_reviewers_required", "read_at": READ_AT},
        {"outcome": "not_read", "not_read_because": "permission_not_granted"},
    ):
        CONFIGURATION.validate_python(configuration)


def test_a_reason_the_configuration_was_not_read_is_one_of_three() -> None:
    for reason in ("ci_system_gave_no_usable_answer", "repository_connection_ended", "permission_not_granted"):
        CONFIGURATION.validate_python({"outcome": "not_read", "not_read_because": reason})
    with pytest.raises(ValidationError, match="Input should be"):
        CONFIGURATION.validate_python({"outcome": "not_read", "not_read_because": "the owner said so"})


def test_a_configuration_naming_no_reviewer_is_refused() -> None:
    with pytest.raises(ValidationError, match="at least 1 item"):
        CONFIGURATION.validate_python(_required())


def test_a_configuration_names_no_more_reviewers_than_an_environment_can() -> None:
    reviewers = [_account("github", str(number)) for number in range(MAX_REQUIRED_REVIEWERS + 1)]
    with pytest.raises(ValidationError, match="at most"):
        CONFIGURATION.validate_python(_required(*reviewers, approvals_required=1))


def test_a_configuration_with_a_field_it_does_not_define_is_refused() -> None:
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        CONFIGURATION.validate_python({**_required(_account("github", APPROVER)), "team": "release"})


def test_the_required_reviewers_are_sorted_by_kind_provider_and_id_each_once() -> None:
    CONFIGURATION.validate_python(
        _required(_account("github", "100"), _account("github", "200"), _group("github", "1"))
    )
    for reviewers in (
        [_account("github", "200"), _account("github", "100")],
        [_group("github", "1"), _account("github", "100")],
        [_account("github", "100"), _account("github", "100")],
    ):
        with pytest.raises(ValidationError, match="sorted by kind, provider and id, each once"):
            CONFIGURATION.validate_python(_required(*reviewers))


def test_a_configuration_that_names_only_accounts_requires_no_more_approvals_than_it_names_reviewers() -> None:
    CONFIGURATION.validate_python(_required(_account("github", "100"), _account("github", "200"), approvals_required=2))
    with pytest.raises(ValidationError, match="requires no more approvals than it names reviewers"):
        CONFIGURATION.validate_python(
            _required(_account("github", "100"), _account("github", "200"), approvals_required=3)
        )


def test_a_configuration_that_names_a_group_may_require_more_approvals_than_it_names_reviewers() -> None:
    CONFIGURATION.validate_python(_required(_group("github", "1"), approvals_required=3))


def test_the_required_reviewers_of_a_ci_deployment_review_are_accounts_and_groups_of_the_approvers_namespace() -> None:
    APPROVAL.validate_python(_ci_approval(_required(_account("github", "100"), _group("github", "1"))))
    with pytest.raises(ValidationError, match="of the namespace the approver's account is in"):
        APPROVAL.validate_python(_ci_approval(_required(_account("iltero_user_id", ILTERO_APPROVER))))


def test_required_reviewers_read_before_iltero_received_the_approval_are_refused() -> None:
    received = "2026-09-22T13:05:31.000Z"
    for configuration in (
        _required(_account("github", APPROVER)),
        {"outcome": "no_reviewers_required", "read_at": READ_AT},
    ):
        APPROVAL.validate_python(_ci_approval(configuration))
        with pytest.raises(ValidationError, match="read at or after the time Iltero received the approval"):
            APPROVAL.validate_python({**_ci_approval(configuration), "timestamp": received})


def test_a_configuration_the_server_could_not_read_has_no_time_to_compare() -> None:
    configuration = {"outcome": "not_read", "not_read_because": "permission_not_granted"}
    APPROVAL.validate_python({**_ci_approval(configuration), "timestamp": "2027-01-01T00:00:00.000Z"})


def test_the_required_reviewers_of_a_review_in_iltero_are_iltero_users_named_by_their_iltero_user_id() -> None:
    APPROVAL.validate_python(_iltero_approval(_required(_account("iltero_user_id", ILTERO_APPROVER))))
    for reviewer in (_account("github", "100"), _group("iltero_user_id", "1")):
        with pytest.raises(ValidationError, match="are Iltero users, named by their Iltero user id"):
            APPROVAL.validate_python(_iltero_approval(_required(reviewer)))


def test_an_environment_requiring_no_reviewer_or_unread_suits_either_method() -> None:
    for configuration in (
        {"outcome": "no_reviewers_required", "read_at": READ_AT},
        {"outcome": "not_read", "not_read_because": "repository_connection_ended"},
    ):
        APPROVAL.validate_python(_ci_approval(configuration))
        APPROVAL.validate_python(_iltero_approval(configuration))


def test_an_approver_named_as_a_reviewer_account_is_named_reviewer() -> None:
    approval = _ci_approval(_required(_account("github", "100"), _account("github", APPROVER), _group("github", "1")))
    assert _authority(approval) == "named_reviewer"


def test_an_approver_of_a_review_in_iltero_named_among_the_reviewers_is_named_reviewer() -> None:
    approval = _iltero_approval(_required(_account("iltero_user_id", ILTERO_APPROVER)))
    assert _authority(approval) == "named_reviewer"


def test_an_approver_not_named_where_groups_are_named_is_group_membership_not_read() -> None:
    approval = _ci_approval(_required(_account("github", "100"), _group("github", "1")))
    assert _authority(approval) == "group_membership_not_read"


def test_an_approver_not_named_among_accounts_only_is_not_a_named_reviewer() -> None:
    assert _authority(_ci_approval(_required(_account("github", "100")))) == "not_a_named_reviewer"
    approval = _iltero_approval(_required(_account("iltero_user_id", ANOTHER_ILTERO_USER)))
    assert _authority(approval) == "not_a_named_reviewer"


def test_an_environment_requiring_no_reviewer_is_no_reviewers_required() -> None:
    assert _authority(_ci_approval({"outcome": "no_reviewers_required", "read_at": READ_AT})) == "no_reviewers_required"


def test_a_configuration_the_server_could_not_read_is_configuration_not_read() -> None:
    configuration = {"outcome": "not_read", "not_read_because": "ci_system_gave_no_usable_answer"}
    assert _authority(_ci_approval(configuration)) == "configuration_not_read"


def test_every_outcome_maps_to_one_authority() -> None:
    cases = json.loads((VECTORS / "evaluation" / "approvals.json").read_text(encoding="utf-8"))["cases"]
    served = [approval for case in cases for approval in case["set"]["approvals"]]
    approvals = [approval for approval in served if isinstance(approval, dict)]
    found = {_authority(approval) for approval in approvals}
    assert found == {
        "named_reviewer",
        "group_membership_not_read",
        "not_a_named_reviewer",
        "no_reviewers_required",
        "configuration_not_read",
    }
