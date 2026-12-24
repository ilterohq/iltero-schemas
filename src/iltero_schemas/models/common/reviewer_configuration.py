"""The reviewers an environment required when an approval was received, and what that says about the approver.

A CI system lets an environment name the accounts, or the groups of accounts, whose approval a deployment needs; Iltero
lets a review name Iltero users. The server reads that setting when it receives an approval and serves it beside the
approval, so a reader can see whether the approver is one of the people the environment asked for. The server does not
read the members of a group, so an approver outside the named accounts of a configuration that also names groups is
reported as not known to be a reviewer rather than as not one.

``approver_authority`` reads an approval and the configuration it carries into one word, never a verdict on whether the
approval was enough: a verifier and the server decide that.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Annotated, Final, Literal

from pydantic import Field, model_validator

from iltero_schemas.models.common.accounts import ILTERO_USER_ID_PROVIDER, AccountProvider, Actor
from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.fields import Identifier, Timestamp, nanoseconds_between

if TYPE_CHECKING:
    from iltero_schemas.models.common.server_held_parts import Approval

__all__ = [
    "ApproverAuthority",
    "MAX_REQUIRED_REVIEWERS",
    "NoReviewersRequired",
    "RequiredReviewer",
    "ReviewerAccount",
    "ReviewerConfiguration",
    "ReviewerConfigurationNotRead",
    "ReviewerConfigurationNotReadReason",
    "ReviewerGroup",
    "ReviewersRequired",
    "approver_authority",
    "check_reviewers_of_approval",
]

# More reviewers than any CI system lets one environment name.
MAX_REQUIRED_REVIEWERS: Final = 64
# Why the server could not read the environment's required reviewers: the CI system gave no usable answer, the
# repository's connection to the CI system had ended, or the server was not allowed to read the setting.
ReviewerConfigurationNotReadReason = Literal[
    "ci_system_gave_no_usable_answer", "repository_connection_ended", "permission_not_granted"
]
# What an approval's approver is, measured against the reviewers the environment required, as the configuration was read
# at its ``read_at``: ``named_reviewer``, the approver is one of the named accounts; ``group_membership_not_read``, the
# approver is not a named account but groups are named and the server does not read their members;
# ``not_a_named_reviewer``, only accounts are named and the approver is none of them; ``no_reviewers_required``, the
# environment required no reviewer; ``configuration_not_read``, the server could not read the required reviewers.
ApproverAuthority = Literal[
    "named_reviewer",
    "group_membership_not_read",
    "not_a_named_reviewer",
    "no_reviewers_required",
    "configuration_not_read",
]


class ReviewerAccount(StrictModel):
    """A required reviewer that is one account."""

    kind: Literal["account"]
    """Always ``account``, which tells a reviewer that is one account apart from a group."""
    account: Actor
    """The account that may approve, by its namespace and its stable id in it."""


class ReviewerGroup(StrictModel):
    """A required reviewer that is a group of accounts, such as a team: any member may approve."""

    kind: Literal["group"]
    """Always ``group``, which tells a group of accounts apart from one account."""
    provider: AccountProvider
    """The namespace the group's id lives in, such as ``github``."""
    id: Identifier
    """The group's stable id in its namespace, never its name."""


RequiredReviewer = Annotated[ReviewerAccount | ReviewerGroup, Field(discriminator="kind")]


def _sort_key(reviewer: ReviewerAccount | ReviewerGroup) -> tuple[str, str, str]:
    if isinstance(reviewer, ReviewerAccount):
        return (reviewer.kind, reviewer.account.provider, reviewer.account.id)
    return (reviewer.kind, reviewer.provider, reviewer.id)


class ReviewersRequired(StrictModel):
    """The environment required approval from the named reviewers."""

    outcome: Literal["reviewers_required"]
    """Always ``reviewers_required``, which tells this apart from an environment that required no reviewer and from a
    setting the server could not read."""
    read_at: Timestamp
    """When the server read the setting, by its own clock."""
    reviewers: Annotated[list[RequiredReviewer], Field(min_length=1, max_length=MAX_REQUIRED_REVIEWERS)]
    """The accounts and groups whose approval the environment asked for, sorted by kind, provider and id, each once."""
    approvals_required: Annotated[int, Field(ge=1, le=MAX_REQUIRED_REVIEWERS)]
    """How many of the reviewers must approve before the deployment may go on."""
    self_review_allowed: bool
    """Whether the person who started the deployment may approve it."""

    @model_validator(mode="after")
    def _sorted_and_enough_reviewers(self) -> ReviewersRequired:
        keys = [_sort_key(reviewer) for reviewer in self.reviewers]
        if keys != sorted(set(keys)):
            raise ValueError("the required reviewers are sorted by kind, provider and id, each once")
        if all(isinstance(reviewer, ReviewerAccount) for reviewer in self.reviewers) and self.approvals_required > len(
            self.reviewers
        ):
            raise ValueError(
                "a configuration that names only accounts requires no more approvals than it names reviewers"
            )
        return self


class NoReviewersRequired(StrictModel):
    """The server read the environment and it requires no reviewer."""

    outcome: Literal["no_reviewers_required"]
    """Always ``no_reviewers_required``: the environment's setting names no reviewer."""
    read_at: Timestamp
    """When the server read the setting, by its own clock."""


class ReviewerConfigurationNotRead(StrictModel):
    """The server could not read the environment's required reviewers."""

    outcome: Literal["not_read"]
    """Always ``not_read``: the server holds no reading of the setting."""
    not_read_because: ReviewerConfigurationNotReadReason
    """Why the server could not read it: ``ci_system_gave_no_usable_answer``, ``repository_connection_ended`` or
    ``permission_not_granted``."""


ReviewerConfiguration = Annotated[
    ReviewersRequired | NoReviewersRequired | ReviewerConfigurationNotRead, Field(discriminator="outcome")
]


def _read_before(configuration: ReviewersRequired | NoReviewersRequired, received_at: str) -> bool:
    return nanoseconds_between(received_at, configuration.read_at) < 0


def check_reviewers_of_approval(
    configuration: ReviewerConfiguration, approver_provider: AccountProvider, received_at: str
) -> None:
    """Raise ``ValueError`` unless the configuration suits the approval: it was read at or after ``received_at``, the
    time Iltero received the approval, and the reviewers it names are in the namespace of the approver's account
    (``approver_provider``): accounts and groups of the CI system's namespace for a CI deployment review, Iltero users
    for a review in Iltero."""
    if isinstance(configuration, ReviewerConfigurationNotRead):
        return
    if _read_before(configuration, received_at):
        raise ValueError("the required reviewers are read at or after the time Iltero received the approval")
    if not isinstance(configuration, ReviewersRequired):
        return
    if approver_provider == ILTERO_USER_ID_PROVIDER:
        if any(
            not isinstance(reviewer, ReviewerAccount) or reviewer.account.provider != ILTERO_USER_ID_PROVIDER
            for reviewer in configuration.reviewers
        ):
            raise ValueError(
                "the required reviewers of a review in Iltero are Iltero users, named by their Iltero user id"
            )
    elif any(_sort_key(reviewer)[1] != approver_provider for reviewer in configuration.reviewers):
        raise ValueError(
            "the required reviewers of a CI deployment review are accounts and groups of the namespace the approver's "
            "account is in"
        )


def approver_authority(approval: Approval) -> ApproverAuthority:
    """What the approval's approver is, measured against the reviewers the environment required, as the configuration
    was read at its ``read_at``."""
    configuration = approval.reviewer_configuration
    if isinstance(configuration, NoReviewersRequired):
        return "no_reviewers_required"
    if isinstance(configuration, ReviewerConfigurationNotRead):
        return "configuration_not_read"
    approver = (approval.actor.provider, approval.actor.id)
    if any(
        isinstance(reviewer, ReviewerAccount) and (reviewer.account.provider, reviewer.account.id) == approver
        for reviewer in configuration.reviewers
    ):
        return "named_reviewer"
    if any(isinstance(reviewer, ReviewerGroup) for reviewer in configuration.reviewers):
        return "group_membership_not_read"
    return "not_a_named_reviewer"
