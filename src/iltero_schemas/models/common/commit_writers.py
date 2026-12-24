"""Who wrote the change a commit review judged.

A commit review lists the accounts that wrote the commits it counted, each in a role, so a starter assertion can ask
whether an app, a machine user or an account the git host does not name had a part in the change.

Roles (``WriterRole``):

- ``pull_request_author``: the account that opened a pull request whose merge put a counted commit on the line.
- ``commit_author`` and ``commit_committer``: the author and committer of each commit carrying the change's content, as
  the git host lists them: a counted commit pushed directly, and each commit of a pull request whose merge put a
  counted commit on the line.
- ``merge_commit_author`` and ``merge_commit_committer``: the author and committer of each counted commit a pull
  request's merge made (a merge commit, a squash commit or rebased copies).

Outcomes: ``named``, the git host linked the name to an account, which the entry holds;
``no_account``, the git host linked the commit's own author or committer details to no account (never for a pull
request's author); ``deleted_account``, the git host names its placeholder for a deleted account;
``account_of_another_kind``, an account of a kind the contract does not know, such as an organization.

A commit's author and committer are what the commit declares, as the git host links them to accounts. Iltero does not
verify them, and who pushed is not checked: an approval by someone who wrote a commit under another identity is not
detected. The git host's setting that the most recent push needs another person's approval is recorded, not judged.
The account that merged is not recorded: it adds no content, and a merge that changed files after the approval is
``changed_after_approval``.

The list holds the writers of the commits the review counted, not every author of the change: co-authors credited in a
commit message's trailers are not listed, and commits before the review starting point are not covered. A retry or a
promotion of one commit can count no commit at all.

The list is the server's word for its completeness; a verifier checks its shape. Where the server did not judge every
commit it counted, it holds the unknown marker in place of the list, never a partial list.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Annotated, Final, Literal, get_args

from pydantic import Field

from iltero_schemas.models.common.accounts import Account
from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.unknown_markers import NotSuppliedByTheServer

__all__ = [
    "MAX_WRITERS",
    "NotNamedOutcome",
    "OUTCOMES_NAMING_NO_ACCOUNT",
    "ROLES_OF_AN_AUTHOR",
    "ROLES_OF_THE_PULL_REQUESTS_COMMITS",
    "Writer",
    "WriterNamed",
    "WriterNotNamed",
    "WriterRole",
    "WrittenBy",
    "check_reviewed_writers",
    "check_written_by",
]

# The most writers one commit review lists; with more, the server serves the unknown marker in their place.
MAX_WRITERS = 256
WriterRole = Literal[
    "pull_request_author", "commit_author", "commit_committer", "merge_commit_author", "merge_commit_committer"
]
# The outcomes that name no account: the git host could not say who wrote the commit, or named an account the contract
# cannot compare with a reviewer.
NotNamedOutcome = Literal["no_account", "deleted_account", "account_of_another_kind"]
OUTCOMES_NAMING_NO_ACCOUNT: Final[frozenset[str]] = frozenset(get_args(NotNamedOutcome))
# The roles in which a writer who is not linked to a known, live account stops an approval counting: the merge commit's
# own author and committer add no content beyond the approved final head. The same roles define who is an author of a
# change when an approval says its approver is not one (``models.common.approval_authorship``).
ROLES_OF_THE_PULL_REQUESTS_COMMITS: Final[frozenset[str]] = frozenset(
    {"pull_request_author", "commit_author", "commit_committer"}
)
ROLES_OF_AN_AUTHOR: Final[frozenset[str]] = frozenset({"commit_author", "merge_commit_author"})


class WriterNamed(StrictModel):
    """A writer the git host linked to an account."""

    role: WriterRole
    """The part the account had in the change: ``pull_request_author``, ``commit_author``, ``commit_committer``,
    ``merge_commit_author`` or ``merge_commit_committer``."""
    outcome: Literal["named"]
    """Always ``named``, which tells a writer the git host linked to an account apart from one it did not."""
    account: Account
    """The account the git host linked the writer to."""


class WriterNotNamed(StrictModel):
    """A writer the git host did not link to an account the contract can compare."""

    role: WriterRole
    """The part the writer had in the change: ``pull_request_author``, ``commit_author``, ``commit_committer``,
    ``merge_commit_author`` or ``merge_commit_committer``."""
    outcome: NotNamedOutcome
    """Why no account is named: ``no_account``, the git host linked the commit's author or committer details to no
    account; ``deleted_account``, it names its placeholder for a deleted account; ``account_of_another_kind``, it names
    an account of a kind the contract does not know, such as an organization."""


Writer = Annotated[WriterNamed | WriterNotNamed, Field(discriminator="outcome")]
# The writers of the commits a commit review counted, or the unknown marker where the server did not judge every one.
WrittenBy = Annotated[list[Writer], Field(max_length=MAX_WRITERS)] | NotSuppliedByTheServer


def _order_key(writer: WriterNamed | WriterNotNamed) -> tuple[str, str, str, str]:
    if isinstance(writer, WriterNamed):
        return (writer.role, writer.outcome, writer.account.provider, writer.account.id)
    return (writer.role, writer.outcome, "", "")


def check_written_by(written_by: Sequence[WriterNamed | WriterNotNamed], commits_counted: int) -> None:
    """Raise ``ValueError`` unless a list of writers is one the server may serve for a commit review that judged every
    commit it counted, ``commits_counted`` of them: each writer once, sorted by role, outcome and account; no writer
    when it counted no commit; the author of the commits named otherwise; and a pull request's author never without an
    account."""
    keys = [_order_key(writer) for writer in written_by]
    if any(earlier >= later for earlier, later in zip(keys, keys[1:], strict=False)):
        raise ValueError("commit_review names each writer once, sorted by role, outcome and account")
    if any(writer.role == "pull_request_author" and writer.outcome == "no_account" for writer in written_by):
        raise ValueError("a pull request's author is always an account at the git host")
    if commits_counted == 0:
        if written_by:
            raise ValueError("commit_review names no writer when it counted no commits")
    elif not any(writer.role in ROLES_OF_AN_AUTHOR for writer in written_by):
        raise ValueError("commit_review names the author of the commits it counted")


def check_reviewed_writers(written_by: Sequence[WriterNamed | WriterNotNamed]) -> None:
    """Raise ``ValueError`` if a ``reviewed`` commit review names a writer of a pull request's commits that the git host
    does not link to a known, live account. No approval of a pull request qualifies when the pull request's author, or
    any of its commits' authors or committers, is such an account, because Iltero cannot tell whether the reviewer wrote
    that commit: the commit is not reviewed. The author and committer of a commit the merge made are exempt."""
    if any(
        writer.outcome in OUTCOMES_NAMING_NO_ACCOUNT and writer.role in ROLES_OF_THE_PULL_REQUESTS_COMMITS
        for writer in written_by
    ):
        raise ValueError(
            "a reviewed commit review names no writer of a pull request's commits that the git host does not link to "
            "a known, live account"
        )
