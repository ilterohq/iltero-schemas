"""Who wrote the change a commit review judged: the writers it lists, and when it lists none."""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest
from pydantic import TypeAdapter, ValidationError

from iltero_schemas.models.common.commit_review import CommitReview
from iltero_schemas.models.common.commit_writers import MAX_WRITERS, Writer
from iltero_schemas.vectors import VECTORS

SERVED: dict[str, Any] = json.loads(
    (VECTORS / "contexts" / "iac" / "pre_deploy_change.json").read_text(encoding="utf-8")
)["commit_review"]
MARKER = {"__unknown": True, "reason": "not_supplied_by_the_server"}
REVIEW: TypeAdapter[Any] = TypeAdapter(CommitReview)
WRITER: TypeAdapter[Any] = TypeAdapter(Writer)


def _account(account_id: str, kind: str = "user") -> dict[str, str]:
    return {"provider": "github", "id": account_id, "account_kind": kind}


def _named(role: str, account_id: str = "9100001", kind: str = "user") -> dict[str, Any]:
    return {"role": role, "outcome": "named", "account": _account(account_id, kind)}


def _not_named(role: str, outcome: str) -> dict[str, str]:
    return {"role": role, "outcome": outcome}


HEAD_COMMIT = SERVED["head_commit"]
AUTHOR = _named("commit_author")
COMMITTER = _named("commit_committer")


def _reviewed(written_by: Any) -> dict[str, Any]:
    document = copy.deepcopy(SERVED)
    for key in ("commits_not_reviewed", "commits_not_reviewed_list_complete"):
        del document[key]
    return {**document, "outcome": "reviewed", "written_by": written_by}


def _not_reviewed(written_by: Any, **changes: Any) -> dict[str, Any]:
    return {**copy.deepcopy(SERVED), "written_by": written_by, **changes}


def test_a_named_writer_holds_an_account() -> None:
    assert WRITER.validate_python(AUTHOR).account.account_kind == "user"
    with pytest.raises(ValidationError, match="account"):
        WRITER.validate_python({"role": "commit_author", "outcome": "named"})


@pytest.mark.parametrize("outcome", ["no_account", "deleted_account", "account_of_another_kind"])
def test_a_writer_not_named_holds_no_account(outcome: str) -> None:
    WRITER.validate_python(_not_named("commit_author", outcome))
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        WRITER.validate_python({**_not_named("commit_author", outcome), "account": _account("1")})


def test_a_writer_names_one_of_the_five_roles() -> None:
    with pytest.raises(ValidationError, match="Input should be"):
        WRITER.validate_python(_named("merger"))


def test_a_commit_review_lists_who_wrote_the_commits_it_judged() -> None:
    review = REVIEW.validate_python(_reviewed([AUTHOR, COMMITTER, _named("pull_request_author")]))
    assert [writer.role for writer in review.written_by] == ["commit_author", "commit_committer", "pull_request_author"]
    assert REVIEW.validate_python(_reviewed(MARKER)).written_by.reason == "not_supplied_by_the_server"


def test_a_commit_review_without_the_writers_field_is_refused() -> None:
    document = _reviewed([AUTHOR])
    del document["written_by"]
    with pytest.raises(ValidationError, match="written_by"):
        REVIEW.validate_python(document)


@pytest.mark.parametrize(
    "written_by",
    [[COMMITTER, AUTHOR], [AUTHOR, AUTHOR], [_named("commit_author", "9100002"), AUTHOR]],
    ids=["out of order", "listed twice", "accounts out of order"],
)
def test_writers_listed_twice_or_out_of_order_are_refused(written_by: list[dict[str, Any]]) -> None:
    with pytest.raises(ValidationError, match="names each writer once, sorted by role, outcome and account"):
        REVIEW.validate_python(_reviewed(written_by))


def test_the_same_account_listed_under_two_kinds_in_one_role_is_refused() -> None:
    with pytest.raises(ValidationError, match="names each writer once, sorted by role, outcome and account"):
        REVIEW.validate_python(_reviewed([AUTHOR, _named("commit_author", kind="app")]))


def test_a_pull_request_author_with_no_account_is_refused() -> None:
    with pytest.raises(ValidationError, match="a pull request's author is always an account at the git host"):
        REVIEW.validate_python(_not_reviewed([AUTHOR, _not_named("pull_request_author", "no_account")]))


def test_a_pull_request_author_may_be_a_deleted_account_in_a_commit_review_that_did_not_judge_it_reviewed() -> None:
    REVIEW.validate_python(_not_reviewed([AUTHOR, _not_named("pull_request_author", "deleted_account")]))


def test_writers_of_no_counted_commit_are_refused() -> None:
    document = _reviewed([AUTHOR])
    document.update(commits_counted=0, head_commit=document["counted_since"]["commit"])
    with pytest.raises(ValidationError, match="names no writer when it counted no commits"):
        REVIEW.validate_python(document)
    REVIEW.validate_python({**document, "written_by": []})


def test_a_list_naming_no_commit_author_is_refused() -> None:
    with pytest.raises(ValidationError, match="names the author of the commits it counted"):
        REVIEW.validate_python(_reviewed([COMMITTER]))
    REVIEW.validate_python(_reviewed([_named("merge_commit_author")]))


def test_more_than_the_most_writers_is_refused() -> None:
    many = [_named("commit_author", f"{i:07d}") for i in range(MAX_WRITERS + 1)]
    with pytest.raises(ValidationError, match="List should have at most 256 items after validation"):
        REVIEW.validate_python(_reviewed(many))
    REVIEW.validate_python(_reviewed(many[:MAX_WRITERS]))


JUDGED_NO_FULL_LINE: list[dict[str, Any]] = [
    {"outcome": "too_many_commits", "commits_counted": 140},
    {"outcome": "no_review_starting_point"},
    {"outcome": "source_commit_not_verified_commit"},
    {"outcome": "build_commit_not_verified_commit"},
    {"outcome": "review_starting_point_not_in_history"},
    {"outcome": "head_commit_before_review_starting_point"},
]
# What each such outcome does not hold.
DROPPED: dict[str, tuple[str, ...]] = {
    "no_review_starting_point": ("review_starting_point", "counted_since", "commits_counted"),
    "source_commit_not_verified_commit": ("review_starting_point", "counted_since", "commits_counted"),
    "build_commit_not_verified_commit": ("review_starting_point", "counted_since", "commits_counted"),
    "review_starting_point_not_in_history": ("counted_since", "commits_counted"),
    "head_commit_before_review_starting_point": ("counted_since", "commits_counted"),
}


@pytest.mark.parametrize("changes", JUDGED_NO_FULL_LINE, ids=[change["outcome"] for change in JUDGED_NO_FULL_LINE])
def test_an_outcome_that_judged_no_full_line_holds_the_marker(changes: dict[str, Any]) -> None:
    base = copy.deepcopy(SERVED)
    for key in ("commits_not_reviewed", "commits_not_reviewed_list_complete"):
        del base[key]
    shape = {**base, **changes}
    for field in DROPPED.get(changes["outcome"], ()):
        shape.pop(field, None)
    REVIEW.validate_python({**shape, "written_by": MARKER})
    with pytest.raises(ValidationError, match="only for an outcome that judged every commit it counted"):
        REVIEW.validate_python({**shape, "written_by": [AUTHOR]})


def test_an_incomplete_list_of_commits_not_reviewed_holds_the_marker() -> None:
    reasons = [{"commit": f"{i:040x}", "reason": "no_pull_request"} for i in range(1, 51)]
    incomplete = {
        "commits_not_reviewed": reasons,
        "commits_not_reviewed_list_complete": False,
        "commits_counted": 60,
    }
    REVIEW.validate_python(_not_reviewed(MARKER, **incomplete))
    with pytest.raises(ValidationError, match="names who wrote the commits only when it judged every one of them"):
        REVIEW.validate_python(_not_reviewed([AUTHOR], **incomplete))


def test_a_pull_request_not_read_in_full_holds_the_marker() -> None:
    cut = {"commits_not_reviewed": [{"commit": HEAD_COMMIT, "reason": "pull_request_not_read_in_full"}]}
    REVIEW.validate_python(_not_reviewed(MARKER, **cut))
    with pytest.raises(ValidationError, match="only when the git host listed every commit of their pull requests"):
        REVIEW.validate_python(_not_reviewed([AUTHOR], **cut))


@pytest.mark.parametrize("outcome", ["no_account", "deleted_account", "account_of_another_kind"])
def test_a_reviewed_commit_review_naming_a_commit_writer_with_no_account_is_refused(outcome: str) -> None:
    refused = "names no writer of a pull request's commits that the git host does not"
    for written_by in (
        [_not_named("commit_author", outcome)],
        [AUTHOR, _not_named("commit_committer", outcome)],
    ):
        with pytest.raises(ValidationError, match=refused):
            REVIEW.validate_python(_reviewed(written_by))


def test_a_reviewed_commit_review_naming_a_pull_request_author_that_is_a_deleted_account_is_refused() -> None:
    with pytest.raises(ValidationError, match="names no writer of a pull request's commits that the git host does not"):
        REVIEW.validate_python(_reviewed([AUTHOR, _not_named("pull_request_author", "deleted_account")]))


@pytest.mark.parametrize("outcome", ["no_account", "deleted_account", "account_of_another_kind"])
def test_a_reviewed_commit_review_may_name_a_merge_commit_author_with_no_account(outcome: str) -> None:
    REVIEW.validate_python(_reviewed([AUTHOR, _not_named("merge_commit_author", outcome)]))


@pytest.mark.parametrize("outcome", ["no_account", "deleted_account", "account_of_another_kind"])
def test_a_not_reviewed_commit_review_may_name_a_commit_writer_with_no_account(outcome: str) -> None:
    REVIEW.validate_python(_not_reviewed([_not_named("commit_author", outcome), COMMITTER]))


def test_a_reviewed_commit_review_may_name_a_named_app_as_a_writer() -> None:
    REVIEW.validate_python(
        _reviewed([_named("commit_author", "9100005", "app"), _named("commit_committer", "9100005", "app")])
    )
