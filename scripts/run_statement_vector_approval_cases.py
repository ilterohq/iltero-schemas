"""The run statement vector cases of who started the run and its attempts, for ``run_statement_vector_cases.py``: the
statements the model refuses, and what comparing a record whose pre-deploy stage keeps an approval of a CI deployment
review gives when the statement names the approver as a starter."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, NamedTuple

from run_statement_vector_builders import DEPLOYED, IMAGE, Case, Edit, differs, refused, sets
from run_statement_vector_refusal_cases import IMAGE_BUILD, holds_no_unit

DIFFERENCE = "independent_approval_by_the_run_or_attempt_starter"
NOT_AN_AUTHOR_DIFFERENCE = "not_an_author_approval_by_an_author"
AUTHOR_SETTING_DIFFERENCE = "author_approval_the_settings_refuse"
AUTHOR_SETTING = "/settings/change_author_approvals"
NOT_A_STATEMENT = "payload_not_a_run_statement"
RUN_STARTER = "/run/run_started_by"
APPROVALS = "/stages/pre_deploy/approvals"
# The account every statement of the vectors names as the run's starter and as the starter of its attempts, and another.
STARTER = "4410001"
# An Iltero user, named by their Iltero user id in the organization.
ILTERO_USER_ID = "3f2a1b4c-5d6e-4f70-8a9b-1c2d3e4f5a6b"
ANOTHER_STARTER = "4410002"
# An account the deployed record's commit review lists as the author and committer of the change's commits.
AUTHOR = "9100001"
# The account that approved the deployed record's CI deployment review, which no statement names as a starter.
APPROVER = "4420001"
# When the server read the reviewers of the environment whose review the image deploy case turns into a CI review.
REVIEW_READ_AT = "2026-09-22T13:05:30.000Z"
# The CI job a review of the pre-deploy stage's deployment is bound to.
CI_JOB = {"ci_run_id": "9876543", "ci_run_attempt": 1, "ci_job_id": "51234567890"}
RUN_NAMED_BY_STAGE = "a run statement names who started the run exactly when it lists a stage"


class ApprovalCases(NamedTuple):
    """The invalid and the valid cases of each change type."""

    iac_invalid: list[Case]
    iac_valid: list[Case]
    image_invalid: list[Case]


def _named(account_id: str, provider: str = "github") -> dict[str, Any]:
    return {"outcome": "named", "account": {"provider": provider, "id": account_id, "account_kind": "user"}}


def _attempts_started_by(account_id: str) -> Edit:
    """Every stage's CI job names ``account_id`` as the starter of its attempt."""

    def edit(predicate: dict[str, Any], _subjects: list[dict[str, Any]]) -> None:
        for unit in predicate["units"]:
            for stage in unit["stages"]:
                stage["ci_job"]["attempt_started_by"] = _named(account_id)

    return edit


def _no_stage_naming_a_run_starter(predicate: dict[str, Any], subjects: list[dict[str, Any]]) -> None:
    holds_no_unit("closed")(predicate, subjects)
    predicate["run"]["run_started_by"] = _named(STARTER)


def _review_by_the_starter(independence: str, policy_version: str | None = None) -> dict[str, Any]:
    """The change that makes the deployed record's CI deployment review one by the starter, as independent as given."""
    return {
        f"{APPROVALS}/1/actor/id": STARTER,
        f"{APPROVALS}/1/independence": independence,
        f"{APPROVALS}/1/policy_version": policy_version,
    }


def _with_approval_set(change: dict[str, str]) -> dict[str, Any]:
    """The deployed record with ``change`` made to its approvals, and to the approvals its pre-deploy inputs kept."""
    inputs = {pointer.removeprefix("/stages/pre_deploy"): value for pointer, value in change.items()}
    return {"record": DEPLOYED, "record_set": change, "kept_input_set": {"stage": "pre_deploy", "set": inputs}}


def approval_cases(signed: Callable[..., dict[str, Any]]) -> ApprovalCases:
    """The cases of these rules; ``signed`` signs an edit of a record's statement."""
    iac = {"record": DEPLOYED}
    # The image deploy's one approval is a review in Iltero: the case makes it a CI deployment review by the starter.
    image = {
        "record": IMAGE,
        "record_set": {
            f"{APPROVALS}/0/actor": {"provider": "github", "id": STARTER, "account_kind": "user"},
            f"{APPROVALS}/0/method": "ci_deployment_review",
            f"{APPROVALS}/0/roles": [],
            f"{APPROVALS}/0/bound_to": CI_JOB,
            f"{APPROVALS}/0/reviewer_configuration": {"outcome": "no_reviewers_required", "read_at": REVIEW_READ_AT},
        },
    }
    permitted = {"record": DEPLOYED, "record_set": _review_by_the_starter("self_permitted_by_policy", "1")}
    could_not_tell = {"record": DEPLOYED, "record_set": _review_by_the_starter("could_not_tell")}

    def read(name: str, base: dict[str, Any], edit: Edit, *reasons: str) -> Case:
        return name, base, signed(edit, base), "development", differs(*reasons)

    def not_a_statement(name: str, edit: Edit, rule: str) -> Case:
        base = {"record": DEPLOYED}
        return name, base, signed(edit, base, checked=False), "development", refused(NOT_A_STATEMENT, rule)

    # The deployed record's CI deployment review, by an author the commit review lists and saying it is not one; and by
    # an author the policy permitted.
    by_an_author = _with_approval_set({f"{APPROVALS}/1/actor/id": AUTHOR})
    permitted_author = _with_approval_set(
        {f"{APPROVALS}/1/authorship": "author_permitted_by_policy", f"{APPROVALS}/1/policy_version": "1"}
    )
    namespace = "by an account of its CI system: github for github_actions"
    return ApprovalCases(
        iac_invalid=[
            read(
                "statement_naming_an_independent_approver_as_the_run_starter",
                iac,
                sets({RUN_STARTER: _named(APPROVER)}),
                DIFFERENCE,
            ),
            read(
                "statement_naming_an_independent_approver_as_the_attempt_starter",
                iac,
                _attempts_started_by(APPROVER),
                DIFFERENCE,
            ),
            read(
                "statement_beside_an_approval_saying_its_approver_is_not_an_author_that_the_commit_review_lists",
                by_an_author,
                sets({}),
                NOT_AN_AUTHOR_DIFFERENCE,
            ),
            read(
                "statement_not_counting_an_approval_by_an_author_beside_one_the_policy_permitted",
                permitted_author,
                sets({}),
                AUTHOR_SETTING_DIFFERENCE,
            ),
            not_a_statement(
                "statement_of_an_iac_change_not_saying_what_to_do_with_approvals_by_an_author",
                sets({AUTHOR_SETTING: None}),
                "the settings of a run statement of an iac_change run say whether an approval by an author of the "
                "change counts: the run's pre-deploy stage reads approvals",
            ),
            not_a_statement(
                "statement_with_a_stage_naming_no_run_starter", sets({RUN_STARTER: None}), RUN_NAMED_BY_STAGE
            ),
            not_a_statement(
                "statement_with_no_stage_naming_a_run_starter", _no_stage_naming_a_run_starter, RUN_NAMED_BY_STAGE
            ),
            not_a_statement(
                "statement_naming_a_run_starter_outside_its_ci_systems_namespace",
                sets({RUN_STARTER: _named(ILTERO_USER_ID, "iltero_user_id")}),
                f"a run statement names who started the run {namespace}",
            ),
            not_a_statement(
                "statement_naming_an_attempt_starter_outside_its_ci_systems_namespace",
                sets({"/units/0/stages/0/ci_job/attempt_started_by": _named(ILTERO_USER_ID, "iltero_user_id")}),
                f"a CI job names who started its attempt {namespace}",
            ),
        ],
        iac_valid=[
            read(
                "statement_counting_an_approval_by_an_author_the_policy_permits",
                permitted_author,
                sets({AUTHOR_SETTING: "counted_by_policy"}),
            ),
            read(
                "statement_naming_a_self_approver_the_policy_permits_as_the_attempt_starter",
                permitted,
                sets({}),
            ),
            read(
                "statement_naming_the_attempt_starter_beside_an_approver_the_server_could_not_tell_from_them",
                could_not_tell,
                sets({}),
            ),
        ],
        image_invalid=[
            (
                "statement_of_an_image_build_naming_what_to_do_with_approvals_by_an_author",
                {"record": IMAGE_BUILD},
                signed(sets({AUTHOR_SETTING: "not_counted"}), {"record": IMAGE_BUILD}, checked=False),
                "development",
                refused(
                    NOT_A_STATEMENT,
                    "the settings of a run statement of an image_build run say nothing of approvals by an author of "
                    "the change: the run has no pre-deploy approval",
                ),
            ),
            read(
                "statement_of_an_image_deploy_naming_an_independent_approver_as_the_attempt_starter",
                image,
                sets({RUN_STARTER: _named(ANOTHER_STARTER)}),
                DIFFERENCE,
            ),
        ],
    )
