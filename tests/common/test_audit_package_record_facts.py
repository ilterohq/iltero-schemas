"""The facts about a record and its run statement that the population table and the period report give."""

from __future__ import annotations

import json
from typing import Any

from iltero_schemas.audit_package import (
    APPROVALS_KEPT_CODES,
    accepted_stages,
    approvals_by_neither_a_starter_nor_an_author_count,
    approvals_kept,
    approvers,
    commit_review_outcome,
    deploy_job,
    deploy_window,
    independent_approval_count,
    independent_approver_accounts,
    project_exceptions_files,
    served_exceptions_used,
)
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.server_held_parts import Approval
from iltero_schemas.models.common.unknown_markers import NotReadByTheStage, NotSuppliedByTheServer
from iltero_schemas.statement import read_envelope, read_run_statement
from tests.conftest import VECTORS


def _record(vector: str) -> CAR:
    document = json.loads((VECTORS / "records" / vector).read_text(encoding="utf-8"))
    return CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})


def _with(car: CAR, stage: Stage, **fields: Any) -> CAR:
    """``car`` with ``fields`` set on one of its stages, as a record that holds them there would be read."""
    return car.model_copy(update={"stages": {**car.stages, stage: car.stages[stage].model_copy(update=fields)}})


def test_approvals_kept_says_kept_when_a_stage_keeps_a_list() -> None:
    assert approvals_kept(_record("iac/tracked_run_deployed.json")) == "kept"


def test_a_list_at_any_stage_wins_over_a_marker_at_another() -> None:
    marker = NotSuppliedByTheServer.model_validate({"__unknown": True, "reason": "not_supplied_by_the_server"})
    car = _with(_record("iac/tracked_run_deployed.json"), Stage.PLAN, approvals=marker)
    assert approvals_kept(car) == "kept"


def test_approvals_kept_names_the_marker_a_stage_keeps_in_their_place() -> None:
    car = _record("iac/tracked_run_post_verify.json")
    assert approvals_kept(car) == "not_supplied_by_the_server"
    unread = NotReadByTheStage.model_validate({"__unknown": True, "reason": "not_read_by_the_stage"})
    assert approvals_kept(_with(car, Stage.PRE_DEPLOY, approvals=unread)) == "not_read_by_the_stage"


def test_approvals_kept_is_not_applicable_when_no_stage_carries_approvals() -> None:
    assert approvals_kept(_record("iac/tracked_run_every_failure_excepted.json")) == "not_applicable"


def test_every_code_approvals_kept_gives_is_listed() -> None:
    names = [
        "iac/tracked_run_deployed.json",
        "iac/tracked_run_post_verify.json",
        "iac/tracked_run_every_failure_excepted.json",
    ]
    assert {approvals_kept(_record(name)) for name in names} <= set(APPROVALS_KEPT_CODES)


def test_each_approver_is_written_with_its_account_independence_authorship_and_authority_sorted() -> None:
    assert approvers(_record("iac/tracked_run_deployed.json")) == (
        "github:4420001 independent not_an_author named_reviewer",
        "iltero_user_id:3f2a1b4c-5d6e-4f70-8a9b-1c2d3e4f5a6b independent not_an_author named_reviewer",
    )


def _with_approvals(independence_and_authorship: list[tuple[str, str]]) -> CAR:
    """The deployed record whose first approvals are rebuilt, validated, with each given independence and authorship."""
    car = _record("iac/tracked_run_deployed.json")
    kept = car.stages[Stage.PRE_DEPLOY].listed_approvals
    rebuilt = []
    for approval, (independence, authorship) in zip(kept, independence_and_authorship, strict=False):
        permitted = independence == "self_permitted_by_policy" or authorship == "author_permitted_by_policy"
        rebuilt.append(
            Approval.model_validate(
                {
                    **approval.model_dump(mode="json"),
                    "independence": independence,
                    "authorship": authorship,
                    "policy_version": "policy-v1" if permitted else None,
                }
            )
        )
    return _with(car, Stage.PRE_DEPLOY, approvals=rebuilt)


def test_an_approval_by_an_author_or_one_whose_authorship_the_server_could_not_tell_shows_its_authorship() -> None:
    changed = _with_approvals([("independent", "author_permitted_by_policy"), ("independent", "could_not_tell")])
    assert sorted(item.split(" ")[-2] for item in approvers(changed)) == [
        "author_permitted_by_policy",
        "could_not_tell",
    ]
    assert independent_approval_count(changed) == 2
    assert len(independent_approver_accounts(changed)) == 2


def test_the_approvals_by_neither_a_starter_nor_an_author_must_pass_both_tests_in_one_approval() -> None:
    split = _with_approvals([("independent", "could_not_tell"), ("self_permitted_by_policy", "not_an_author")])
    assert approvals_by_neither_a_starter_nor_an_author_count(split) == 0
    one = _with_approvals([("independent", "not_an_author"), ("independent", "could_not_tell")])
    assert approvals_by_neither_a_starter_nor_an_author_count(one) == 1
    assert approvals_by_neither_a_starter_nor_an_author_count(_record("iac/tracked_run_deployed.json")) == 2


def test_an_approval_kept_at_two_stages_is_one_approver() -> None:
    car = _record("iac/tracked_run_deployed.json")
    again = _with(car, Stage.POST_DEPLOY, approvals=car.stages[Stage.PRE_DEPLOY].listed_approvals)
    assert approvers(again) == approvers(car)
    assert independent_approval_count(again) == 2


def test_two_approvals_by_one_account_are_two_items_and_two_approvals_but_one_independent_account() -> None:
    car = _record("iac/tracked_run_deployed.json")
    first, second = car.stages[Stage.PRE_DEPLOY].listed_approvals
    twice = _with(
        car,
        Stage.PRE_DEPLOY,
        approvals=[first, second.model_copy(update={"id": "apr_0099", "actor": first.actor})],
    )
    account = f"{first.actor.provider}:{first.actor.id}"
    assert len(approvers(twice)) == 2 and all(item.startswith(f"{account} ") for item in approvers(twice))
    assert independent_approval_count(twice) == 2
    assert independent_approver_accounts(twice) == (account,)


def test_the_independent_approver_accounts_are_each_account_once_sorted() -> None:
    assert independent_approver_accounts(_record("iac/tracked_run_deployed.json")) == (
        "github:4420001",
        "iltero_user_id:3f2a1b4c-5d6e-4f70-8a9b-1c2d3e4f5a6b",
    )
    assert independent_approver_accounts(_record("iac/tracked_run_every_failure_excepted.json")) == ()


def test_the_independent_approvals_are_counted_once_each() -> None:
    assert independent_approval_count(_record("iac/tracked_run_deployed.json")) == 2
    assert independent_approval_count(_record("iac/tracked_run_every_failure_excepted.json")) == 0


def test_the_commit_review_outcome_is_the_latest_stages_otherwise_the_markers_code_otherwise_none() -> None:
    assert commit_review_outcome(_record("iac/tracked_run_deployed.json")) == "reviewed"
    assert commit_review_outcome(_record("iac/tracked_run_post_verify.json")) == "not_supplied_by_the_server"
    assert commit_review_outcome(_record("iac/tracked_run_every_failure_excepted.json")) is None


def test_a_commit_review_outcome_at_one_stage_wins_over_a_marker_at_another() -> None:
    marker = NotSuppliedByTheServer.model_validate({"__unknown": True, "reason": "not_supplied_by_the_server"})
    car = _with(_record("iac/tracked_run_deployed.json"), Stage.POST_DEPLOY, commit_review=marker)
    assert commit_review_outcome(car) == "reviewed"


def test_served_exceptions_used_counts_the_failed_results_each_covers() -> None:
    assert served_exceptions_used(_record("iac/tracked_run_every_failure_excepted.json")) == (
        ("exc_0000", 1),
        ("exc_0004", 1),
    )


def test_a_findings_failure_counts_once_for_each_exception_that_covers_one_of_its_findings() -> None:
    used = served_exceptions_used(
        _record("image/tracked_run_deploy_accepted_by_its_digest_with_an_excepted_finding.json")
    )
    assert used is not None and used[0][0] == "exc_0101" and used[0][1] == 1


def test_served_exceptions_used_is_none_when_no_stage_applied_served_exceptions() -> None:
    assert served_exceptions_used(_record("iac/local_run.json")) is None


def test_the_project_exceptions_files_are_the_digests_of_the_files_stages_applied() -> None:
    assert project_exceptions_files(_record("iac/local_run_suppressed_with_exception.json")) == (
        "sha256:855047e2ee6b5aa5101a95ff7720f23e04c84e51d41d548d18ddd4ff60f43c6d",
    )
    assert project_exceptions_files(_record("iac/local_run.json")) is None


def _statement(name: str) -> Any:
    return read_run_statement(read_envelope((VECTORS / "run_statements" / name).read_bytes()).payload)


def test_the_deploy_job_and_window_come_from_the_units_pre_deploy_stage() -> None:
    statement = _statement("iac/tracked_run_deployed.json")
    job, window = deploy_job(statement, "root"), deploy_window(statement, "root")
    assert job is not None and job.ci_provider == "github_actions"
    assert window == ("2026-11-25T06:42:30Z", statement.predicate.run.ended_at)


def test_the_deploy_commit_and_the_accepted_stages_come_from_the_run_statement() -> None:
    statement = _statement("iac/tracked_run_deployed.json")
    job = deploy_job(statement, "root")
    assert job is not None and len(job.commit) > 0
    assert accepted_stages(statement, "root") == tuple(
        stage.stage for stage in statement.predicate.units[0].stages if stage.accepted_records
    )
    assert accepted_stages(statement, "no-such-unit") is None


def test_a_unit_without_a_pre_deploy_stage_has_no_deploy_job_or_window() -> None:
    statement = _statement("iac/tracked_run_runtime_check.json")
    assert deploy_job(statement, "database") is None and deploy_window(statement, "database") is None
    assert deploy_job(statement, "no-such-unit") is None and deploy_window(statement, "no-such-unit") is None
