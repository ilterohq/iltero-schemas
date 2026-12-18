"""The result a verifier gives a record's ``plan_apply_match`` property, from the record.

``plan_apply_match_result`` reads the answer of the post-deploy stage's binding check, whether the applied plan is the
evaluated plan. Call it on a record whose integrity holds: a verifier that could not establish it gives every other
property ``could_not_decide``, and a record whose binding check is not exactly one answer of the evaluator, about the
record's unit, that agrees with the record's own plan digests does not hold together.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from iltero_schemas.assertions.paths import APPLIED_PLAN_MATCHES_EVALUATED_PLAN_ID
from iltero_schemas.change_types.iac.change import IacChange
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.verification import PropertyResult

if TYPE_CHECKING:
    from iltero_schemas.models.common.car import CAR

__all__ = ["plan_apply_match_result"]


def plan_apply_match_result(car: CAR) -> PropertyResult:
    """The ``plan_apply_match`` property's result for ``car``: whether its post-deploy stage's binding check found the
    applied plan to be the evaluated plan, by the files the pipeline supplied; in a run the tool opened that names no
    saved plan file, only the values the record keeps took part."""
    change = car.change
    if not isinstance(change, IacChange):
        return PropertyResult(state="not_assessed", reason="not_in_activity", detail=None)
    if Stage.POST_DEPLOY not in car.stages:
        return PropertyResult(state="not_performed", reason="no_post_deploy_stage", detail=None)
    answers = [
        event.evaluation.status
        for event in car.listed_events
        if event.assertion.id == APPLIED_PLAN_MATCHES_EVALUATED_PLAN_ID and event.evaluation.stage is Stage.POST_DEPLOY
    ]
    answer = answers[0] if len(answers) == 1 else None
    if answer == "pass":
        kept_values_only = car.run.opened_by == "local" and change.plan.artifact_digest_source == "not_provided"
        reason = "redacted_plan_only" if kept_values_only else "plan_digests_compared"
        return PropertyResult(state="claimed_by_record", reason=reason, detail=None)
    if answer == "fail":
        return PropertyResult(state="failed", reason="plan_digests_compared", detail=None)
    return PropertyResult(state="could_not_decide", reason="binding_undecided", detail=None)
