"""The rules that hold an IaC change's deployment and drift check to the record's stages: the deployment the post-deploy
stage counts and the apply log it was read from, the deposed objects the apply names, and the drift check the
post-verify stage counts.
"""

from __future__ import annotations

from collections import Counter
from typing import TYPE_CHECKING

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.coverage_gaps import IDENTITY_REASONS
from iltero_schemas.models.common.fields import parse_timestamp
from iltero_schemas.models.iac.drift_check import (
    NO_DRIFT_CHECK_WITHOUT_THE_STATE,
    check_against_deployment,
    read_no_earlier_than,
)
from iltero_schemas.models.iac.tool_names import APPLY_COLLECTORS

if TYPE_CHECKING:
    from iltero_schemas.change_types.iac.change import IacChange
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.iac.deployment import Deployment

__all__ = ["check_deployment", "check_deposed", "check_drift_check"]


def check_deployment(car: CAR, change: IacChange) -> None:
    """The post-deploy stage counts the one deployment the record describes, by that deployment's digest."""
    deployment = change.deployment
    if (deployment is None) == (Stage.POST_DEPLOY in car.stages):
        raise ValueError("a record describes the deployment exactly when its post-deploy stage has reported")
    stage = car.stages.get(Stage.POST_DEPLOY)
    if stage is None or deployment is None:
        return
    if not stage.coverage.subjects_in_scope.counts_one(deployment):
        raise ValueError("the post_deploy stage must count the one deployment the record describes, by its digest")
    _check_apply_log(car, deployment)


def _check_apply_log(car: CAR, deployment: Deployment) -> None:
    """The register keeps the apply log the deployment was read from once, redacted, collected by its tool's apply log
    reader; in a run the server opened, whose record names the log by its keyed digest, the entry names the same."""
    collector = APPLY_COLLECTORS[deployment.apply.source.tool]
    logs = [ref for ref in car.evidence_refs if ref.collector.tool == collector]
    if len(logs) != 1 or logs[0].source is None or logs[0].redaction_policy is None:
        raise ValueError(
            "the apply log the deployment was read from is one entry of the evidence register, collected by "
            f"{collector} and kept redacted"
        )
    named = deployment.apply.source.digest
    if car.run.opened_by == "server" and (named is None or logs[0].source.digest != named):
        raise ValueError(
            "in a record of a run the server opened, the apply log's entry of the evidence register names the keyed "
            "digest the deployment names"
        )


def check_deposed(car: CAR, change: IacChange) -> None:
    """When the applied plan is the evaluated one, the apply names every deposed object the plan stage left out as
    deposed, and no other: at its address, or at any address for one whose address was redacted. A deposed object is an
    old copy a replacement set aside, which the plan lists for deletion. Only where the plan stage left a resource out
    for its identity, which may be a deposed one, may the apply name more: at that address, or at any where the address
    was redacted. The plan names no deposed object's key, so two objects at one address are told apart by their count
    only.
    """
    plan = car.stages.get(Stage.PLAN)
    deployment = change.deployment
    if plan is None or deployment is None or deployment.plan.digest != change.plan.digest:
        return
    excluded = plan.coverage.subjects_in_scope.excluded
    planned = Counter(entry.id for entry in excluded if entry.id is not None and entry.reason == "deposed")
    for_identity = Counter(entry.id for entry in excluded if entry.id is not None and entry.reason in IDENTITY_REASONS)
    redacted_deposed = sum(entry.id is None and entry.reason == "deposed" for entry in excluded)
    redacted = sum(entry.id is None and entry.reason in ("deposed", *IDENTITY_REASONS) for entry in excluded)
    named = Counter(deployment.apply.tool_data.deposed_addresses)
    unplanned = sum(max(0, count - planned[address]) for address, count in named.items())
    if any(named[address] < count for address, count in planned.items()) or unplanned < redacted_deposed:
        raise ValueError("the apply names every deposed object the plan stage left out as deposed")
    beyond = sum(max(0, count - planned[address] - for_identity[address]) for address, count in named.items())
    if beyond > redacted:
        raise ValueError(
            "the apply names no deposed object beyond those the plan stage left out as deposed or for its identity"
        )


def check_drift_check(car: CAR, change: IacChange) -> None:
    """The drift check is of this record's run and plan's tool, read after the apply, and counted by its stage."""
    check = change.drift_check
    stage = car.stages.get(Stage.POST_VERIFY)
    if (check is None) != (stage is None):
        raise ValueError("a record carries its drift check exactly when its post-verify stage has reported")
    if check is None or stage is None:
        return
    if check.run_id != car.run.id:
        raise ValueError("the drift check names the record's run")
    if change.deployment is not None and not change.deployment.apply.state_read:
        raise ValueError(NO_DRIFT_CHECK_WITHOUT_THE_STATE)
    if change.deployment is None or change.identity is None:
        return  # a post-verify stage without its post-deploy stage is refused with the stages' order
    check_against_deployment(check, change.deployment)
    post_deploy = car.stages[Stage.POST_DEPLOY]
    if not read_no_earlier_than(check.first_reading_at, post_deploy.observed_at):
        raise ValueError(
            "the drift check's first reading was taken no earlier than the second the post-deploy stage was observed in"
        )
    identity = change.identity
    read = {entry.iac.address for entry in identity.resolved} | {u.address for u in identity.unresolved}
    if check.resources_read != len(read):
        raise ValueError("the drift check read every managed resource the record's identities list")
    if any(resource.address not in read for resource in check.differences):
        raise ValueError("every resource that drifted is one the record's identities list")
    if any(resource.address not in read for resource in check.first_reading_only_differences):
        raise ValueError("every resource that differed in the first reading is one the record's identities list")
    if not read.issuperset(check.empty_tags_only_differences):
        raise ValueError("every resource that differed only by empty tags is one the record's identities list")
    if parse_timestamp(stage.observed_at) < parse_timestamp(check.second_reading_at):
        raise ValueError("the post-verify stage was observed no earlier than the drift check's second reading")
    if not stage.coverage.subjects_in_scope.counts_one(check):
        raise ValueError("the post_verify stage must count the one deployment by the drift check that read it")
