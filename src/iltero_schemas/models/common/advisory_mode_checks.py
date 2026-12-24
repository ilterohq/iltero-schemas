"""The checks a record's stages say they stop on in advisory mode
(``StageRecord.checks_enforced_in_advisory_mode``)."""

from __future__ import annotations

from typing import TYPE_CHECKING

from iltero_schemas.models.common.assertion import Stage

if TYPE_CHECKING:
    from iltero_schemas.change_types.common.activity import Activity
    from iltero_schemas.models.common.car import CAR

__all__ = ["ADVISORY_STAGES", "check_checks_enforced_in_advisory_mode"]

# The stages whose gate can run in advisory mode: every stage after the deployment enforces.
ADVISORY_STAGES = (Stage.PLAN, Stage.PRE_DEPLOY)


def check_checks_enforced_in_advisory_mode(car: CAR, activity: Activity) -> None:
    """Raise ``ValueError`` unless the stages before the deployment name the same checks, which include every check
    ``activity`` always enforces in advisory mode, and in a local run exactly those; and no stage after the
    deployment names any."""
    fixed = sorted(activity.enforced_in_advisory_mode)
    named = {stage: record.checks_enforced_in_advisory_mode for stage, record in car.stages.items()}
    for stage, checks in named.items():
        if (checks is None) != (stage not in ADVISORY_STAGES):
            raise ValueError(
                f"the {stage.value} stage names the checks it enforces in advisory mode exactly when it comes before "
                "the deployment"
            )
    lists = [checks for checks in named.values() if checks is not None]
    if any(checks != lists[0] for checks in lists):
        raise ValueError("the stages before the deployment name the same checks enforced in advisory mode")
    if not lists:
        return
    checks = lists[0]
    for earlier, later in zip(checks, checks[1:], strict=False):
        if earlier >= later:
            raise ValueError(
                "a record names its checks enforced in advisory mode sorted by id, each once, "
                f"and {later} is not after the id before it"
            )
    missing = [each for each in fixed if each not in checks]
    if missing:
        raise ValueError(
            f"a record names every check its activity always enforces in advisory mode: {missing[0]} is missing"
        )
    if car.run.opened_by == "local" and checks != fixed:
        extra = next(each for each in checks if each not in fixed)
        raise ValueError(
            f"a local run enforces exactly the checks its activity always enforces in advisory mode, not {extra}"
        )
