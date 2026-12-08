"""The rules a run statement's settings follow for the cloud a runtime check read: the accounts it expects and the
applied identities documents it was served. Checked with the statement (``run_statement.RunClosePredicate``)."""

from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING

from iltero_schemas.change_types.common.registry import ACTIVITIES
from iltero_schemas.models.common.change_type import ActivityName
from iltero_schemas.models.common.fields import nanoseconds_between
from iltero_schemas.models.iac.applied_identities import AppliedIdentities

if TYPE_CHECKING:
    from iltero_schemas.models.common.run_statement import RunSettings, UnitStatement


def check_runtime_settings(activity: ActivityName, settings: RunSettings) -> None:
    """Raise ``ValueError`` unless ``settings`` name the expected cloud accounts and the applied identities documents
    only for a run that reads the cloud."""
    reads_the_cloud = ACTIVITIES[activity].run_type == "runtime_check"
    if not reads_the_cloud and (settings.expected_cloud_accounts or settings.applied_identities):
        raise ValueError(
            f"the settings of a run statement of an {activity} run name no expected cloud accounts and no applied "
            "identities documents: the run reads no cloud"
        )


def check_unresolved_resources_digest(activity: ActivityName, digest: str | None, *, accepted: bool) -> None:
    """Raise ``ValueError`` unless the digest of the unresolved resources document is named exactly when the run reads
    the cloud and the server accepted a record of it: ``accepted`` says one was."""
    if (digest is not None) != (ACTIVITIES[activity].run_type == "runtime_check" and accepted):
        raise ValueError(
            "a run statement names the digest of the unresolved resources exactly when the run reads the cloud and the "
            "server accepted a record of it"
        )


def check_applied_identities_recorded_before_the_run_opened(
    activity: ActivityName, applied: Sequence[AppliedIdentities], opened_at: str
) -> None:
    """Raise ``ValueError`` unless each applied identities document of a run that reads the cloud was recorded no later
    than the time the run opened (``opened_at``)."""
    if ACTIVITIES[activity].run_type == "runtime_check" and any(
        nanoseconds_between(entry.bound_at, opened_at) < 0 for entry in applied
    ):
        raise ValueError(
            "a run uses the applied identities documents in force when it opened: each was recorded no later than the "
            "run opened"
        )


def check_runtime_statement(
    activity: ActivityName,
    settings: RunSettings,
    unresolved_resources_digest: str | None,
    units: Sequence[UnitStatement],
    opened_at: str,
) -> None:
    """The rules a run statement of ``activity`` follows for the cloud a runtime check read: its settings
    (``check_runtime_settings``), the time its applied identities documents were recorded
    (``check_applied_identities_recorded_before_the_run_opened``) and its unresolved resources digest
    (``check_unresolved_resources_digest``)."""
    check_runtime_settings(activity, settings)
    stages = [stage for unit in units for stage in unit.stages]
    check_applied_identities_recorded_before_the_run_opened(activity, settings.applied_identities, opened_at)
    check_unresolved_resources_digest(
        activity, unresolved_resources_digest, accepted=any(stage.accepted_records for stage in stages)
    )
