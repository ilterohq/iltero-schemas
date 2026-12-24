"""The rules a run statement's settings follow that depend on the run's activity, checked with the statement
(``run_statement.RunClosePredicate``): what they name of vulnerability databases, of exceptions approved by the run's
starter and of the checks that stop the pipeline in advisory mode, and the setting for a run whose kept file storage is
not attested or has no storage connected: where it may come from, what the server's default is, and that a setting that
refuses such a run belongs only to a run whose storage is attested."""

from __future__ import annotations

from typing import TYPE_CHECKING

from iltero_schemas.change_types.common.registry import ACTIVITIES
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.change_type import ActivityName
from iltero_schemas.models.common.fields import nanoseconds_between
from iltero_schemas.models.common.kept_file_storage import ATTESTED, RUN_OPENED, RUN_REFUSED, KeptFileStorage
from iltero_schemas.models.common.setting_sources import (
    BUILD_POLICY_SOURCE,
    ENVIRONMENT_POLICY_SOURCE,
    SERVER_DEFAULT_SOURCE,
)
from iltero_schemas.profiles import reads_part

if TYPE_CHECKING:
    from collections.abc import Sequence

    from iltero_schemas.models.common.run_settings import RunSettings
    from iltero_schemas.models.image.external_images import AcceptedExternalImage

__all__ = [
    "check_accepted_external_images",
    "check_change_author_approval_setting",
    "check_checks_enforced_in_advisory_mode",
    "check_exception_approver_setting",
    "check_kept_file_storage",
    "check_scanned_image_setting",
    "check_vulnerability_database_settings",
]


def check_vulnerability_database_settings(
    activity: ActivityName, environment: str | None, settings: RunSettings
) -> None:
    """Raise ``ValueError`` unless ``settings`` name what a run of ``activity`` names of the vulnerability databases its
    scans are measured against (``Activity.vulnerability_database_settings``), its age limit set by the server's
    default or by the policy a run in ``environment`` (None for none) is held to."""
    named = ACTIVITIES[activity].vulnerability_database_settings
    databases, limit = settings.vulnerability_databases, settings.vulnerability_database_age_limit
    if named == "databases_and_age_limit":
        if bool(databases) != (limit is not None):
            raise ValueError(
                f"the settings of a run statement of an {activity} run name the vulnerability databases its scans are "
                "measured against exactly when they name the age limit they are measured with"
            )
        if databases and settings.scanner_pin_digest is None:
            raise ValueError(
                f"the settings of a run statement of an {activity} run that name vulnerability databases name the "
                "scanner pin too"
            )
    elif databases:
        raise ValueError(
            f"the settings of a run statement of an {activity} run name no vulnerability database: the run downloads "
            "none"
        )
    if limit is not None and limit.source == (BUILD_POLICY_SOURCE if environment else ENVIRONMENT_POLICY_SOURCE):
        raise ValueError(
            "a run's database age limit is set by the server's default, by the build policy for a run of no "
            "environment, or by the environment's policy"
        )
    if named == "reads_no_scan" and limit is not None:
        raise ValueError(
            f"the settings of a run statement of an {activity} run name no vulnerability database age limit: the run "
            "reads no vulnerability scan"
        )


def check_kept_file_storage(
    environment: str | None, production: bool | None, opened_at: str, settings: RunSettings, storage: KeptFileStorage
) -> None:
    """Raise ``ValueError`` unless the setting for a run whose kept file storage is not attested or has no storage
    connected (``RunSettings.when_kept_file_storage_is_not_attested``) follows these rules. It came from the server's
    default, from the build policy for a run in no environment, or from the policy of the environment a run in
    ``environment`` (None for none) is held to. The server's default refuses a run in production
    (``production``, None when the run is in no environment) and lets any other run open with its kept files not
    proven. A setting that refuses a run is held by a run whose ``storage`` is attested: a run it refused never opened.
    The server's latest check of the ``storage`` was made no later than the time the run opened (``opened_at``)."""
    setting = settings.when_kept_file_storage_is_not_attested
    if storage.latest_check_at is not None and nanoseconds_between(storage.latest_check_at, opened_at) < 0:
        raise ValueError("the server's latest check of a run's kept file storage was made no later than the run opened")
    if setting.source == (BUILD_POLICY_SOURCE if environment else ENVIRONMENT_POLICY_SOURCE):
        raise ValueError(
            "the setting for a run whose kept file storage is not attested or has no storage connected is set by the "
            "server's default, by the build policy for a run of no environment, or by the environment's policy"
        )
    if setting.source == SERVER_DEFAULT_SOURCE:
        if production and setting.value != RUN_REFUSED:
            raise ValueError(
                "the server's default refuses a run in production whose kept file storage is not attested or has no "
                "storage connected"
            )
        if not production and setting.value != RUN_OPENED:
            raise ValueError(
                "the server's default lets a run that is not in production open when its kept file storage is not "
                "attested or has no storage connected"
            )
    if setting.value == RUN_REFUSED and storage.state != ATTESTED:
        raise ValueError(
            "the settings of a run statement refuse a run whose kept file storage is not attested or has no storage "
            "connected, so the kept file storage of a run that opened is attested"
        )


def check_exception_approver_setting(activity: ActivityName, settings: RunSettings) -> None:
    """Raise ``ValueError`` unless ``settings`` name what to do with an exception approved by the run's starter exactly
    when a run of ``activity`` applies served exceptions (``Activity.stage_that_applies_served_exceptions``)."""
    applies = ACTIVITIES[activity].stage_that_applies_served_exceptions is not None
    named = settings.exceptions_approved_by_the_run_starter is not None
    if applies and not named:
        raise ValueError(
            f"the settings of a run statement of an {activity} run say whether exceptions approved by the run's "
            "starter are recorded or refused: the run applies served exceptions"
        )
    if named and not applies:
        raise ValueError(
            f"the settings of a run statement of an {activity} run say nothing of exceptions approved by the run's "
            "starter: the run applies no served exception"
        )


def check_change_author_approval_setting(activity: ActivityName, settings: RunSettings) -> None:
    """Raise ``ValueError`` unless ``settings`` name what to do with an approval by an author of the change exactly when
    the pre-deploy stage of a run of ``activity`` reads approvals."""
    approves = reads_part(activity, Stage.PRE_DEPLOY, "approvals")
    named = settings.change_author_approvals is not None
    if approves and not named:
        raise ValueError(
            f"the settings of a run statement of an {activity} run say whether an approval by an author of the change "
            "counts: the run's pre-deploy stage reads approvals"
        )
    if named and not approves:
        raise ValueError(
            f"the settings of a run statement of an {activity} run say nothing of approvals by an author of the "
            "change: the run has no pre-deploy approval"
        )


def check_scanned_image_setting(activity: ActivityName, settings: RunSettings) -> None:
    """Raise ``ValueError`` unless ``settings`` name the image a run was opened to scan exactly when its ``activity``
    is a scan of an external image (``Activity.run_type``)."""
    scans = ACTIVITIES[activity].run_type == "scan"
    if scans and settings.scanned_image is None:
        raise ValueError(
            f"the settings of a run statement of an {activity} run name the image the run was opened to scan"
        )
    if not scans and settings.scanned_image is not None:
        raise ValueError(
            f"the settings of a run statement of an {activity} run name no scanned image: the run scans no image"
        )


def check_checks_enforced_in_advisory_mode(activity: ActivityName, settings: RunSettings) -> None:
    """Raise ``ValueError`` unless ``settings`` list every check a run of ``activity`` always enforces in advisory mode
    (``Activity.enforced_in_advisory_mode``) and none the settings exclude. The statement signs the required
    assertions of each stage by digest only, so whether a listed check is required at a stage that can run in
    advisory mode is not checked here."""
    listed = set(settings.checks_enforced_in_advisory_mode)
    missing = ACTIVITIES[activity].enforced_in_advisory_mode - listed
    if missing:
        raise ValueError(
            f"the settings of a run statement of an {activity} run list every check the activity always enforces in "
            f"advisory mode, and {sorted(missing)[0]} is missing"
        )
    excluded = listed & {each.id for each in settings.excluded_assertions}
    if excluded:
        raise ValueError(
            f"the settings of a run statement list only checks the run requires, and {sorted(excluded)[0]} is excluded"
        )


def check_accepted_external_images(
    activity: ActivityName,
    opened_at: str,
    settings: RunSettings,
    accepted: Sequence[AcceptedExternalImage | None],
) -> None:
    """Raise ``ValueError`` unless each acceptance of an external image a run statement signs (one per unit, None for
    none) is of an ``image_deploy`` run, was approved no later than the run opened at ``opened_at`` and expires after
    it, names a scan run scanned no later than then (equal counts), and, when ``settings`` refuse an exception approved
    by the run's starter, was approved by neither the run's starter nor someone the server could not tell from them."""
    named = [each for each in accepted if each is not None]
    if named and activity != "image_deploy":
        raise ValueError("a unit names an accepted external image only when the run is an image deploy")
    for each in named:
        if not (
            nanoseconds_between(each.approved_at, opened_at) >= 0
            and nanoseconds_between(opened_at, each.expires_at) > 0
        ):
            raise ValueError(
                "a unit's accepted external image was approved no later than the run opened, and expires after it"
            )
        if each.scan is not None and nanoseconds_between(each.scan.scanned_at, opened_at) < 0:
            raise ValueError("a unit's accepted external image names a scan run scanned no later than the run opened")
        if settings.exceptions_approved_by_the_run_starter == "refused" and each.approver_and_run_starter != (
            "different_users"
        ):
            raise ValueError(
                "the settings of a run statement refuse an approval by the run's starter, so a unit's accepted "
                "external image is approved by neither the run's starter nor someone the server could not tell from "
                "them"
            )
