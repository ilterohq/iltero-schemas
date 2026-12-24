"""The part ``vulnerability_findings`` of an image stage's evaluation input, and the checks of the scan settings it is
worked out against (see ``evaluation_input``)."""

from __future__ import annotations

import dataclasses
from typing import TYPE_CHECKING, Any, Final, cast, get_args

from iltero_schemas.change_types.image.build import ImageBuild
from iltero_schemas.change_types.image.cited_scan_problems import cited_scan_findings
from iltero_schemas.change_types.image.deploy import ImageDeploy
from iltero_schemas.change_types.image.evaluation_input_problems import EvaluationInputProblem, NotBuilt
from iltero_schemas.change_types.image.scan import ExternalImageScan
from iltero_schemas.change_types.image.scan_files import NOT_GIVEN
from iltero_schemas.change_types.image.vulnerability_scan_problems import (
    INDEX_NOT_GIVEN,
    INDEX_PLACES,
    ScanSettings,
    image_scan_findings,
    recorded_scan_settings,
)
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.unknown_markers import NotSuppliedByTheServer, UnknownReason
from iltero_schemas.models.image.deploy import accepted_image_scans, accepted_of
from iltero_schemas.models.image.vulnerability_findings_input import (
    FindingsMarker,
    PlatformImageFindings,
    unscanned_image_findings,
)

if TYPE_CHECKING:
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.kept_files import KeptFiles

__all__ = [
    "ScannedBody",
    "not_supplied",
    "recorded_settings_of",
    "scan_problem",
    "scan_settings_problems",
    "stage_findings",
]

# The bodies of a build and of a scan of an external image, the two with scans of their own.
ScannedBody = ImageBuild | ExternalImageScan
_NOT_SUPPLIED: Final = get_args(UnknownReason)[0]


def _marker() -> NotSuppliedByTheServer:
    return NotSuppliedByTheServer.model_validate({"__unknown": True, "reason": _NOT_SUPPLIED})


def not_supplied() -> dict[str, Any]:
    """The marker an input holds for a part the server could not supply."""
    return _marker().model_dump(mode="json", by_alias=True)


def scan_problem(where: str, what: str, *, cited: bool) -> NotBuilt:
    """The reason the scan or index file problem ``what`` at ``where`` gives. A deploy cites the files its accepted
    build kept: one the server no longer holds is the server's, one it holds that is not what the build accepted is the
    record's."""
    problem = EvaluationInputProblem
    if cited:
        reason = problem.cited_scan_file_no_longer_held if what == NOT_GIVEN else problem.cited_scan_file_never_accepted
    elif where in INDEX_PLACES:
        reason = problem.image_index_not_given if what == INDEX_NOT_GIVEN else problem.image_index_does_not_hold
    else:
        reason = problem.scan_file_not_given if what == NOT_GIVEN else problem.scan_file_does_not_hold
    return NotBuilt(reason, where)


def recorded_settings_of(car: CAR, stage: Stage) -> ScanSettings | None:
    """The settings the record states for the findings of ``stage``: for a build or a scan the settings of its scans'
    block, for a deploy those of its environment, none for a stage with neither. A verifier with no reply passes
    these."""
    body = car.change
    if isinstance(body, ImageDeploy):
        recorded = body.vulnerability_scan_settings
        if recorded is None:
            return None
        return ScanSettings(
            car.stages[stage].reference_time,
            recorded.scanner_requirements,
            recorded.vulnerability_database_age_limit_days,
            None,
        )
    scans = cast(ScannedBody, body).vulnerability_scans
    return None if scans is None else recorded_scan_settings(car, scans)


def _no_settings(
    tracked: bool, invalid: list[NotBuilt]
) -> tuple[list[PlatformImageFindings] | FindingsMarker | None, list[NotBuilt]]:
    """What a stage that cites scans gives when it is passed no scan settings: a mistake of the caller in a run the
    server opened, and in any other run the reason the record states none."""
    if tracked:
        raise RuntimeError(
            "a run the server opened is worked out only with the scan settings the server holds for it when its "
            "stage cites vulnerability scans"
        )
    return None, invalid


def stage_findings(
    car: CAR, stage: Stage, files: KeptFiles, settings: ScanSettings | None, reference_time: dict[str, Any]
) -> tuple[list[PlatformImageFindings] | FindingsMarker | None, list[NotBuilt]]:
    """The part ``vulnerability_findings`` of the stage's input, or every reason it cannot be worked out."""
    body = car.change
    invalid = [NotBuilt(EvaluationInputProblem.input_not_valid, f"stages.{stage.value}.scan_settings")]
    tracked = car.run.opened_by == "server"
    if settings is not None and settings.age_limit_days is not None and settings.age_limit_days < 1:
        if tracked:
            raise RuntimeError(
                "the age limit the server holds for the vulnerability databases of a run is at least one day"
            )
        return None, invalid
    if isinstance(body, ImageDeploy):
        if car.run.opened_by != "server":
            return _marker(), []
        accepted = accepted_image_scans(body)
        if settings is None:
            if accepted is not None and accepted.vulnerability_scans is not None:
                return _no_settings(tracked, invalid)
            return unscanned_image_findings(body.image.digest, accepted_of(body)), []
        found, problems = cited_scan_findings(
            car,
            body,
            files,
            reference_time=reference_time["value"],
            age_limit_days=settings.age_limit_days,
            scanner_requirements=settings.scanner_requirements,
        )
    else:
        scanned = cast(ScannedBody, body)
        if settings is None and scanned.vulnerability_scans is not None:
            return _no_settings(tracked, invalid)
        reference = car.stages[stage].reference_time.model_copy(update={"value": reference_time["value"]})
        used = (
            ScanSettings(reference, [], None, None)
            if settings is None
            else dataclasses.replace(settings, reference_time=reference)
        )
        found, problems = image_scan_findings(car, scanned, files, used)
    if problems:
        return None, [scan_problem(*problem, cited=isinstance(body, ImageDeploy)) for problem in problems]
    if found is None:
        return None, [NotBuilt(EvaluationInputProblem.scan_file_does_not_hold, "change")]
    return found, []


def scan_settings_problems(car: CAR, stage: Stage, settings: ScanSettings | None) -> list[NotBuilt]:
    """Where the scan settings passed disagree with the record's own: other groups of scanners than the record states,
    or a scan matched against a database the settings serve no such role of for its scanner."""
    recorded = recorded_settings_of(car, stage)
    where = f"stages.{stage.value}.scan_settings"
    differs = NotBuilt(EvaluationInputProblem.served_part_differs_from_the_record, where)
    if settings is None:
        return []
    if recorded is None:
        stated_none = car.run.opened_by == "server" and not isinstance(car.change, ImageDeploy)
        return [differs] if stated_none and settings.scanner_requirements else []
    if [group.any_of for group in settings.scanner_requirements] != [
        group.any_of for group in recorded.scanner_requirements
    ]:
        return [differs]
    scans = None if isinstance(car.change, ImageDeploy) else cast(ScannedBody, car.change).vulnerability_scans
    if settings.databases is None or scans is None:
        return []
    served = {(each.tool, each.database) for each in settings.databases}
    unserved = any((scan.tool, own.database) not in served for scan in scans.scans for own in scan.databases)
    return [differs] if unserved else []
