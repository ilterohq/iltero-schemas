"""Which failed checks of an image deploy the exceptions the server served its pre-deploy stage cover.

An image deploy's pre-deploy stage applies the exceptions the server served it to the failed results of the two checks
that read the deployed build's findings (``models.image.vulnerability_exceptions.EXCEPTED_FINDINGS_ASSERTIONS``). A
reader works out what those findings are as ``cited_scan_problems`` does, from the files the accepted build's scans cite
(``cited_tool_scans``, then ``accepted_build_findings``), with the related ids of every copy of each finding in the kept
reports, and covers each failed result as ``models.image.vulnerability_exception_coverage`` says: by the accepted
build's repository, the record's environment and the stage's reference time. A deploy whose build names no scan, or
whose cited files do not hold, has nothing covered: its findings are unknown, or the reader cannot work them out.

It lives with the image deploy's rules, not with the models, because it reads the files the stage kept that the
accepted build's scans cite (``cited_scan_problems.cited_tool_scans``).
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING, Final

from iltero_schemas.change_types.image.cited_scan_problems import cited_tool_scans
from iltero_schemas.models.common.served_exceptions import ServedException
from iltero_schemas.models.image.vulnerability_exception_coverage import excepted_findings_failure, related_ids_of
from iltero_schemas.models.image.vulnerability_exceptions import EXCEPTED_FINDINGS_ASSERTIONS, ExceptedFindingsFailure
from iltero_schemas.models.image.vulnerability_findings_input import accepted_build_findings

if TYPE_CHECKING:
    from iltero_schemas.change_types.image.deploy import ImageDeploy
    from iltero_schemas.models.common.assertion import Stage
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.fields import Status
    from iltero_schemas.models.common.kept_files import KeptFiles

# The status of a failed result: the only one an exception covers.
FAILED: Final[Status] = "fail"


def findings_failures_covered(
    car: CAR, deploy: ImageDeploy, stage: Stage, exceptions: Sequence[ServedException], files: KeptFiles
) -> list[ExceptedFindingsFailure]:
    """The failed results of ``stage`` of ``car``, whose body is ``deploy``, that ``exceptions``, the kept copy of those
    the server served it, cover, worked out from the ``files`` the stage kept (see the module docstring)."""
    build, settings = deploy.build, deploy.vulnerability_scan_settings
    if build is None or build.vulnerability_scans is None or settings is None:
        return []
    scans = cited_tool_scans(car, deploy, files, [])
    if scans is None:
        return []
    record = car.stages[stage]
    part = accepted_build_findings(
        deploy.image.digest,
        build,
        scans,
        reference_time=record.reference_time.value,
        age_limit_days=settings.vulnerability_database_age_limit_days,
        scanner_requirements=settings.scanner_requirements,
    )
    related = related_ids_of(scans)
    covered: dict[str, ExceptedFindingsFailure] = {}
    for event in car.events:
        if (
            event.evaluation.stage is not stage
            or event.evaluation.status != FAILED
            or event.assertion.id not in EXCEPTED_FINDINGS_ASSERTIONS
        ):
            continue
        failure = excepted_findings_failure(
            event.assertion,
            part,
            exceptions,
            related,
            repository=build.repository,
            environment=car.subject.environment_name,
            at=record.reference_time.value,
        )
        if failure is not None and failure.names_event(event):
            covered[event.assertion.id] = failure
    return [covered[assertion_id] for assertion_id in sorted(covered)]
