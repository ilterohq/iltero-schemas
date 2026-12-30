"""How what a stage of a record says it was held to for its scanners differs from what its run statement signs, for
``differences.compare_record``.

A stage states its scanner groups and, when it holds vulnerability scans, the age limit, the databases they matched
against and the scanner pin they ran under (``Activity.stated_scan_settings``). The groups and the age limit are
compared with the run's settings. The databases and the pin are compared with the settings too, except for a unit that
names the build the server accepted or the external image it accepted in place of a build, an image deploy's: its
databases and pin are those of the cited scans of that build or of the scan run the acceptance names, which the
statement signs in the unit. Each difference is a code of ``reasons`` and a sentence, both contract text.

The plan stage of a tracked image build or external image scan, which keeps scanner reports, also differs when a scan's
report was written before the stage's token was issued, or after the run ended, allowing
``RUNNER_CLOCK_ALLOWANCE_SECONDS`` for the runner's clock.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from iltero_schemas.change_types.common.registry import ACTIVITIES
from iltero_schemas.change_types.image.build import ImageBuild
from iltero_schemas.change_types.image.scan import ExternalImageScan
from iltero_schemas.models.common.fields import (
    NANOSECONDS_PER_SECOND,
    RUNNER_CLOCK_ALLOWANCE_SECONDS,
    nanoseconds_between,
)
from iltero_schemas.models.image.deploy import accepted_scans
from iltero_schemas.models.image.served_databases import (
    ROLE_WORDS,
    SCANNER_WORDS,
    served_by_accepted_scans,
    served_by_settings,
    served_database_difference,
)
from iltero_schemas.statement.reasons import (
    SCANNER_PIN_DIFFERS,
    SCANNER_REPORT_WRITTEN_AFTER_RUN_ENDED,
    SCANNER_REPORT_WRITTEN_BEFORE_TOKEN_ISSUED,
    SCANNER_REQUIREMENTS_DIFFER,
    VULNERABILITY_DATABASE_AGE_LIMIT_DIFFERS,
    VULNERABILITY_DATABASE_DIFFERS,
)

if TYPE_CHECKING:
    from iltero_schemas.models.common.car import CAR, StageRecord
    from iltero_schemas.models.common.run_settings import RunSettings
    from iltero_schemas.models.common.run_statement import StageStatement, UnitStatement
    from iltero_schemas.models.image.deploy import AcceptedImageScans

__all__ = [
    "Difference",
    "REPORT_AFTER_THE_RUN_ENDED",
    "REPORT_BEFORE_THE_TOKEN",
    "scan_settings_differences",
    "scanner_report_after_the_run_ended",
    "scanner_report_before_the_token",
    "scans_accepted_for",
]

# A difference: its code and its sentence.
Difference = tuple[str, str]
REPORT_BEFORE_THE_TOKEN = (
    "A scanner report of a tracked stage was written before the run's token was issued, allowing "
    f"{RUNNER_CLOCK_ALLOWANCE_SECONDS} seconds for the runner's clock: run the scan again in this stage."
)
REPORT_AFTER_THE_RUN_ENDED = (
    "A scanner report of a tracked stage was written after the run ended, allowing "
    f"{RUNNER_CLOCK_ALLOWANCE_SECONDS} seconds for the runner's clock, so it cannot be a report of this run's stage."
)


def scans_accepted_for(unit: UnitStatement | None) -> AcceptedImageScans | None:
    """The scans of the build or external image the server accepted for ``unit``, as the run statement signs them;
    None for no unit, and for a unit the server accepted neither for."""
    if unit is None:
        return None
    return accepted_scans(unit.accepted_build if unit.accepted_build is not None else unit.accepted_external_image)


def scan_settings_differences(
    car: CAR, stage: StageRecord, settings: RunSettings, accepted: AcceptedImageScans | None
) -> list[Difference]:
    """How what ``stage`` says it was held to for its scanners differs from the run's ``settings`` and, for a unit
    that names the build or external image the server accepted (``accepted``, the scans it cites), from the databases
    and scanner pin of those scans, in the order
    ``differences`` describes; nothing for a stage that says nothing of them."""
    stated = ACTIVITIES[car.change.activity].stated_scan_settings(car, stage.stage)
    if stated is None:
        return []
    name = stage.stage.value
    found: list[Difference] = []
    if [group.any_of for group in stated.scanner_requirements] != [
        group.any_of for group in settings.scanner_requirements
    ]:
        found.append(
            (SCANNER_REQUIREMENTS_DIFFER, f"the {name} stage names other scanner groups than the run's settings")
        )
    if stated.scanner_pin_digest is not None and stated.scanner_pin_digest != settings.scanner_pin_digest:
        found.append(
            (SCANNER_PIN_DIFFERS, f"the {name} stage's scanners ran under another scanner pin than the run's settings")
        )
    scans = stated.vulnerability_scans
    if scans is None:
        return found
    if accepted is None:
        served = served_by_settings(settings.vulnerability_databases)
        pin, where = settings.scanner_pin_digest, "the run's settings"
    else:
        served, pin, where = served_by_accepted_scans(accepted), accepted.scanner_pin_digest, accepted.described_as
    for stated_database in scans.databases:
        database = stated_database.database
        differs = served_database_difference(stated_database.tool, database, served, where)
        if differs is not None:
            named = f"{SCANNER_WORDS[stated_database.tool]} {ROLE_WORDS[database.database]}"
            found.append((VULNERABILITY_DATABASE_DIFFERS, f"the {name} stage names a {named} {differs}"))
    limit = settings.vulnerability_database_age_limit
    if scans.vulnerability_database_age_limit_days != (limit.days if limit is not None else None):
        found.append(
            (
                VULNERABILITY_DATABASE_AGE_LIMIT_DIFFERS,
                f"the {name} stage measured its vulnerability databases with another age limit than the run's settings",
            )
        )
    if scans.scanner_pin_digest != pin:
        found.append((SCANNER_PIN_DIFFERS, f"the {name} stage's scans ran under another scanner pin than {where}"))
    return found


def _kept_report_times(car: CAR, stage: StageRecord) -> list[str]:
    """The times the reports kept by ``stage`` say they were written, when it is the stage of an image build or an
    external image scan that keeps scanner reports; none otherwise."""
    scans = car.change.vulnerability_scans if isinstance(car.change, ImageBuild | ExternalImageScan) else None
    if scans is None or stage.stage not in ACTIVITIES[car.change.activity].stages_that_keep_scanner_reports:
        return []
    return [scan.report_time for scan in scans.scans if scan.report_time is not None]


def scanner_report_before_the_token(car: CAR, stage: StageRecord, signed: StageStatement) -> list[Difference]:
    """The difference of an image build's ``stage``, one that keeps scanner reports, a scan of which kept a report
    written before the stage's token was issued, allowing for the runner's clock, to the nanosecond in UTC; none
    otherwise."""
    allowance = RUNNER_CLOCK_ALLOWANCE_SECONDS * NANOSECONDS_PER_SECOND
    early = any(
        nanoseconds_between(report_time, signed.token_issued_at) > allowance
        for report_time in _kept_report_times(car, stage)
    )
    return [(SCANNER_REPORT_WRITTEN_BEFORE_TOKEN_ISSUED, REPORT_BEFORE_THE_TOKEN)] if early else []


def scanner_report_after_the_run_ended(car: CAR, stage: StageRecord, ended_at: str) -> list[Difference]:
    """The difference of an image build's ``stage``, one that keeps scanner reports, a scan of which kept a report
    written after the run ended at the timestamp ``ended_at``, allowing for the runner's clock, to the nanosecond in
    UTC; none otherwise."""
    allowance = RUNNER_CLOCK_ALLOWANCE_SECONDS * NANOSECONDS_PER_SECOND
    late = any(nanoseconds_between(ended_at, report_time) > allowance for report_time in _kept_report_times(car, stage))
    return [(SCANNER_REPORT_WRITTEN_AFTER_RUN_ENDED, REPORT_AFTER_THE_RUN_ENDED)] if late else []
