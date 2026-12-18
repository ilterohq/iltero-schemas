"""How an evaluation that stands on a scanner's results is tied to what its stage kept: the rules that need only the
record.

A scanner, such as Checkov, ran in the pipeline or, in a run the server opened, was run by the Iltero CLI; the stage
kept its report, the observations it read from it (``models.iac.scanner_observations``), the plan it evaluated and the
scanner check mappings it read the results with. An evaluation from a scanner's results (``provenance.evaluator`` is a
``ScannerEvaluator``) names what the stage kept.

``check_scanner_results`` holds the rules that need only the record. The reader's check against the kept files
themselves is ``models.iac.scanner_result_problems.scanner_evidence_problems``. What these files cannot show is that
the tool read that plan: a report the pipeline supplied is its own claim.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from iltero_schemas.change_types.common.registry import ACTIVITIES
from iltero_schemas.change_types.common.scanner_requirements import check_scanner_requirements
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.common.scanners import ILTERO_CLI
from iltero_schemas.models.common.stage_platform import check_one_platform_per_stage
from iltero_schemas.models.iac.runtime_record_rows import row_events
from iltero_schemas.models.iac.scanner_check_mapping import STAGE_INPUT_KINDS, TOOL_READS
from iltero_schemas.models.iac.scanner_evaluator import SCANNER_NOT_RUN, ScannerEvaluator
from iltero_schemas.scanner_check_mappings.iac.shipped import (
    SHIPPED_MAPPING,
    SHIPPED_MAPPING_ASSERTIONS,
    SHIPPED_MAPPING_DIGEST,
    SHIPPED_SCANNER_CHECKS,
)

if TYPE_CHECKING:
    from iltero_schemas.change_types.common.activity import Activity
    from iltero_schemas.models.common.car import CAR, StageRecord
    from iltero_schemas.models.iac.stage_scanners import ScannerReport

__all__ = ["check_scanner_results"]


def _check_shipped(stage: Stage, record: StageRecord) -> None:
    """The scanner check mapping a stage names as shipped is the one this package ships."""
    if record.scanners is None:
        return
    used = next((used for used in record.scanners.scanner_check_mappings if used.origin == "shipped"), None)
    if used is None:
        return
    shipped = (
        SHIPPED_MAPPING.metadata.id,
        SHIPPED_MAPPING.metadata.version,
        SHIPPED_MAPPING_DIGEST,
        len(SHIPPED_MAPPING.spec.assertion_mappings),
    )
    if (used.id, used.version, used.digest, used.assertions_mapped) != shipped:
        raise ValueError(
            f"the {stage.value} stage's scanner check mapping named as shipped is the one this package ships"
        )


def _check_mapping_of(event: AssuranceEvent, record: StageRecord) -> None:
    """A scanner verdict comes from the scanner check mapping allowed to decide its assertion: a verdict on an assertion
    from the server's bundle from the mapping the server served, a verdict on an Iltero starter assertion from the
    mapping Iltero ships, a verdict on one of the project's own assertions from the project's own mapping."""
    source = event.provenance.assertion_source
    entry = event.provenance.scanner_checks
    origins = {used.origin for used in record.scanners.scanner_check_mappings} if record.scanners else set()
    if source == "server_bundle":
        # Which entry of the served mapping decided it, a reader works out from the stage's kept copy.
        if "served" not in origins:
            raise ValueError(
                "a scanner verdict on an assertion from the server's bundle comes from the scanner check mapping the "
                "server served"
            )
        return
    if source == "contract_starter":
        if entry not in SHIPPED_SCANNER_CHECKS or event.assertion.id not in SHIPPED_MAPPING_ASSERTIONS:
            raise ValueError(
                "a scanner verdict on an Iltero starter assertion comes from a scanner checks entry in the mapping "
                "Iltero ships"
            )
        return
    # What is left is one of the project's own assertions: an event refuses one of those in Iltero's namespace.
    if "file" not in origins or entry in SHIPPED_SCANNER_CHECKS:
        raise ValueError(
            "a scanner verdict on one of the project's own assertions comes from a scanner checks entry in the "
            "project's own mapping"
        )


def _report_of(record: StageRecord, tool: str) -> ScannerReport | None:
    return next((r for r in record.scanners.reports if r.tool == tool), None) if record.scanners else None


def _reads_deployed_resources(stage: Stage) -> bool:
    """Whether the scanners of ``stage`` read the resources as deployed, which have no plan."""
    return STAGE_INPUT_KINDS.get(stage) == frozenset({"deployed_resources"})


def _check_stage_scanners(activity: Activity, stage: Stage, record: StageRecord) -> None:
    """The rules of one stage's scanners block that need only the record: the stage's checks are decided by scanner
    results, each report is of a scanner that reads what the stage reads, and a stage of the resources as deployed
    keeps exactly one report, names no scanner requirement, no redacted plan and no project's exceptions file."""
    scanners = record.scanners
    if scanners is None:
        return
    where = f"the {stage.value} stage of an {activity.name} record"
    if stage not in activity.stages_whose_checks_scanner_results_decide:
        raise ValueError(f"{where} keeps no scanner report")
    check_scanner_requirements(activity, scanners.scanner_requirements, where)
    allowed = STAGE_INPUT_KINDS.get(stage, frozenset())
    for report in scanners.reports:
        if not TOOL_READS[report.tool] <= allowed:
            raise ValueError(f"{where} keeps a report of {report.tool}, which reads an input the stage does not read")
        if stage in activity.stages_whose_reports_only_the_pipeline_runs and report.ran_by == ILTERO_CLI:
            raise ValueError(f"{where} keeps only a scanner report the pipeline ran")
    if (scanners.redacted_plan is None) != _reads_deployed_resources(stage):
        raise ValueError(f"{where} names a redacted plan exactly when its scanners read the plan")
    if _reads_deployed_resources(stage) and (len(scanners.reports) != 1 or scanners.scanner_requirements):
        raise ValueError(f"{where} keeps exactly one scanner report and names no scanner requirement")
    if scanners.local_exceptions is not None and stage not in activity.stages_that_apply_project_exceptions:
        raise ValueError(f"{where} applies no project's exceptions file")


def check_scanner_results(car: CAR) -> None:
    """Raise ``ValueError`` unless only a stage whose checks scanner results decide keeps a scanner report, its
    scanner requirements name only scanners of the record's activity, every evaluation from a scanner's results names,
    as its input and by its version, a report of that scanner its stage kept, only a scanner its stage requires and
    kept no report of gives ``scanner_not_run``, and a stage's scanners name the platform its other evaluations name.
    The scanner check mapping a stage calls the shipped one is the mapping this package ships, and each scanner verdict
    comes from the mapping allowed to decide its assertion."""
    activity = ACTIVITIES[car.change.activity]
    for stage, record in car.stages.items():
        _check_stage_scanners(activity, stage, record)
    from_scanner: dict[Stage, list[AssuranceEvent]] = {}
    # A runtime check's record lists no event: each check a scanner decided has a row that names it the same way.
    for event in [*car.events_if_listed, *row_events(car)]:
        evaluator = event.provenance.evaluator
        if not isinstance(evaluator, ScannerEvaluator):
            continue
        at, tool = event.evaluation.stage, evaluator.engine
        report = _report_of(car.stages[at], tool)
        if event.evaluation.status_reason == SCANNER_NOT_RUN:
            scanners = car.stages[at].scanners
            if report is not None or scanners is None or tool not in scanners.required_members:
                raise ValueError(
                    f"only a member of a scanner requirement of the {at.value} stage that kept no report of it is "
                    f"{SCANNER_NOT_RUN}"
                )
            from_scanner.setdefault(at, []).append(event)
            continue
        if report is None:
            raise ValueError(f"the {at.value} stage kept the {tool} report an evaluation from {tool}'s results reads")
        if event.provenance.input_digest != report.report_digest:
            raise ValueError(
                f"an evaluation from {tool}'s results names as its input the {tool} report the {at.value} stage kept"
            )
        if evaluator.version != report.tool_version:
            raise ValueError(
                f"an evaluation from {tool}'s results names the version of {tool} that wrote the report the "
                f"{at.value} stage kept"
            )
        from_scanner.setdefault(at, []).append(event)
    check_one_platform_per_stage(car)
    for stage, record in car.stages.items():
        _check_shipped(stage, record)
        for event in from_scanner.get(stage, []):
            _check_mapping_of(event, record)
