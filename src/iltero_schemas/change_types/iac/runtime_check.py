"""The ``iac_runtime_check`` activity, the second of the ``iac_change`` change type: a run that reads what is deployed
in one environment and changes nothing.

A record of it has one stage, ``runtime``, which counts the resources its reading of the environment names
(``counted_from: runtime_reading``) and evaluates the checks that are about deployed resources. The run applies
nothing, so its record has no plan, no change digest, no approval, no deployment and no check after one, and it counts
for no deployment of the environment. It names the environment it read, and the content its evaluations checked is that
reading (``CheckedDeployedResources``). Its checks give no result that an exception covers.

A runtime stage lists at most ``MAX_RUNTIME_EVENTS`` evaluations. A reading that holds more is cut short at exactly
that many, in a fixed order (``cut_short_order``), and the stage says so in its ``truncated`` marker,
which also makes its verdict incomplete. The same bound holds for the resolutions the record lists.

The reading covers a whole environment, so the record keeps only what resolves to its own unit: for each resource of the
reading that is the identifier a tracked change bound to a resource of the unit (``RuntimeResolution``), and the applied
identities documents it was resolved against, by the digests the run statement signs (``AppliedIdentities``). What
resolves to no unit is in one document for the run (``UnresolvedResources``), which every record of the run keeps. The
record names the accounts and regions the reading covered, and when it was made.

The reading is the one report of the deployed resources the pipeline supplied, as the stage kept it. The checks the
runtime stage evaluates are decided from that report (``models.iac.runtime_scanner_problems``), and the record keeps no
more of it than the contract keeps.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from types import MappingProxyType
from typing import TYPE_CHECKING, Annotated, Final, Literal

from pydantic import Field

from iltero_schemas.change_types.common.activity import (
    Activity,
    event_decided_at_its_own_stage,
    no_project_exception_results,
    no_requirement_places,
)
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.change_type import IAC_CHANGE_TYPE, IAC_RUNTIME_CHECK_ACTIVITY
from iltero_schemas.models.common.checked_content import CheckedDeployedResources, checked_deployed_resources
from iltero_schemas.models.common.cloud_accounts import MAX_CLOUD_PROVIDERS, AccountsRead, check_one_entry_per_provider
from iltero_schemas.models.common.coverage import Truncated
from iltero_schemas.models.common.event import AssuranceEvent, OpaEvaluator
from iltero_schemas.models.common.fields import (
    NANOSECONDS_PER_SECOND,
    RUNNER_CLOCK_ALLOWANCE_SECONDS,
    Digest,
    Timestamp,
    nanoseconds_between,
)
from iltero_schemas.models.common.scanner_run_details import RecordedScannerRun
from iltero_schemas.models.common.verification_states import first_problem_detail
from iltero_schemas.models.iac.applied_identities import AppliedIdentitiesList, check_applied_identities
from iltero_schemas.models.iac.drift_check import RuntimeDriftCheck
from iltero_schemas.models.iac.runtime_drift_check import check_runtime_drift_check, runtime_drift_check_results
from iltero_schemas.models.iac.runtime_resolutions import (
    BOTH_CUT_SHORT_REASON,
    RESOLUTIONS_CUT_REASONS,
    RESOLUTIONS_CUT_SHORT_REASON,
    SUBJECT_UNRESOLVED,
    RuntimeResolution,
    check_resolution_copies,
    check_resolutions,
    check_resolved_subjects,
    reading_covers_problems,
)
from iltero_schemas.models.iac.runtime_scanner_problems import NOTHING_SELECTED, runtime_scanner_problems
from iltero_schemas.models.iac.stage_files import check_stage_files, named_scanner_documents
from iltero_schemas.models.iac.unresolved_resources import EMPTY_READING_DIGEST

if TYPE_CHECKING:
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.document_names import DocumentName
    from iltero_schemas.models.common.kept_files import KeptFiles
    from iltero_schemas.models.common.stated_scan_settings import StatedScanSettings
    from iltero_schemas.models.common.verification_states import VerificationState

# The most evaluations a runtime stage lists: half of what a record may hold, so a reading of every resource of a large
# environment is cut short before the record's own limit refuses it.
MAX_RUNTIME_EVENTS: Final = 50_000
# What a runtime stage names as the reason its list of evaluations was cut short (``models.iac.runtime_resolutions``
# holds the reasons that name its resolutions).
CUT_SHORT_REASON: Final = "evaluations_over_the_limit"
# The result the ``scanner_reports`` property gives a runtime check whose files give its evaluations, and what it says
# it rests on: the record's word, which rests on the pipeline.
REPORT_OF_DEPLOYED_RESOURCES: Final[tuple[VerificationState, str]] = (
    "claimed_by_record",
    "report_of_deployed_resources",
)
# The same for a runtime check whose reading is empty: no report was supplied; the pipeline said the scanner wrote none.
EMPTY_READING_RESULT: Final[tuple[VerificationState, str]] = ("claimed_by_record", "empty_reading")
# The documents a runtime stage may send beside its required documents: the one report it kept and the observations read
# from it.
RUNTIME_STAGE_DOCUMENTS: Final[frozenset[DocumentName]] = frozenset({"scanner_report", "scanner_observations"})


class IacRuntimeCheck(StrictModel):
    """What a runtime check's record says of the reading it is about, beside the reading the runtime stage keeps and
    counts its resources from.

    ``read_at`` is the time the kept report names for its findings, null exactly when the reading is empty: the
    pipeline said the scanner wrote no report, so the reading is the empty list, which names no time, no resource and no
    account or region. ``reading_covers`` names the accounts and regions
    the findings of the mapped checks name, not what the scanner was asked to read, one entry for each cloud provider,
    sorted. ``applied_identities`` is the entry of each applied identities document the
    run was served, as the run statement signs it, which the record keeps in its evidence register. ``resolutions`` are
    the resources of the reading that resolve to the record's unit, sorted by identity, and
    ``unresolved_resources_digest`` names the run's document of the resources that resolve to no unit, also kept in
    the register. A run the tool opened was served no applied identities document, so it lists none and every resource
    it read is unresolved. ``drift_check`` is the pipeline's claim of what two refresh-only readings of the unit's
    deployed resources found, compared with the unit's current state, or null when the pipeline supplied none (never
    "no drift").
    """

    activity: Literal["iac_runtime_check"]
    read_at: Timestamp | None
    reading_covers: Annotated[list[AccountsRead], Field(max_length=MAX_CLOUD_PROVIDERS)]
    applied_identities: AppliedIdentitiesList
    resolutions: Annotated[list[RuntimeResolution], Field(max_length=MAX_RUNTIME_EVENTS)]
    unresolved_resources_digest: Digest
    drift_check: RuntimeDriftCheck | None


def _body(car: CAR) -> IacRuntimeCheck:
    if not isinstance(car.change, IacRuntimeCheck):
        raise TypeError("only a runtime check's record has a runtime check's body")
    return car.change


def _checked_content(car: CAR) -> CheckedDeployedResources:
    """The reading the runtime stage counted its resources from, and the applied identities documents it was resolved
    against, by digest."""
    served = sorted(entry.digest for entry in _body(car).applied_identities)
    return checked_deployed_resources(car.stages[Stage.RUNTIME].redaction.input.digest, served)


# The order of statuses a stage cut short keeps its evaluations in: what failed first, then what could not be decided,
# then what passed or did not apply.
CUT_SHORT_STATUS_ORDER: Final = ("fail", "error", "unknown", "not_evaluated", "pass", "not_applicable")


def cut_short_order(event: AssuranceEvent) -> tuple[int, str, str, str, str, str]:
    """Where an evaluation comes among those a runtime stage keeps when its reading holds more than it may list: by
    status in the order of ``CUT_SHORT_STATUS_ORDER``, then by assertion id, subject key (none sorts first), and the
    evaluator that ran (its engine, ``none`` when none ran, its version and its binary digest, each empty when it names
    none), each compared as text. The first ``MAX_RUNTIME_EVENTS`` in this order are kept, so which evaluations are
    dropped is never the writer's choice."""
    evaluator = event.provenance.evaluator
    return (
        CUT_SHORT_STATUS_ORDER.index(event.evaluation.status),
        event.assertion.id,
        event.subject.key or "",
        event.engine,
        (evaluator.version if evaluator is not None else None) or "",
        (evaluator.digest if isinstance(evaluator, OpaEvaluator) else None) or "",
    )


def runtime_events_problem(events: Sequence[AssuranceEvent], cut_short: Truncated) -> str | None:
    """Why the evaluations a runtime stage lists, and whether it says it was cut short, do not hold together, or None.

    A stage lists at most ``MAX_RUNTIME_EVENTS`` evaluations, and one that lists that many lists them in the order of
    ``cut_short_order``, however it says its lists were cut short. One cut short for its evaluations (the reason
    ``evaluations_over_the_limit`` or ``evaluations_and_resolutions_over_the_limit``) lists exactly that many and names
    the limit; one not cut short, or cut short for its resolutions alone, names no more than the limit allows."""
    listed = len(events)
    if listed > MAX_RUNTIME_EVENTS:
        return f"a runtime stage lists at most {MAX_RUNTIME_EVENTS} evaluations"
    if cut_short.value != (cut_short.limit is not None) or cut_short.value != (cut_short.reason is not None):
        return "a runtime stage names the limit and the reason it was cut short exactly when it was"
    if cut_short.value:
        evaluations_cut = cut_short.reason in (CUT_SHORT_REASON, BOTH_CUT_SHORT_REASON)
        if cut_short.limit != MAX_RUNTIME_EVENTS:
            return f"a runtime stage that was cut short names its limit, {MAX_RUNTIME_EVENTS}"
        if not (evaluations_cut or cut_short.reason in RESOLUTIONS_CUT_REASONS):
            return (
                f"a runtime stage that was cut short names one of the reasons {CUT_SHORT_REASON}, "
                f"{RESOLUTIONS_CUT_SHORT_REASON} and {BOTH_CUT_SHORT_REASON}"
            )
        if evaluations_cut and listed != MAX_RUNTIME_EVENTS:
            return (
                f"a runtime stage that was cut short lists exactly {MAX_RUNTIME_EVENTS} evaluations, its limit, "
                f"for the reason {CUT_SHORT_REASON}"
            )
    if listed == MAX_RUNTIME_EVENTS:
        keys = [cut_short_order(event) for event in events]
        if keys != sorted(keys):
            return (
                "a runtime stage that lists as many evaluations as its limit lists its evaluations in the order the "
                "contract fixes: by status, assertion id, subject and evaluator"
            )
    return None


def runtime_resolutions_problem(listed: int, cut_short: Truncated, counted: int, events_listed: int) -> str | None:
    """Why the number of resolutions a record lists (``listed``), the resources its stage counted in scope
    (``counted``), the evaluations it lists (``events_listed``) and whether the stage says its lists were cut short do
    not hold together, or None.

    A stage lists the resources that resolve to its unit as its subjects in scope. One cut short for its resolutions
    (``resolutions_over_the_limit``, or ``evaluations_and_resolutions_over_the_limit`` when its evaluations were too)
    lists exactly ``MAX_RUNTIME_EVENTS`` of them, the first in order of identity, and counts more; the reason names
    both lists exactly when the stage also lists as many evaluations as its limit allows; any other lists and counts
    the same number."""
    if cut_short.value and cut_short.reason in RESOLUTIONS_CUT_REASONS:
        if listed != MAX_RUNTIME_EVENTS or cut_short.limit != MAX_RUNTIME_EVENTS or counted <= listed:
            return (
                f"a runtime stage whose resolutions were cut short lists exactly {MAX_RUNTIME_EVENTS} resolutions, "
                "its limit, and counts more resources in scope"
            )
        if (cut_short.reason == BOTH_CUT_SHORT_REASON) != (events_listed == MAX_RUNTIME_EVENTS):
            return (
                "a runtime stage whose resolutions were cut short names its evaluations too exactly when it lists as "
                f"many evaluations as its limit, {MAX_RUNTIME_EVENTS}"
            )
        return None
    if counted != listed:
        return "a runtime stage counts the resources that resolve to its unit as its subjects in scope, and lists each"
    return None


def _check_reading_time(car: CAR, body: IacRuntimeCheck) -> None:
    """The reading was made no later than the runtime stage observed, allowing for the runner's clock. The record alone
    gives no lower bound: the run statement does (``statement.runtime_differences``). An empty reading names no time."""
    if body.read_at is None:
        return
    allowance = RUNNER_CLOCK_ALLOWANCE_SECONDS * NANOSECONDS_PER_SECOND
    if nanoseconds_between(car.stages[Stage.RUNTIME].observed_at, body.read_at) > allowance:
        raise ValueError(
            "a runtime check was read no later than its runtime stage observed, allowing "
            f"{RUNNER_CLOCK_ALLOWANCE_SECONDS} seconds for the runner's clock"
        )


def _check_empty_reading(car: CAR, body: IacRuntimeCheck) -> None:
    """An empty reading lists no resolution, covers no account or region and lists each evaluation without a subject
    (not applicable in a run the server opened, not evaluated for want of a resolved subject in a run the tool opened),
    and its one register entry was written by the Iltero CLI: it names no file the pipeline gave and the scanner the
    stage reads."""
    local = car.run.opened_by == "local"
    expected = SUBJECT_UNRESOLVED if local else NOTHING_SELECTED
    runtime = [event for event in car.events if event.evaluation.stage is Stage.RUNTIME]
    if (
        body.resolutions
        or body.reading_covers
        or any(
            (event.subject.key, event.evaluation.status, event.evaluation.status_reason) != (None, *expected)
            for event in runtime
        )
    ):
        raise ValueError(
            "a runtime check whose reading is empty lists no resolution, covers no account or region, and lists each "
            "of its evaluations without a subject: not applicable in a run the server opened, not evaluated for want "
            "of a resolved subject in a run the tool opened"
        )
    entries = [ref for ref in car.evidence_refs if ref.digest == EMPTY_READING_DIGEST]
    if (
        len(entries) != 1
        or entries[0].source is not None
        or entries[0].collector.tool not in IAC_RUNTIME_CHECK.scanner_tools
    ):
        raise ValueError(
            "the empty reading a runtime stage kept is an entry of the evidence register the Iltero CLI wrote: it "
            "names no file the pipeline gave and names a scanner the activity reads"
        )


def _check_kept_documents(car: CAR, body: IacRuntimeCheck) -> None:
    """The applied identities documents and the unresolved resources document are entries of the evidence register."""
    kept = {ref.digest for ref in car.evidence_refs}
    named = [entry.digest for entry in body.applied_identities] + [body.unresolved_resources_digest]
    if not set(named) <= kept:
        raise ValueError(
            "the applied identities documents a runtime check was resolved against and its unresolved resources "
            "document are entries of the evidence register"
        )


def _check_record(car: CAR) -> None:
    """The runtime stage counts the resources of the reading its redaction report is of, lists its evaluations as
    ``runtime_events_problem`` says and its resolutions as ``runtime_resolutions_problem`` does, and keeps what it was
    resolved against. It keeps the one report of the reading, or none exactly when the reading is empty (the empty
    list), and names a time exactly when it keeps one. An empty reading is checked further (``_check_empty_reading``),
    and the time last (``_check_reading_time``)."""
    stage = car.stages[Stage.RUNTIME]
    body = _body(car)
    scope = stage.coverage.subjects_in_scope
    if scope.source_digest != stage.redaction.input.digest:
        raise ValueError("the runtime stage counts the resources of the reading its redaction report is of")
    empty = stage.redaction.input.digest == EMPTY_READING_DIGEST
    if (stage.scanners is None) != empty or (
        stage.scanners is not None
        and [report.report_digest for report in stage.scanners.reports] != [stage.redaction.input.digest]
    ):
        raise ValueError(
            "a runtime stage keeps the one report of the deployed resources it read, unless the pipeline said the "
            "scanner wrote no report: then it keeps no scanner report and its reading is the empty list"
        )
    if (body.read_at is None) != empty:
        raise ValueError(
            "a runtime check names the time its report gives for its findings, unless its reading is empty, which "
            "names no time"
        )
    unsubjected = [
        event
        for event in car.events
        if event.subject.key is None and event.evaluation.status_reason == SUBJECT_UNRESOLVED[1]
    ]
    if unsubjected and not (empty and car.run.opened_by == "local"):
        raise ValueError(
            "only a runtime check of a run the tool opened whose reading is empty lists an evaluation not evaluated "
            "for want of a resolved subject without a subject"
        )
    check_stage_files(car, None)
    for problem in (
        runtime_events_problem(car.events, stage.coverage.truncated),
        runtime_resolutions_problem(len(body.resolutions), stage.coverage.truncated, scope.value, len(car.events)),
    ):
        if problem is not None:
            raise ValueError(problem)
    check_one_entry_per_provider(body.reading_covers, "the accounts and regions the reading covered")
    check_applied_identities(body.applied_identities)
    if empty:
        _check_empty_reading(car, body)
    _check_reading_time(car, body)
    check_resolutions(body.resolutions)
    check_resolution_copies(car.unit, body.resolutions, body.applied_identities)
    if car.run.opened_by == "local" and body.applied_identities:
        raise ValueError("a run the tool opened was served no applied identities document, so its record lists none")
    _check_kept_documents(car, body)
    check_runtime_drift_check(car, body)
    check_resolved_subjects(car.events, body.resolutions, resolves_nothing=car.run.opened_by == "local")
    problems = reading_covers_problems(body, [each.identity for each in body.resolutions])
    if problems:
        raise ValueError(problems)


def _no_problems(_car: CAR) -> list[tuple[str, str]]:
    return []


def _kept_report_problems(car: CAR, files: KeptFiles) -> list[tuple[str, str]]:
    """Every way the record's evaluations, time and resources do not follow from the report it kept."""
    return runtime_scanner_problems(car, _body(car), files)


def _scanner_reports_results(car: CAR, files: KeptFiles) -> Mapping[tuple[VerificationState, str], str | None]:
    """The results of the ``scanner_reports`` property: the record's word that it kept the report of the deployed
    resources the pipeline supplied and decided every check it evaluated from it, when the files give what it says,
    and the first way they do not otherwise."""
    problems = _kept_report_problems(car, files)
    if problems:
        return MappingProxyType({("failed", "kept_files_do_not_give_the_verdicts"): first_problem_detail(problems)})
    empty = car.stages[Stage.RUNTIME].redaction.input.digest == EMPTY_READING_DIGEST
    return MappingProxyType({EMPTY_READING_RESULT if empty else REPORT_OF_DEPLOYED_RESOURCES: None})


def _drift_check_results(car: CAR, files: KeptFiles) -> Mapping[tuple[VerificationState, str], str | None]:
    """The result of the ``check_after_deployment`` property: what the record's drift check, or its absence, gives."""
    return runtime_drift_check_results(car, _body(car), files)


def _recorded_scanner_runs(car: CAR) -> tuple[RecordedScannerRun, ...]:
    """The report the runtime stage keeps, which no reviewed run names: the pipeline ran the scanner."""
    scanners = car.stages[Stage.RUNTIME].scanners
    return tuple(
        RecordedScannerRun(
            details=report, where=f"stages.runtime.scanners.reports.{index}", run=None, run_field="input_kinds"
        )
        for index, report in enumerate(scanners.reports if scanners is not None else [])
    )


def _stated_scan_settings(_car: CAR, _stage: Stage) -> StatedScanSettings | None:
    return None


IAC_RUNTIME_CHECK = Activity(
    name=IAC_RUNTIME_CHECK_ACTIVITY,
    change_type=IAC_CHANGE_TYPE,
    run_type="runtime_check",
    stages=(Stage.RUNTIME,),
    project_may_leave_out=frozenset(),
    environment_policy_may_leave_out=frozenset(),
    stages_that_need_the_server=frozenset(),
    not_supported=lambda _car: frozenset(),
    required_documents=MappingProxyType({Stage.RUNTIME: ("record", "unresolved_resources")}),
    named_documents=named_scanner_documents,
    documents_a_stage_may_send=MappingProxyType({Stage.RUNTIME: RUNTIME_STAGE_DOCUMENTS}),
    # The check reads what is deployed and changes nothing, so no check ties its evaluations to what was carried out.
    carried_out_matches_checked=None,
    always_evaluated=MappingProxyType({}),
    expected_statuses=lambda _car: MappingProxyType({}),
    enforced_in_advisory_mode=frozenset(),
    checked_content=_checked_content,
    input_parts_of_the_record=lambda _car, _stage: MappingProxyType({}),
    check_record=_check_record,
    change_digest_problems=_no_problems,
    integrity_problems=_no_problems,
    reads_a_state_after_the_apply=False,
    scanner_tools=frozenset({"prowler"}),
    scanner_runs=MappingProxyType({}),
    recorded_scanner_runs=_recorded_scanner_runs,
    stages_that_keep_scanner_reports=frozenset({Stage.RUNTIME}),
    kept_scanner_report_problems=_kept_report_problems,
    scanner_reports_results=_scanner_reports_results,
    drift_check_results=_drift_check_results,
    stated_scan_settings=_stated_scan_settings,
    requirement_places=no_requirement_places,
    stage_decided_at=event_decided_at_its_own_stage,
    vulnerability_database_settings="reads_no_scan",
    stages_whose_checks_scanner_results_decide=frozenset({Stage.RUNTIME}),
    stages_whose_reports_only_the_pipeline_runs=frozenset({Stage.RUNTIME}),
    stages_that_apply_project_exceptions=frozenset(),
    stage_that_applies_served_exceptions=None,
    served_exception_coverage=None,
    project_exception_results=no_project_exception_results,
    served_exception_scope_kind=None,
    server_reference_times=MappingProxyType({Stage.RUNTIME: "token_issued_at"}),
    upload_tokens_name_a_unit=True,
)
