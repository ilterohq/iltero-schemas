"""The ``iac_runtime_check`` activity, the second of the ``iac_change`` change type: a run that reads what is deployed
in one environment and changes nothing.

A record of it has one stage, ``runtime``, which counts the resources its reading of the environment names
(``counted_from: runtime_reading``) and evaluates the checks that are about deployed resources. The run applies
nothing, so its record has no plan, no change digest, no approval, no deployment and no check after one, and it counts
for no deployment of the environment. It names the environment it read, and the content its evaluations checked is that
reading (``CheckedDeployedResources``). Its checks give no result that an exception covers.

A runtime stage keeps its evaluations in numbered files beside the record, which its body lists with a row for each
check the stage evaluated (``models.iac.runtime_check_rows``); the record lists no event and its stage names no events
file. A runtime stage is never cut short: its ``truncated`` marker says it was not.

The reading covers a whole environment, so the record keeps only what resolves to its own unit: for each resource of the
reading that is the identifier a tracked change bound to a resource of the unit, a resolution kept in numbered files
beside the record (``models.iac.runtime_resolution_files``), and the applied identities documents it was resolved
against, by the digests the run statement signs (``AppliedIdentities``). What resolves to no unit is in one document for
the run (``UnresolvedResources``), which every record of the run keeps. The record names the accounts and regions the
reading covered, and when it was made.

The reading is the one report of the deployed resources the pipeline supplied, as the stage kept it. The checks the
runtime stage evaluates are decided from that report (``models.iac.runtime_scanner_problems``), and the record keeps no
more of it than the contract keeps.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import TYPE_CHECKING, Annotated, Final, Literal

from pydantic import Field

from iltero_schemas.categories.common.shipped import ResourceCategoriesDigest
from iltero_schemas.change_types.common.activity import (
    Activity,
    event_decided_at_its_own_stage,
    no_project_exception_results,
    no_requirement_places,
    scanner_pins_of_the_stages_scanners,
)
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.change_type import IAC_CHANGE_TYPE, IAC_RUNTIME_CHECK_ACTIVITY
from iltero_schemas.models.common.checked_content import CheckedDeployedResources, checked_deployed_resources
from iltero_schemas.models.common.cloud_accounts import MAX_CLOUD_PROVIDERS, AccountsRead, check_one_entry_per_provider
from iltero_schemas.models.common.coverage_parts import Truncated
from iltero_schemas.models.common.fields import (
    NANOSECONDS_PER_SECOND,
    RUNNER_CLOCK_ALLOWANCE_SECONDS,
    Digest,
    Timestamp,
    nanoseconds_between,
)
from iltero_schemas.models.common.scanner_run_details import RecordedScannerRun
from iltero_schemas.models.common.verification_states import first_problem_detail
from iltero_schemas.models.iac.applied_identities import (
    AppliedIdentitiesList,
    applied_identities_size_problem,
    check_applied_identities,
)
from iltero_schemas.models.iac.drift_check import RuntimeDriftCheck
from iltero_schemas.models.iac.runtime_check_rows import RuntimeCheckEvaluations
from iltero_schemas.models.iac.runtime_drift_check import check_runtime_drift_check, runtime_drift_check_results
from iltero_schemas.models.iac.runtime_evaluation_files import check_evaluation_subject
from iltero_schemas.models.iac.runtime_listed_evaluations import listed_problems
from iltero_schemas.models.iac.runtime_resolution_files import RuntimeCheckResolutions
from iltero_schemas.models.iac.runtime_scanner_problems import runtime_scanner_problems
from iltero_schemas.models.iac.runtime_unit_document import unit_document_problem
from iltero_schemas.models.iac.stage_files import check_stage_files, named_scanner_documents
from iltero_schemas.models.iac.unresolved_resources import EMPTY_READING_DIGEST

if TYPE_CHECKING:
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.document_names import DocumentName
    from iltero_schemas.models.common.kept_files import KeptFiles
    from iltero_schemas.models.common.stated_scan_settings import StatedScanSettings
    from iltero_schemas.models.common.verification_states import VerificationState

__all__ = [
    "EMPTY_READING_RESULT",
    "IAC_RUNTIME_CHECK",
    "IacRuntimeCheck",
    "REPORT_OF_DEPLOYED_RESOURCES",
    "RUNTIME_STAGE_DOCUMENTS",
    "resolutions_of_the_unit_problem",
    "runtime_cut_short_problem",
    "runtime_resolutions_problem",
]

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
    run was served, as the run statement signs it, which the record keeps in its evidence register. ``resolutions``
    counts the resources of the reading that resolve to the record's unit and lists the files that hold them, sorted by
    identity, and ``unresolved_resources_digest`` names the run's document of the resources that resolve to no unit,
    also kept in the register. A local run was served no applied identities document, so it lists none and
    every resource it read is unresolved. ``drift_check`` is the pipeline's claim of what two refresh-only readings of
    the unit's deployed resources found, compared with the unit's current state, or null when the pipeline supplied none
    (never "no drift").
    """

    activity: Literal["iac_runtime_check"]
    """Always ``iac_runtime_check``, which tells this body apart from the bodies of the other activities."""
    read_at: Timestamp | None
    """The time the kept scanner report gives for its findings; null exactly when the reading is empty because the
    scanner wrote no report."""
    reading_covers: Annotated[list[AccountsRead], Field(max_length=MAX_CLOUD_PROVIDERS)]
    """The accounts and regions that the findings of the mapped checks name, not what the scanner was asked to read; one
    entry for each cloud provider, sorted."""
    applied_identities: AppliedIdentitiesList
    """The entry of each applied identities document the run was served, as the run statement signs it; empty in a local
    run."""
    resource_categories_digest: ResourceCategoriesDigest
    """The digest of the resource categories of the contract release the reading was resolved with. They decide whether
    a resource that no applied identities document binds could be one whose identifier was not read, and which
    identifiers of the reading a check that selects by the tool's own resource type is about."""
    resolutions: RuntimeCheckResolutions
    """The count of the reading's resources that resolve to the record's unit, with the files that hold them, sorted
    by identity."""
    unresolved_resources_digest: Digest
    """The digest of the run's document that lists the resources of the reading that resolve to no unit, which every
    record of the run keeps."""
    drift_check: RuntimeDriftCheck | None
    """The pipeline's claim of what two refresh-only readings of the unit's deployed resources found, compared with
    the unit's current state; null when the pipeline supplied none, which never means no drift."""
    evaluations: RuntimeCheckEvaluations
    """What the record says of the runtime check's evaluations, which are kept in numbered files beside it: who ran
    them, a row for each check, how many there are, the files, and those that failed or could not be decided."""


def _body(car: CAR) -> IacRuntimeCheck:
    if not isinstance(car.change, IacRuntimeCheck):
        raise TypeError("only a runtime check's record has a runtime check's body")
    return car.change


def _checked_content(car: CAR) -> CheckedDeployedResources:
    """The reading the runtime stage counted its resources from, and the applied identities documents it was resolved
    against, by digest."""
    served = sorted(entry.digest for entry in _body(car).applied_identities)
    return checked_deployed_resources(car.stages[Stage.RUNTIME].redaction.input.digest, served)


def runtime_cut_short_problem(cut_short: Truncated) -> str | None:
    """Why what a runtime stage says of being cut short does not hold, or None.

    A runtime stage is never cut short: its evaluations and its resolutions are in the files its body lists, so it names
    neither a limit nor a reason."""
    if cut_short.value or cut_short.limit is not None or cut_short.reason is not None:
        return "a runtime stage is never cut short"
    return None


def runtime_resolutions_problem(listed: int, counted: int) -> str | None:
    """Why the number of resolutions a record lists (``listed``) and the resources its stage counted in scope
    (``counted``) do not hold together, or None: a stage lists the resources that resolve to its unit as its subjects in
    scope, and counts the same number."""
    if counted != listed:
        return "a runtime stage counts the resources that resolve to its unit as its subjects in scope, and lists each"
    return None


def resolutions_of_the_unit_problem(car: CAR, body: IacRuntimeCheck) -> str | None:
    """Why the record lists resolutions although none can be: a run the tool opened was served no applied identities
    document, so its record lists none, and a unit that was served none has no resource a reading resolved to it."""
    if not body.resolutions.count:
        return None
    if car.run.opened_by == "local":
        return "a run the tool opened was served no applied identities document, so its record lists no resolution"
    if all(entry.unit != car.unit for entry in body.applied_identities):
        return "a runtime check lists resolutions only when its unit was served an applied identities document"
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
    (what the unit's applied identities document says of them is checked by ``unit_document_problem``), and its one
    register entry was written by the Iltero CLI: it names no file the pipeline gave and the scanner the stage reads."""
    if (
        body.resolutions.count
        or body.reading_covers
        or any(outcome.about_a_resource for row in body.evaluations.checks for outcome in row.outcomes)
    ):
        raise ValueError(
            "a runtime check whose reading is empty lists no resolution, covers no account or region, and lists each "
            "of its evaluations without a subject"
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
    """The applied identities documents and the unresolved resources document are entries of the evidence register, and
    the sizes the register gives the applied identities documents are no more than ``MAX_APPLIED_IDENTITIES_BYTES``
    together. A reader refuses a document whose length is not the size its entry gives, so the sizes are the lengths."""
    kept = {ref.digest for ref in car.evidence_refs}
    named = [entry.digest for entry in body.applied_identities] + [body.unresolved_resources_digest]
    if not set(named) <= kept:
        raise ValueError(
            "the applied identities documents a runtime check was resolved against and its unresolved resources "
            "document are entries of the evidence register"
        )
    applied = {entry.digest for entry in body.applied_identities}
    problem = applied_identities_size_problem([ref.size_bytes for ref in car.evidence_refs if ref.digest in applied])
    if problem is not None:
        raise ValueError(problem)


def _check_record(car: CAR) -> None:
    """The runtime stage counts the resources of the reading its redaction report is of, is never cut short, lists its
    evaluations as ``runtime_events_problem`` says and its resolutions as ``runtime_resolutions_problem`` does, and
    keeps what it was resolved against. What the resolution files and the evaluation files say of each resource is
    checked by a reader that is given them (``models.iac.runtime_resolution_reading``). It keeps the one report of the
    reading, or none exactly when the reading is empty (the empty list), and names a time exactly when it keeps one. An
    empty reading is checked further (``_check_empty_reading``), and the time last (``_check_reading_time``)."""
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
    check_stage_files(car, None)
    for problem in (
        runtime_cut_short_problem(stage.coverage.truncated),
        runtime_resolutions_problem(body.resolutions.count, scope.value),
        resolutions_of_the_unit_problem(car, body),
    ):
        if problem is not None:
            raise ValueError(problem)
    check_one_entry_per_provider(body.reading_covers, "the accounts and regions the reading covered")
    check_applied_identities(body.applied_identities)
    if empty:
        _check_empty_reading(car, body)
    _check_reading_time(car, body)
    if car.run.opened_by == "local" and body.applied_identities:
        raise ValueError("a run the tool opened was served no applied identities document, so its record lists none")
    _check_kept_documents(car, body)
    problem = unit_document_problem(car, body)
    if problem is not None:
        raise ValueError(problem)
    # A row's scanner is never the policy engine (its type has no such value) and is one the stage's report is of
    # (the kept scanner results), so a row needs no rule of its own for it.
    if stage.execution.evaluator is not None:
        raise ValueError("the runtime stage ran no policy engine, so it names no evaluator")
    listed = body.evaluations.failed_or_undecided
    for each in listed:
        check_evaluation_subject(each, car.unit)
    refused = listed_problems(listed, body.evaluations.checks)
    if refused:
        raise ValueError(refused[0])
    check_runtime_drift_check(car, body)


def _no_problems(_car: CAR) -> list[tuple[str, str]]:
    return []


def _kept_report_problems(car: CAR, files: KeptFiles) -> list[tuple[str, str]]:
    """Every way the record's evaluations, time and resources do not follow from the report it kept."""
    return runtime_scanner_problems(car, _body(car), files)


def _scanner_reports_results(
    car: CAR, problems: list[tuple[str, str]]
) -> Mapping[tuple[VerificationState, str], str | None]:
    """The results of the ``scanner_reports`` property: the record's word that it kept the report of the deployed
    resources the pipeline supplied and decided every check it evaluated from it, when the files give what it says
    (``problems`` is none), and the first way they do not otherwise."""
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
    scanner_pins_by_stage=scanner_pins_of_the_stages_scanners,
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
    inputs_the_pipeline_vouches_for=None,
    upload_tokens_name_a_unit=True,
)
