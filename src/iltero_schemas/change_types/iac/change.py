"""The ``iac_change`` activity: a change to infrastructure made with an infrastructure-as-code (IaC) tool.

A record of it starts at the plan the tool wrote. Its checked content is that
plan, so every evaluation of the record names it, and the deployment, once
applied, is held to it: the apply ran the evaluated plan or a re-plan the
record names, with the same tool, and the identities and the drift check are
read from what that apply left in the state.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import TYPE_CHECKING, Literal

from pydantic import model_validator

from iltero_schemas.assertions.paths import APPLIED_PLAN_MATCHES_ID, NO_DRIFT_ID
from iltero_schemas.canonical import change_digest
from iltero_schemas.canonical.iac.plan import check_plan_digest_version
from iltero_schemas.categories.common.shipped import ResourceCategoriesDigest, categories_of_digest
from iltero_schemas.change_types.common.activity import (
    Activity,
    no_requirement_places,
    scanner_pins_of_the_stages_scanners,
)
from iltero_schemas.change_types.common.bindings import bound_to_change_digest_problems
from iltero_schemas.change_types.iac.apply_job import (
    PRE_DEPLOY_BUILT_INS,
    apply_job_change_digest_problems,
    apply_job_expected_statuses,
    check_apply_job,
    rendered_plan_reason_problems,
)
from iltero_schemas.change_types.iac.deployment_checks import check_deployment, check_deposed, check_drift_check
from iltero_schemas.change_types.iac.replan import check_replan, replan_change_digest_problems, replan_reason_problems
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.change_type import IAC_CHANGE_ACTIVITY, IAC_CHANGE_TYPE
from iltero_schemas.models.common.checked_content import CheckedPlan, checked_plan
from iltero_schemas.models.common.coverage import state_not_read_reason_problem
from iltero_schemas.models.common.coverage_gaps import PlanFlagGap, StateNotReadGap
from iltero_schemas.models.common.evidence_status import STATE_REASON
from iltero_schemas.models.common.fields import (
    ArtifactDigestSource,
    Digest,
    FileName,
    Identifier,
    PlanDigest,
    check_artifact_digest,
    check_artifact_file_name,
    parse_timestamp,
)
from iltero_schemas.models.common.scanner_run_details import RecordedScannerRun
from iltero_schemas.models.common.stated_scan_settings import StatedScanSettings
from iltero_schemas.models.common.unknown_markers import NotReported
from iltero_schemas.models.iac.deployment import Deployment, check_superseded, check_tool
from iltero_schemas.models.iac.drift_check import (
    TOOLS_WITH_DRIFT_READER,
    DriftCheck,
)
from iltero_schemas.models.iac.exception_evidence import resource_failures_covered
from iltero_schemas.models.iac.exception_results import iac_project_exception_results
from iltero_schemas.models.iac.given_file_digests import check_change_given_file_digest_form
from iltero_schemas.models.iac.plan_coverage import check_provider_source_gaps
from iltero_schemas.models.iac.plan_digests import check_plan_digest_form
from iltero_schemas.models.iac.post_verify_identities import check_post_verify_identities_entry
from iltero_schemas.models.iac.postponed_checks import settles_a_postponed_check
from iltero_schemas.models.iac.replan_check import Replan
from iltero_schemas.models.iac.resource_identities import IdentityRecord
from iltero_schemas.models.iac.scanner_check_mapping import TOOL_READS
from iltero_schemas.models.iac.scanner_reports_results import iac_scanner_reports_results
from iltero_schemas.models.iac.scanner_result_problems import scanner_evidence_problems
from iltero_schemas.models.iac.stage_files import SCANNER_STAGE_DOCUMENTS, check_stage_files, named_scanner_documents
from iltero_schemas.models.iac.state_digests import check_change_state_digest_form
from iltero_schemas.models.iac.tool_names import IacTool
from iltero_schemas.models.iac.tools.variants import check_identity_against_apply
from iltero_schemas.scanners import SCANNER_PIN_DIGEST
from iltero_schemas.scanners.iac.runs import IAC_SCANNER_RUNS

if TYPE_CHECKING:
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.event import AssuranceEvent

__all__ = ["IAC_CHANGE", "IacChange", "PlanRecord", "not_supported_by"]


class PlanRecord(StrictModel):
    """The plan the stage evaluated, by its digests and by what the infrastructure as code (IaC) tool said about
    it."""

    digest: PlanDigest
    """The plan's digest under its tool's rule, which leaves out how the plan was rendered: in a tracked run, a
    hash-based message authentication code (HMAC-SHA256) made with the run's digest key; in a local run, the SHA-256
    digest of the redacted plan."""
    digest_version: Identifier
    """The version of the tool's rule that made the plan digest: a version of the rule made with the run's digest key
    for a digest made that way, of the rule over the redacted plan for any other."""
    artifact_digest: Digest | None
    """The digest of the saved plan file as the pipeline gave it; null when no saved plan file was provided."""
    artifact_digest_source: ArtifactDigestSource
    """Where the saved plan file's digest comes from: ``saved_plan``, a saved plan file was given; ``not_provided``,
    none was."""
    artifact_file_name: FileName | None
    """The saved plan file's name without its directories, never a path; null when no saved plan file was given."""
    context_digest: Digest
    """The digest of what the plan stage observed of the plan, after redaction, which the stage counted its resources
    from."""
    tool: IacTool
    """The infrastructure as code (IaC) tool that wrote the plan, which is the tool the whole record is about."""
    format_version: Identifier
    """The version of the plan file format, as the plan names it."""
    tool_version: Identifier | NotReported
    """The version of the tool that wrote the plan, or the not-reported marker when the plan does not say."""
    complete: bool | NotReported
    """Whether the tool says the plan is complete, or the not-reported marker when the tool's plan format has no such
    flag."""
    applyable: bool | NotReported
    """Whether the tool says the plan can be applied, or the not-reported marker when the plan does not say."""
    resource_categories_digest: ResourceCategoriesDigest
    """The digest of the resource categories of the contract release the evaluation inputs were written with: the
    categories a check may name, the category of each resource type, and the types reviewed as being in no category."""

    @model_validator(mode="after")
    def _a_saved_plan_names_its_digest_and_file(self) -> PlanRecord:
        check_artifact_digest(self.artifact_digest, self.artifact_digest_source)
        check_artifact_file_name(self.artifact_file_name, self.artifact_digest_source)
        return self

    @model_validator(mode="after")
    def _digest_version_is_the_tools(self) -> PlanRecord:
        check_plan_digest_version(self.tool, self.digest_version, self.digest)
        return self


class IacChange(StrictModel):
    """The plan of one unit and, once applied, its deployment, the identities it left and the drift check after it."""

    activity: Literal["iac_change"]
    """Always ``iac_change``, which tells this body apart from the bodies of the other activities."""
    digest: Digest
    """The change digest: the digest of the change type, the unit, the environment and the plan, which an approval binds
    to."""
    plan: PlanRecord
    """The plan the plan stage evaluated, by its digests and what the infrastructure as code (IaC) tool said about
    it."""
    deployment: Deployment | None
    """What the pipeline reports it applied, held to the evaluated plan; set exactly when the post-deploy stage has
    reported, null before."""
    identity: IdentityRecord | None
    """The identities of the resources the apply left, read from the state file after the apply; set exactly when the
    post-deploy stage has reported and the state after the apply was read, null otherwise."""
    drift_check: DriftCheck | None
    """What reading the deployed resources back after the deployment found; set exactly when the post-verify stage has
    reported, null before."""
    replan_check: Replan | None
    """The re-plan check the apply job made, a comparison of a new plan with the evaluated one or the ``not_compared``
    marker; set once the pre-deploy stage has reported in a run that applies in a later job than it plans, null when the
    run plans and applies in one job."""

    @model_validator(mode="after")
    def _deployed_from_the_plan(self) -> IacChange:
        check_superseded(self.plan.digest, self.deployment)
        check_tool(self.plan.tool, self.deployment)
        self._check_identity()
        return self

    def _check_identity(self) -> None:
        """The identities are the deployment's: read after it, from its plan, naming exactly what left the state.

        A deployment whose state after the apply was not read has none, though the post-deploy stage must still keep
        them.
        """
        if self.deployment is not None and not self.deployment.apply.state_read:
            if self.identity is not None:
                raise ValueError("a record names no identities when the state after the apply was not read")
            return
        if (self.identity is None) != (self.deployment is None):
            raise ValueError("a record names its identities exactly when its post-deploy stage has reported")
        if self.identity is None or self.deployment is None:
            return
        if self.identity.sources.read_from != "state_file":
            raise ValueError("the identities of a record are read from the state file the deployment left")
        plan = self.identity.sources.plan
        if plan is None or (plan.digest, plan.digest_version) != (
            self.deployment.plan.digest,
            self.deployment.plan.digest_version,
        ):
            raise ValueError("the identities are read from the applied plan the deployment names")
        if self.identity.sources.state != self.deployment.apply.state:
            raise ValueError("the identities are read from the state the deployment was held to")
        left = {change.address: change.removal for change in self.deployment.apply.changes if change.left_the_state}
        if self.identity.left_the_state() != left:
            raise ValueError("what the identities list as removed is exactly what left the state, and how")
        check_identity_against_apply(self.identity.tool_data, self.deployment.apply.tool_data)


def _body(car: CAR) -> IacChange:
    """The record's change, which this activity's rules are only ever called on."""
    if not isinstance(car.change, IacChange):
        raise TypeError(f"an iac_change rule was called on a record of {car.change.activity}")
    return car.change


def _not_supported(car: CAR) -> frozenset[Stage]:
    """The stages the record's IaC tool cannot run."""
    return not_supported_by(_body(car).plan.tool)


def not_supported_by(tool: IacTool) -> frozenset[Stage]:
    """The stages ``tool`` cannot run: the post-verify stage, for a tool whose drift no pipeline can read back."""
    return frozenset() if tool in TOOLS_WITH_DRIFT_READER else frozenset({Stage.POST_VERIFY})


def _checked_content(car: CAR) -> CheckedPlan:
    plan = _body(car).plan
    return checked_plan(plan.digest, plan.digest_version, plan.tool)


def _check_plan(car: CAR) -> None:
    """The plan stage counts the plan's resources, and was observed before the apply it gates started."""
    change = _body(car)
    plan_stage = car.stages[Stage.PLAN]
    if plan_stage.coverage.subjects_in_scope.source_digest != change.plan.context_digest:
        raise ValueError("the plan stage counts the resources of the plan the record names")
    if plan_stage.redaction.input.digest != change.plan.context_digest:
        raise ValueError("the plan stage's redaction report is of the plan the record names")
    timing = change.deployment.apply.timing if change.deployment is not None else None
    if timing is not None and parse_timestamp(plan_stage.observed_at) > parse_timestamp(timing.started_at):
        raise ValueError("the plan stage was observed no later than the apply started, by the clocks that wrote them")
    for stage, record in car.stages.items():
        if stage is not Stage.PLAN and any(isinstance(gap, PlanFlagGap) for gap in record.coverage.gaps):
            raise ValueError(f"the {stage.value} stage lists a plan-flag gap, which only the plan stage lists")
        if stage is not Stage.POST_DEPLOY and any(isinstance(gap, StateNotReadGap) for gap in record.coverage.gaps):
            raise ValueError(
                f"the {stage.value} stage lists the state not read, which only the post-deploy stage lists"
            )


def _recorded_scanner_runs(car: CAR) -> tuple[RecordedScannerRun, ...]:
    """Each scanner report a stage of ``car`` keeps, with the input kind it read (none for a report of the pipeline's
    that names several or none), unless the stage's scanners ran under another scanner pin than the one this package
    ships (``SCANNER_PIN_DIGEST``): the shipped pin is not the one those ran under, so their reports are not compared
    with it, and the ``scanner_reports`` result says so. A tracked run's pin is held by its run statement; a local run's
    pin is the record's own claim."""
    return tuple(
        RecordedScannerRun(
            details=report,
            where=f"stages.{stage.value}.scanners.reports.{index}",
            run=report.input_kinds[0] if len(report.input_kinds) == 1 else None,
            run_field="input_kinds",
        )
        for stage, record in car.stages.items()
        if record.scanners is not None and record.scanners.scanner_pin_digest in (None, SCANNER_PIN_DIGEST)
        for index, report in enumerate(record.scanners.reports)
    )


def _input_parts_of_the_record(car: CAR, stage: Stage) -> Mapping[str, object]:
    """A pre-deploy input carries the record's re-plan check."""
    if stage is Stage.PRE_DEPLOY:
        return MappingProxyType({"replan_check": _body(car).replan_check})
    return MappingProxyType({})


def _check_record(car: CAR) -> None:
    check_plan_digest_form(car, _body(car))
    check_stage_files(car, _body(car).plan.tool)
    plan = _body(car).plan
    check_provider_source_gaps(car, categories_of_digest(plan.resource_categories_digest), plan.tool)
    _check_plan(car)
    check_deployment(car, _body(car))
    check_deposed(car, _body(car))
    check_drift_check(car, _body(car))
    check_apply_job(car, _body(car))
    check_replan(car, _body(car))
    identity = _body(car).identity
    if identity is not None:
        identity.check_unit(car.unit)
    check_change_given_file_digest_form(car, _body(car))
    check_change_state_digest_form(car, _body(car))
    check_post_verify_identities_entry(car)


def _change_digest_problems(car: CAR) -> list[tuple[str, str]]:
    """The change digest is the digest of the unit's plan in the record's environment, and the drift check, the
    pre-deploy stage, the apply job's details and every approval of a change name it."""
    change = _body(car)
    problems: list[tuple[str, str]] = []
    checked = _checked_content(car).model_dump(mode="json")
    if change.digest != change_digest(IAC_CHANGE_TYPE, car.unit, car.subject.environment_name, checked):
        problems.append(("change.digest", "is not the digest of the change type, unit, environment and plan"))
    if change.drift_check is not None and change.drift_check.change_digest != change.digest:
        problems.append(("change.drift_check.change_digest", "is not change.digest"))
    return (
        problems
        + bound_to_change_digest_problems(car, change.digest)
        + apply_job_change_digest_problems(car, change.digest)
        + replan_change_digest_problems(change)
    )


def _expected_statuses(car: CAR) -> dict[str, str]:
    """The status each built-in check must have, recomputed from what the record holds: what the apply job's details
    give, whether the applied plan is the evaluated one, and whether the drift check after the apply counts
    no resource changed or deleted."""
    change = _body(car)
    expected: dict[str, str] = apply_job_expected_statuses(car, change)
    if change.deployment is not None:
        applied, evaluated = change.deployment.plan, change.plan
        same = (applied.digest, applied.artifact_digest, applied.artifact_digest_source) == (
            evaluated.digest,
            evaluated.artifact_digest,
            evaluated.artifact_digest_source,
        )
        expected[APPLIED_PLAN_MATCHES_ID] = "pass" if same else "fail"
    if change.drift_check is not None:
        expected[NO_DRIFT_ID] = "pass" if change.drift_check.differences_count == 0 else "fail"
    return expected


def _integrity_problems(car: CAR) -> list[tuple[str, str]]:
    """The record's own plan and deployment give its gaps: the plan stage lists the gaps the plan's flags call for,
    and the post-deploy stage the gap of a state not read; the rendered-plan check names a rendered plan not sent
    exactly when the apply job's details do, and the re-plan check names a re-plan not compared exactly when the record
    does. Its built-in checks' statuses are ``expected_statuses``."""
    return (
        _plan_flag_problems(car)
        + _state_problems(car)
        + rendered_plan_reason_problems(car)
        + replan_reason_problems(car, _body(car))
    )


def _plan_flag_problems(car: CAR) -> list[tuple[str, str]]:
    """The plan stage lists one plan-flag gap for each plan flag that is not true, with the plan's value."""
    plan = _body(car).plan
    required = [
        (kind, value)
        for kind, value in (("plan_incomplete", plan.complete), ("plan_not_applyable", plan.applyable))
        if value is not True
    ]
    gaps = car.stages[Stage.PLAN].coverage.gaps
    if [(gap.kind, gap.value) for gap in gaps if isinstance(gap, PlanFlagGap)] != required:
        where, what = "stages.plan.coverage.gaps", "does not match change.plan.complete and change.plan.applyable"
        return [(where, f"{what}: one gap for each that is not true, with its value")]
    return []


def _state_problems(car: CAR) -> list[tuple[str, str]]:
    """The post-deploy stage lists the state not read exactly when the deployment's state was not read, and only an
    evaluation of that stage is unknown for it."""
    deployment = _body(car).deployment
    not_read = deployment is not None and not deployment.apply.state_read
    problems: list[tuple[str, str]] = []
    stage = car.stages.get(Stage.POST_DEPLOY)
    if stage is not None and any(isinstance(gap, StateNotReadGap) for gap in stage.coverage.gaps) != not_read:
        where, what = "stages.post_deploy.coverage.gaps", "does not match change.deployment.apply.state"
        problems.append((where, f"{what}: one state-not-read gap exactly when the state after the apply was not read"))
    for index, event in enumerate(car.listed_events):
        reason = event.evaluation.status_reason
        if reason == STATE_REASON and (not not_read or event.evaluation.stage is not Stage.POST_DEPLOY):
            problems.append(state_not_read_reason_problem(index))
    return problems


def _stage_decided_at(event: AssuranceEvent) -> Stage:
    """The plan stage for an event that settles a check the plan stage postponed, whose check was decided there; any
    other event is decided at its own stage."""
    return Stage.PLAN if settles_a_postponed_check(event) else event.evaluation.stage


def _stated_scan_settings(car: CAR, stage: Stage) -> StatedScanSettings | None:
    """The groups of scanners the plan stage requires, which keeps the scanner reports; none for a plan stage that names
    no scanners, and the scanner pin the record names its scanners ran under (null when the Iltero CLI ran none of
    them). A reader says when it is not the one it ships (the ``scanner_reports`` result) and compares the run statement
    with the pin the server held the run to. No other stage says what it was held to for its scanners."""
    if stage is not Stage.PLAN:
        return None
    scanners = car.stages[stage].scanners
    return StatedScanSettings(
        tuple(scanners.scanner_requirements) if scanners is not None else (),
        None,
        scanners.scanner_pin_digest if scanners is not None else None,
    )


IAC_CHANGE = Activity(
    name=IAC_CHANGE_ACTIVITY,
    change_type=IAC_CHANGE_TYPE,
    run_type="change",
    stages=(Stage.PLAN, Stage.PRE_DEPLOY, Stage.POST_DEPLOY, Stage.POST_VERIFY),
    # A project may leave out only the post-verify stage: whether the change is approved before its apply is the
    # environment's policy, which the server holds, never the project's own file.
    project_may_leave_out=frozenset({Stage.POST_VERIFY}),
    environment_policy_may_leave_out=frozenset({Stage.PRE_DEPLOY, Stage.POST_VERIFY}),
    # The approvals and the commit review the pre-deploy stage reads come only from the server.
    stages_that_need_the_server=frozenset({Stage.PRE_DEPLOY}),
    not_supported=_not_supported,
    required_documents=MappingProxyType(
        {
            Stage.PLAN: ("record",),
            Stage.PRE_DEPLOY: ("record",),
            Stage.POST_DEPLOY: ("record", "resource_identities"),
            Stage.POST_VERIFY: ("record",),
        }
    ),
    named_documents=named_scanner_documents,
    documents_a_stage_may_send=MappingProxyType({Stage.PLAN: frozenset(SCANNER_STAGE_DOCUMENTS)}),
    carried_out_matches_checked=(APPLIED_PLAN_MATCHES_ID, Stage.POST_DEPLOY),
    always_evaluated=MappingProxyType(
        {
            Stage.PRE_DEPLOY: PRE_DEPLOY_BUILT_INS,
            Stage.POST_DEPLOY: frozenset({APPLIED_PLAN_MATCHES_ID}),
            Stage.POST_VERIFY: frozenset({NO_DRIFT_ID}),
        }
    ),
    expected_statuses=_expected_statuses,
    # Whether the plan waited too long, the apply job was approved in order, it holds and renders the evaluated plan,
    # and its re-plan acts on the same resources alike.
    enforced_in_advisory_mode=PRE_DEPLOY_BUILT_INS,
    checked_content=_checked_content,
    input_parts_of_the_record=_input_parts_of_the_record,
    check_record=_check_record,
    change_digest_problems=_change_digest_problems,
    integrity_problems=_integrity_problems,
    reads_a_state_after_the_apply=True,
    scanner_tools=frozenset(tool for tool, kinds in TOOL_READS.items() if "plan" in kinds),
    scanner_runs=IAC_SCANNER_RUNS,
    recorded_scanner_runs=_recorded_scanner_runs,
    scanner_pins_by_stage=scanner_pins_of_the_stages_scanners,
    stages_that_keep_scanner_reports=frozenset({Stage.PLAN}),
    kept_scanner_report_problems=scanner_evidence_problems,
    scanner_reports_results=iac_scanner_reports_results,
    drift_check_results=None,
    stated_scan_settings=_stated_scan_settings,
    requirement_places=no_requirement_places,
    stage_decided_at=_stage_decided_at,
    vulnerability_database_settings="reads_no_scan",
    stages_whose_checks_scanner_results_decide=frozenset({Stage.PLAN}),
    stages_whose_reports_only_the_pipeline_runs=frozenset(),
    stages_that_apply_project_exceptions=frozenset({Stage.PLAN}),
    stage_that_applies_served_exceptions=Stage.PLAN,
    served_exception_coverage=resource_failures_covered,
    project_exception_results=iac_project_exception_results,
    served_exception_scope_kind="resources",
    # The plan stage takes the time the server issued its token; the pre-deploy stage the time it issued its reply.
    server_reference_times=MappingProxyType({Stage.PLAN: "token_issued_at", Stage.PRE_DEPLOY: "reply_issued_at"}),
    inputs_the_pipeline_vouches_for=None,
    upload_tokens_name_a_unit=True,
)
