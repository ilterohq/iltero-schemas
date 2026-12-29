"""What a change type declares: its activities, and for each the stages a record of it passes through and its rules.

A **change type** is the kind of thing a change changes, such as infrastructure
made with an infrastructure-as-code (IaC) tool. It is made of one or more
**activities**, each one kind of work a single record describes. A record's
``change`` is the body of its activity, told apart by ``change.activity``, and
the activity's declaration says which stages such a record passes through,
which of them may be left out and by whom, which documents each must keep,
and the rules that compare the body with the record's stages and events.

Every declaration is data a reader can read without calling a rule, except the
rules themselves.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING, Final, Literal

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.change_type import ActivityName, ChangeTypeName
from iltero_schemas.models.common.checked_content import CheckedContent
from iltero_schemas.models.common.document_names import DocumentName
from iltero_schemas.models.common.project_exception_results import ProjectExceptionResults
from iltero_schemas.models.common.scanners import ScannerTool

if TYPE_CHECKING:
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.event import AssuranceEvent
    from iltero_schemas.models.common.exception_terms import ScopeKind
    from iltero_schemas.models.common.kept_files import KeptFiles
    from iltero_schemas.models.common.scanner_run_details import RecordedScannerRun
    from iltero_schemas.models.common.scanners import RequirementPlace
    from iltero_schemas.models.common.served_exceptions import ExceptedFailure, ServedException
    from iltero_schemas.models.common.stated_scan_settings import StatedScanSettings
    from iltero_schemas.models.common.verification_states import VerificationState
    from iltero_schemas.scanners.common.runs import ScannerRun

__all__ = [
    "Activity",
    "ChangeType",
    "RUN_TYPES_IN_AN_ENVIRONMENT",
    "RunType",
    "ServerReferenceTime",
    "VulnerabilityDatabaseSettings",
    "event_decided_at_its_own_stage",
    "no_project_exception_results",
    "no_requirement_places",
    "scanner_pins_of_the_stages_scanners",
]

# The type of the run that records an activity: ``change``, a run that changes a project's unit in an environment;
# ``build``, a run that builds an artifact, in no environment; ``scan``, a run that scans an artifact another party
# built, in no environment; ``runtime_check``, a run that reads what is deployed in one environment and changes
# nothing.
RunType = Literal["change", "build", "scan", "runtime_check"]
# The run types whose run is opened for one environment, which its run statement and its record name: a run that changes
# one, and a run that reads one.
RUN_TYPES_IN_AN_ENVIRONMENT: Final[frozenset[RunType]] = frozenset({"change", "runtime_check"})
# The time a run statement signs for a stage that a server reference time is bound to: when the server issued the
# stage's token, or when it issued the reply it served the stage.
ServerReferenceTime = Literal["token_issued_at", "reply_issued_at"]
# What a run statement's settings name of the vulnerability databases a run's scans are measured against
# (``RunSettings``): the databases the server served the run, with the age limit they are measured with and the scanner
# pin, for a run that downloads them; the age limit alone, for a run that reads scans whose databases another run's
# record names; neither, for a run that reads no vulnerability scan.
VulnerabilityDatabaseSettings = Literal["databases_and_age_limit", "age_limit_only", "reads_no_scan"]


def no_project_exception_results(_car: CAR, _files: KeptFiles) -> ProjectExceptionResults:
    """What the project's own exceptions files give of a record of an activity that applies none: nothing."""
    return ProjectExceptionResults([], MappingProxyType({}))


def no_requirement_places(_car: CAR) -> Sequence[RequirementPlace]:
    """The places beside its stages' scanners where a record of an activity states scanner requirements, for an activity
    that states none there: none."""
    return ()


def scanner_pins_of_the_stages_scanners(car: CAR) -> Mapping[Stage, str]:
    """The scanner pin each stage of ``car`` names in its scanners, by stage, for an activity whose stages name their
    scanner runs there; a stage whose scanners name none is left out."""
    return MappingProxyType(
        {
            stage: record.scanners.scanner_pin_digest
            for stage, record in car.stages.items()
            if record.scanners is not None and record.scanners.scanner_pin_digest is not None
        }
    )


def event_decided_at_its_own_stage(event: AssuranceEvent) -> Stage:
    """The stage an event of an activity is decided at, for an activity whose every event is decided where it was
    evaluated: its own stage."""
    return event.evaluation.stage


@dataclass(frozen=True)
class Activity:
    """One activity of a change type: the stages its records pass through, what they must keep, and its rules."""

    name: ActivityName
    change_type: ChangeTypeName
    run_type: RunType
    # The stages a record of this activity accounts for, in the order they run. The first is where it starts.
    stages: tuple[Stage, ...]
    # The stages a project's configuration may leave out of a record.
    project_may_leave_out: frozenset[Stage]
    # The stages the policy of the environment a server opened the run for may leave out of a record.
    environment_policy_may_leave_out: frozenset[Stage]
    # The stages that read what only the server that opened a run supplies: a run the tool opened leaves each of them
    # out of scope as needing the server (``needs_the_server``), and only those.
    stages_that_need_the_server: frozenset[Stage]
    # The stages a record may call not supported: those its tool or its target cannot run, such as the post-verify
    # stage of an IaC tool whose drift no pipeline reads back. Any other stage is expected, or left out by a project or
    # a policy.
    not_supported: Callable[[CAR], frozenset[Stage]]
    # The documents a run uploads to the server for each stage, which the server counts as required: the record, and
    # after the deployment the resource identities document, which lists the deployed resources by their cloud ids.
    required_documents: Mapping[Stage, tuple[DocumentName, ...]]
    # The documents a stage sends with its record beyond the required ones, by stage and document, each by the
    # ``ref_id`` of its entry in the record's evidence register: for a build, its raw index; for a change made with an
    # IaC tool, the files a stage of a run the server opened that reads scanner reports read them with
    # (``models.iac.stage_files``); none for a run the tool opened.
    named_documents: Callable[[CAR], Mapping[Stage, Mapping[DocumentName, tuple[str, ...]]]]
    # Every document a stage may send beyond its required documents, whatever the record: every document
    # ``named_documents`` may name at the stage, and what a run statement's ``documents_never_accepted`` may name beside
    # the required documents.
    documents_a_stage_may_send: Mapping[Stage, frozenset[DocumentName]]
    # The built-in assertion that ties the record's evaluations to its checked content, by its id, and the stage it is
    # evaluated at. No policy excludes it. None only for an activity that changes nothing: a scan
    # (``run_type`` ``scan``), such as a scan of an image another party built, or a runtime check
    # (``run_type`` ``runtime_check``). A reader shows the check as not applicable for it, never as passed.
    carried_out_matches_checked: tuple[str, Stage] | None
    # Every built-in assertion a record of this activity evaluates, by the stage it belongs to: once that stage has
    # reported, it evaluated each once, and found it applies unless its expected status is not_applicable.
    # ``carried_out_matches_checked`` is one of them, when it names one.
    always_evaluated: Mapping[Stage, frozenset[str]]
    # The status each built-in check of a record must have, by assertion id, worked out from what the record holds;
    # a check it names no status for is not held to one. Every reader works it out the same way.
    expected_statuses: Callable[[CAR], Mapping[str, str]]
    # The built-in checks the Iltero CLI stops on even when their stage runs in advisory mode: any result other than
    # pass or not_applicable. The record states the stage's mode; only the CI job's own result shows what ran.
    enforced_in_advisory_mode: frozenset[str]
    # The content the record's change checked, which every event of the record names.
    checked_content: Callable[[CAR], CheckedContent]
    # The parts an evaluation input of a stage carries as the record holds them, by the part's name: a kept input that
    # carries another value is not one of the record's (``models.common.kept_inputs``).
    input_parts_of_the_record: Callable[[CAR, Stage], Mapping[str, object]]
    # Raise ``ValueError`` unless the change's body holds together with the record's stages.
    check_record: Callable[[CAR], None]
    # The values of the body a reader can recompute that are bound to the change digest, and are not what they
    # recompute to, as (where, what) pairs; the change digest itself first.
    change_digest_problems: Callable[[CAR], list[tuple[str, str]]]
    # Every other value of the body a reader can recompute that is not what it recomputes to.
    integrity_problems: Callable[[CAR], list[tuple[str, str]]]
    # Whether a record of this activity reads a state after an apply, which can go unread (``state_not_read``).
    reads_a_state_after_the_apply: bool
    # The scanners a record of this activity may name: a stage's scanner requirements name no other.
    scanner_tools: frozenset[ScannerTool]
    # The reviewed runs of those scanners, by scanner and run (an input kind for a change made with an IaC tool): how
    # the Iltero CLI runs each one, and what a record's scanner run details are compared with
    # (``models.common.pinned_scanner``).
    scanner_runs: Mapping[str, Mapping[str, ScannerRun]]
    # Every scanner run a record of this activity names, wherever the record holds it, each with the reviewed run it
    # names: the runs a reader compares with the pin (``models.common.pinned_scanner``), so none is left unchecked.
    recorded_scanner_runs: Callable[[CAR], tuple[RecordedScannerRun, ...]]
    # The scanner pin the scanners of each stage of a record ran under, by stage, wherever the record holds it: a change
    # made with an IaC tool names it in the stage's scanners, an image build or scan in its vulnerability scans, and an
    # image deploy in the build or scan run whose scans it cites. A stage that names no scanner run the Iltero CLI ran
    # is left out. A reader says which are not the pin it ships (``models.common.pinned_scanner``).
    scanner_pins_by_stage: Callable[[CAR], Mapping[Stage, str]]
    # The stages that keep scanner reports: no other stage of a record keeps one.
    stages_that_keep_scanner_reports: frozenset[Stage]
    # Every way what a record says of the scanner reports its stages kept does not follow from the kept files, as
    # (where, what) pairs (``kept_file_problems``): for a change made with an IaC tool, its scanner evaluations
    # (``models.iac.scanner_result_problems``); for an image build, its vulnerability scans
    # (``change_types.image.vulnerability_scan_problems``); for an image deploy, the scans its accepted build cites
    # (``change_types.image.cited_scan_problems``).
    kept_scanner_report_problems: Callable[[CAR, KeptFiles], list[tuple[str, str]]]
    # The results of the ``scanner_reports`` property that hold for a record, given the problems its
    # ``kept_scanner_report_problems`` found (so no file is read again), each with its detail (None when it has none);
    # ``models.common.report_results.scanner_reports_result`` gives the first of them in
    # ``scanner_reports_order.SCANNER_REPORTS_RESULT_ORDER``. For a change made with an IaC tool, from its scanner
    # evaluations
    # (``models.iac.scanner_reports_results``); for an image build and deploy, from their vulnerability scans
    # (``change_types.image.scanner_reports_results``).
    scanner_reports_results: Callable[[CAR, list[tuple[str, str]]], Mapping[tuple[VerificationState, str], str | None]]
    # The results of the ``check_after_deployment`` property that hold for a record and its kept files, each with its
    # detail (None when it has none), for an activity with no stage after the deployment whose record may still say what
    # the deployed resources were read to be: a runtime check's drift check (``models.iac.runtime_drift_check``); None
    # for every other activity, whose property is read from its post-verify stage.
    drift_check_results: Callable[[CAR, KeptFiles], Mapping[tuple[VerificationState, str], str | None]] | None
    # What ``stage`` of a record says it was held to for its scanners (``models.common.stated_scan_settings``), which
    # a reader compares with a run statement's settings; None for a stage that says nothing of them. For a change made
    # with an IaC tool, the scanner groups of its plan stage; for an image build, the groups of its plan stage and what
    # its vulnerability scans were measured against; for an image deploy, the same of its pre-deploy stage, once its
    # accepted build names vulnerability scans (``change_types.image.stated_scan_settings``).
    stated_scan_settings: Callable[[CAR, Stage], StatedScanSettings | None]
    # The places of a record beside its stages' scanners where it states the groups of scanners it requires, each with
    # the file they were read from: an image build or scan names them in its vulnerability scans, no other does.
    requirement_places: Callable[[CAR], Sequence[RequirementPlace]]
    # The stage an event of a record of this activity is decided at, which the rules that make it applicable are asked
    # of: its own stage, except that a change made with an IaC tool decides at the plan stage the event that settles a
    # check the plan stage postponed.
    stage_decided_at: Callable[[AssuranceEvent], Stage]
    # What a run statement's settings name of the vulnerability databases a run of this activity is measured against:
    # an image build downloads them (``databases_and_age_limit``); an image deploy reads the databases of its accepted
    # build's scans, which the statement signs in the accepted build (``age_limit_only``); a change made with an IaC
    # tool reads none (``reads_no_scan``).
    vulnerability_database_settings: VulnerabilityDatabaseSettings
    # The stages whose checks a scanner's results may decide: only their evaluations may stand on a scanner's result
    # (``models.iac.scanner_evaluator.ScannerEvaluator``). Each also keeps scanner reports.
    stages_whose_checks_scanner_results_decide: frozenset[Stage]
    # The stages whose scanner reports only the pipeline runs, since the scanner reads the resources as deployed and the
    # Iltero CLI runs none: a record of any run keeps only reports the pipeline ran at these stages. A record of a run
    # the server opened keeps reports the pipeline ran at no other stage; one of a run the tool opened keeps either
    # elsewhere.
    stages_whose_reports_only_the_pipeline_runs: frozenset[Stage]
    # The stages that apply the project's own exceptions file to the results the scanned source suppressed
    # (``models.iac.local_exceptions``); a stage that reads the resources as deployed has no scanned source to suppress
    # a result in, so it names none.
    stages_that_apply_project_exceptions: frozenset[Stage]
    # The stage that applies the exceptions the server serves a run it opened to its failed results
    # (``models.common.served_exceptions``); None for an activity that applies none.
    stage_that_applies_served_exceptions: Stage | None
    # The failed results of that stage the kept copy of the served exceptions covers, as a reader works them out from
    # the record and the files the stage kept (``models.common.served_exception_problems``): for a change made with an
    # IaC tool, failed results about resources (``models.iac.exception_evidence.resource_failures_covered``); for an
    # image deploy, failed checks of the deployed image's findings
    # (``change_types.image.excepted_findings.findings_failures_covered``). None exactly when the activity applies no
    # served exception.
    served_exception_coverage: (
        Callable[[CAR, Stage, Sequence[ServedException], KeptFiles], Sequence[ExceptedFailure]] | None
    )
    # What the project's own exceptions files a record names give of its ``exceptions`` property, beside the exceptions
    # the server served (``models.common.report_results.exception_results``): for a change made with an IaC tool, its
    # local exceptions (``models.iac.exception_results``); none for an image build or deploy, which apply none.
    project_exception_results: Callable[[CAR, KeptFiles], ProjectExceptionResults]
    # The one kind of served exception that stage applies (``exception_terms.ScopeKind``): ``resources`` for a change
    # made with an IaC tool, ``vulnerability_findings`` for an image deploy. A kept copy holding another kind was not
    # served to it. None exactly when the activity applies no served exception.
    served_exception_scope_kind: ScopeKind | None
    # The time the server signs that a stage which takes its reference time from the server took, by stage: when it
    # issued the stage's token (``token_issued_at``) or the reply it served the stage (``reply_issued_at``). A stage
    # left out never takes its reference time from the server.
    server_reference_times: Mapping[Stage, ServerReferenceTime]
    # Whether every upload token the server issues a run of the activity names a unit. When it does, a record the server
    # refused is stated under that unit; when it does not, under the record's own unit only if the run holds it.
    upload_tokens_name_a_unit: bool
    # What the pipeline alone vouches for in the evaluation inputs of the given stages, in words, for the sentence of a
    # verified ``policy_results``; None for an activity whose inputs a record keeps itself.
    inputs_the_pipeline_vouches_for: Callable[[Iterable[Stage]], str] | None

    @property
    def built_in_ids(self) -> frozenset[str]:
        """The ids of every built-in assertion of this activity, at any stage: no other activity evaluates them."""
        return frozenset(assertion_id for ids in self.always_evaluated.values() for assertion_id in ids)


@dataclass(frozen=True)
class ChangeType:
    """A change type and the activities it is made of."""

    name: ChangeTypeName
    activities: tuple[Activity, ...]
