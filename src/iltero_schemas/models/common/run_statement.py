"""The run statement: what the server that opened a run signs when the run ends.

It is an in-toto Statement (version 1): a list of subjects, each a file named with its digest, and a predicate that
says what is stated about them. The subjects are the records the server accepted, one per unit: the last record it
accepted for the unit, named by the unit, with the sha256 digest of the record file, which is the record's canonical
JSON (RFC 8785). A record the server refused is never a subject, since a tool that reads in-toto statements takes every
subject as attested; it is listed under the predicate's gaps instead.

The predicate type ``https://iltero.com/statements/run-close/v1`` names the document; it is never fetched. The
predicate says, in the server's words, which run ended and how, what the server held it to (its settings, and their
digest), how long its records are kept, what each stage of each unit was served and which records it accepted, and
what the run left unanswered or refused. It holds nothing of how the server stores any of it.

The statement is read strictly: every field is required, nothing else is accepted, and every list is bounded. Its
envelope, signature and verification are in ``iltero_schemas.statement``.
"""

from __future__ import annotations

from typing import Annotated, Final, Literal

from pydantic import Field, model_validator

from iltero_schemas.canonical.common.encoding import digest_of
from iltero_schemas.change_types.common.activity import RUN_TYPES_IN_AN_ENVIRONMENT
from iltero_schemas.change_types.common.registry import ACTIVITIES
from iltero_schemas.change_types.common.scanner_requirements import check_scanner_requirements
from iltero_schemas.models.common.accepted_record import AcceptedRecord
from iltero_schemas.models.common.accounts import CiStarter, check_starter_provider
from iltero_schemas.models.common.base import StrictModel, sorted_unique
from iltero_schemas.models.common.bundle import MAX_BUNDLE_ASSERTIONS
from iltero_schemas.models.common.cloud_accounts import (
    MAX_CLOUD_PROVIDERS,
    ExpectedAccounts,
    check_one_entry_per_provider,
)
from iltero_schemas.models.common.fields import (
    NANOSECONDS_PER_SECOND,
    OUTSIDE_THE_ACTIVITY,
    RUN_STAGES,
    AssertionId,
    Digest,
    EnforcementMode,
    Identifier,
    OutsideTheActivity,
    RunStage,
    Timestamp,
    UnitName,
    nanoseconds_between,
)
from iltero_schemas.models.common.in_toto import StatementType, SubjectDigest
from iltero_schemas.models.common.pipeline_definitions import AllowedPipelineDefinitions
from iltero_schemas.models.common.replacement import Replacement
from iltero_schemas.models.common.retention import Retention
from iltero_schemas.models.common.run_end import (
    StatementRun,
    check_latest_attempt_as_read,
    check_one_ci_run,
    check_one_starter_per_attempt,
    check_run_starter,
)
from iltero_schemas.models.common.run_list import RunListReference
from iltero_schemas.models.common.run_settings_checks import (
    check_checks_enforced_in_advisory_mode,
    check_exception_approver_setting,
    check_scanned_image_setting,
    check_vulnerability_database_settings,
)
from iltero_schemas.models.common.run_statement_gaps import (
    MAX_UPLOADS_PER_STAGE,
    Gaps,
    check_gaps,
    check_not_checked_is_not_refused_without_units,
    in_lifecycle_order,
)
from iltero_schemas.models.common.runtime_settings import check_runtime_statement
from iltero_schemas.models.common.scanners import MAX_SCANNER_REQUIREMENTS, ScannerRequirement
from iltero_schemas.models.common.server_held_parts import VerifiedSource
from iltero_schemas.models.common.units_file import MAX_UNITS
from iltero_schemas.models.iac.applied_identities import AppliedIdentitiesList, check_applied_identities
from iltero_schemas.models.image.deploy import DeployedImageRef
from iltero_schemas.models.image.served_databases import (
    MAX_SERVED_VULNERABILITY_DATABASES,
    ServedVulnerabilityDatabase,
    VulnerabilityDatabaseAgeLimit,
    check_served_databases,
)
from iltero_schemas.models.image.unit_acceptances import UnitAcceptances, check_unit_acceptances

RunStatementPredicateType = Literal["https://iltero.com/statements/run-close/v1"]
RUN_STATEMENT_PREDICATE_TYPE: Final[RunStatementPredicateType] = "https://iltero.com/statements/run-close/v1"
# How a statement lists a record's digest: as its unit's subject; as the record that counts at a stage, a later one
# being the subject; as a record a stage accepted that a later one replaced; as an upload that conflicted with the one
# that counts; as a record it refused; as a record it received and could not check; or not at all. Of these, only the
# first three list the record as accepted (``ACCEPTED_LISTINGS``).
RecordListing = Literal[
    "subject", "counting_record", "earlier_copy", "conflicting_upload", "refused", "not_checked", "not_listed"
]
ACCEPTED_LISTINGS: frozenset[RecordListing] = frozenset({"subject", "counting_record", "earlier_copy"})
# Why a server re-issued a run statement: the key that signed the statement it replaces was revoked.
RunStatementReissueReason = Literal["signing_key_revoked"]
RunStatementReplacement = Replacement[RunStatementReissueReason]
# The fields a re-issue sets, which differ from the statement it replaces when that statement is itself a re-issue.
REISSUE_FIELDS = frozenset({"replaces", "reissued_at"})
# Why the server excluded an assertion from a run: the environment's policy excluded it (the policy's own words stay in
# the policy, which ``RunSettings.policy_digest`` covers), or the run's activity does not evaluate it
# (``change_types.assertions_outside_the_activity``).
ExclusionReason = Literal["excluded_by_policy", OutsideTheActivity]
# What a run's settings say to do with a served exception whose approver is the run's starter, or whom the server could
# not tell from the run's starter: ``recorded``, the server serves it and the verification report flags one the record
# relies on; ``refused``, the server serves no exception whose ``approver_and_run_starter`` is ``same_user`` or
# ``could_not_tell``, so it also drops an approver the server could not link to the run's starter. The requester is not
# judged: the person who asks for an exception is often the one who runs the change.
ExceptionsApprovedByTheRunStarter = Literal["recorded", "refused"]
NANOSECONDS_PER_DAY = 24 * 60 * 60 * NANOSECONDS_PER_SECOND


class StatementSubject(StrictModel):
    """One accepted record: its unit, and the sha256 digest of the record file."""

    name: UnitName
    digest: SubjectDigest

    @property
    def record_digest(self) -> str:
        """The digest in the form every record digest takes, ``sha256:<hex>``."""
        return f"sha256:{self.digest.sha256}"


class ExcludedAssertion(StrictModel):
    """An assertion the server excluded from the run: its id, why, the digest of the reason the environment's policy
    gives in its own words (``digest_of`` the text as a JSON string; null when it gives none), and until when (null for
    no end). An assertion outside the activity has neither a reason text nor an end. An assertion that is both outside
    the activity and excluded by the policy is listed once, as outside the activity."""

    id: AssertionId
    reason: ExclusionReason
    reason_text_digest: Digest | None
    ends_at: Timestamp | None

    @model_validator(mode="after")
    def _outside_the_activity_has_no_policy_words(self) -> ExcludedAssertion:
        if self.reason == OUTSIDE_THE_ACTIVITY and (self.reason_text_digest is not None or self.ends_at is not None):
            raise ValueError(
                "an assertion excluded because it is outside the run's activity has no reason text and no end date"
            )
        return self


class RunSettings(StrictModel):
    """What the server held the run to.

    The assertion bundle it served, by the digest of its content and of its tarball; the scanner check mapping it
    served, by the digest of its descriptor, and the scanner pin, by its digest (each null when the server served none,
    whether or not the run requires a scanner); the digest of the assertions each stage was required to evaluate
    (``canonical.required_assertion_digest``), by stage; the assertions it excluded; the stages the run expects; the
    groups of scanners it requires; the vulnerability databases it served the run's scans (empty when it served none)
    and the age limit they are measured with; the enforcement mode of the stages before the deployment (every stage
    after it enforces); the pipeline definitions the environment allowed when the run opened
    (``models.common.pipeline_definitions``: sorted, each once, an empty list allowing none; empty, with no list
    applying, for an image build or an external image scan, which are of no environment); what to do with an
    exception approved by the run's starter (``ExceptionsApprovedByTheRunStarter``, null exactly when the run's
    activity applies no served exception, as the image build); the image the run was opened to scan
    (``scanned_image``, null exactly when the run's activity is not an external image scan); and the digest of the
    environment's policy, which only the server can read; and the digest of the organization's list of machine users as
    it stood when the run opened (``machine_users_digest``). It names the list the server held the run to; the list's
    content, like the policy's, stays with the server, and the digest cannot be recomputed from the record.

    ``required_assertion_digests`` names every expected stage and no other, a stage the server required no assertion of
    by the digest of the empty set.

    What the settings name of vulnerability databases depends on the run's activity
    (``Activity.vulnerability_database_settings``). An image build, which is of no environment, names the databases the
    server served its plan stage together with the age limit, set by the server's default or its build policy, and then
    the scanner pin the build ran its scans under. An image deploy downloads no database: it names the age limit, set by
    the server's default or the environment's policy, which its pre-deploy stage measures the accepted build's databases
    against, and its scanner groups are the environment's; the databases and the scanner pin are those of the accepted
    build's scans, which the statement signs in ``UnitStatement.accepted_build``. A change made with an IaC tool names
    no database, and names the scanner pin whenever the Iltero CLI ran one of its scanners.
    """

    bundle_content_digest: Digest
    bundle_tarball_digest: Digest
    scanner_check_mapping_descriptor_digest: Digest | None
    scanner_pin_digest: Digest | None
    required_assertion_digests: Annotated[dict[RunStage, Digest], Field(min_length=1, max_length=len(RUN_STAGES))]
    excluded_assertions: Annotated[list[ExcludedAssertion], Field(max_length=MAX_BUNDLE_ASSERTIONS)]
    expected_stages: Annotated[list[RunStage], Field(min_length=1, max_length=len(RUN_STAGES))]
    scanner_requirements: Annotated[list[ScannerRequirement], Field(max_length=MAX_SCANNER_REQUIREMENTS)]
    # Sorted by scanner, then role, each scanner's role once (``served_databases.check_served_databases``).
    vulnerability_databases: Annotated[
        list[ServedVulnerabilityDatabase], Field(max_length=MAX_SERVED_VULNERABILITY_DATABASES)
    ]
    vulnerability_database_age_limit: VulnerabilityDatabaseAgeLimit | None
    enforcement_mode: EnforcementMode
    # The checks that stop the pipeline in advisory mode, by id (``run_settings_checks``): sorted, each once.
    checks_enforced_in_advisory_mode: Annotated[list[AssertionId], Field(max_length=MAX_BUNDLE_ASSERTIONS)]
    allowed_pipeline_definitions: AllowedPipelineDefinitions
    exceptions_approved_by_the_run_starter: ExceptionsApprovedByTheRunStarter | None
    # The image a run of an external image scan was opened for, which its record names as the image it scanned; null for
    # any other run (``run_settings_checks.check_scanned_image_setting``).
    scanned_image: DeployedImageRef | None
    # What a runtime check was held to: the cloud accounts its environment expects it to read, and the latest applied
    # identities document of each unit it resolves what it reads against (``runtime_settings``); both empty for any
    # other run.
    expected_cloud_accounts: Annotated[list[ExpectedAccounts], Field(max_length=MAX_CLOUD_PROVIDERS)]
    applied_identities: AppliedIdentitiesList
    # The accepted record of a change run whose units file decided the units current when a runtime check opened (null
    # when none did): the current units are those that file listed, and the server does not confirm that the project
    # has no others. And the units that have an applied identities document and are no longer current
    # (``runtime_settings``).
    current_units_record_digest: Digest | None
    units_no_longer_current: Annotated[list[UnitName], Field(max_length=MAX_UNITS)]
    policy_digest: Digest
    machine_users_digest: Digest

    @model_validator(mode="after")
    def _consistent(self) -> RunSettings:
        if not sorted_unique([excluded.id for excluded in self.excluded_assertions]):
            raise ValueError("a run's settings name each excluded assertion once, sorted by id")
        if not in_lifecycle_order(self.expected_stages):
            raise ValueError("a run's settings name each expected stage once, in the order of the lifecycle")
        if set(self.required_assertion_digests) != set(self.expected_stages):
            raise ValueError("a run's settings name the required assertions of every expected stage, and of no other")
        if not sorted_unique(self.checks_enforced_in_advisory_mode):
            raise ValueError("a run's settings name each check enforced in advisory mode once, sorted by id")
        check_served_databases(self.vulnerability_databases)
        check_one_entry_per_provider(self.expected_cloud_accounts, "the expected cloud accounts")
        check_applied_identities(self.applied_identities)
        return self


class VerifiedCiJob(VerifiedSource):
    """The CI job the server verified held a stage's token: the CI run, repository, commit and pipeline definitions the
    CI system's identity named, and the job. ``ci_job_id`` is null when the CI system's identity names no job, as some
    CI instances send none; a job never named is never called verified. It also holds the server's
    admission of the job's definition by a protected tag, which is the server's decision, not something the identity
    named.

    ``attempt_started_by`` is who started the CI run's attempt, as the server read the CI system. Every stage of one
    attempt names one starter, or says the server could not read it. It is never compared with an evaluation input's
    verified source; a verifier compares it with the approvals the record keeps (``statement.approval_differences``). A
    named starter is an account of the CI system's namespace (``models.common.accounts``)."""

    ci_job_id: Identifier | None
    attempt_started_by: CiStarter

    @model_validator(mode="after")
    def _starter_in_the_ci_systems_namespace(self) -> VerifiedCiJob:
        check_starter_provider(self.ci_provider, self.attempt_started_by, "a CI job names who started its attempt")
        return self


class ServerReply(StrictModel):
    """A reply the server issued a stage, by its digest, and when it issued it (which one is the stage's:
    ``StageStatement``)."""

    digest: Digest
    issued_at: Timestamp


class ServedPartDigests(StrictModel):
    """The digest of each part the server served a stage that a record keeps a copy of, in the canonical form the
    record keeps it (``statement.served_part_digest``); null for a part the server did not serve the stage.

    An empty list of served exceptions is served: at the stage its activity applies served exceptions at,
    ``served_exceptions`` is the digest of the whole served exceptions document, and null at every other stage."""

    approvals: Digest | None
    commit_review: Digest | None
    served_exceptions: Digest | None
    apply_job_details: Digest | None


# The part of a stage a record is compared with that is no served part: the CI job the stage's evaluation inputs name,
# which a comparison skips when a kept input it needs is not given or cannot be read.
CI_JOB_OF_THE_EVALUATION_INPUTS: Final = "ci_job_of_the_evaluation_inputs"


class StageStatement(StrictModel):
    """One stage of one unit: the CI job that held its token, the reply the server issued it and when its
    token was issued, the digests of the parts it was served, the records it accepted, and the uploads that conflicted
    with the one that counts, by digest.

    ``reply`` is, at a stage whose activity binds its reference time to ``reply_issued_at``
    (``Activity.server_reference_times``: the pre-deploy stage of an iac_change and of an image_deploy), the server
    reply issued at the reference time of the record that counts. At any other stage it is the latest server reply
    issued to the counting record's token no later than the server accepted that record. A stage with a token but no
    accepted record names the latest server reply issued to its latest token, or null when none was. ``served_parts``
    are the parts of that same reply.
    """

    stage: RunStage
    ci_job: VerifiedCiJob
    reply: ServerReply | None
    token_issued_at: Timestamp
    served_parts: ServedPartDigests
    accepted_records: Annotated[list[AcceptedRecord], Field(max_length=MAX_UPLOADS_PER_STAGE)]
    conflicting_uploads: Annotated[list[Digest], Field(max_length=MAX_UPLOADS_PER_STAGE)]

    @model_validator(mode="after")
    def _consistent(self) -> StageStatement:
        accepted = [record.digest for record in self.accepted_records]
        if len(set(accepted)) != len(accepted):
            raise ValueError("a stage names each accepted record once")
        if self.accepted_records and sum(record.counts for record in self.accepted_records) != 1:
            raise ValueError("of the records a stage accepted, exactly one counts")
        if not sorted_unique(self.conflicting_uploads) or set(self.conflicting_uploads) & set(accepted):
            raise ValueError("a stage names its conflicting uploads sorted, each once, and none it accepted")
        return self

    @property
    def counting_record(self) -> str | None:
        """The digest of the record that counts at this stage, or None when it accepted none."""
        return next((record.digest for record in self.accepted_records if record.counts), None)


class UnitStatement(UnitAcceptances):
    """One unit of the run: its stages, and the build or external image the server accepted for it
    (``UnitAcceptances``)."""

    unit: UnitName
    stages: Annotated[list[StageStatement], Field(max_length=len(RUN_STAGES))]

    @model_validator(mode="after")
    def _stages_in_order(self) -> UnitStatement:
        if not in_lifecycle_order([stage.stage for stage in self.stages]):
            raise ValueError("a unit names each of its stages once, in the order of the lifecycle")
        return self

    @property
    def final_record(self) -> str | None:
        """The record that counts at the latest of the unit's stages that accepted one, or None when none did."""
        counting = [stage.counting_record for stage in self.stages if stage.counting_record is not None]
        return counting[-1] if counting else None


class RunClosePredicate(StrictModel):
    """What the server states about the run that ended (see the module's description).

    A re-issued statement names the statement it replaces in ``replaces`` and when the server re-issued it, by its own
    clock, in ``reissued_at``; both are null in a statement that replaces none. A re-issue keeps every other field of
    the statement it replaces, and its subjects (``statement.reissue_differences``).

    ``latest_run_list`` is the newest run list the server had cut for the run's organization when it signed the
    statement (null before it had cut one): two statements that name different run lists for one month show that the
    server kept two histories.
    """

    run: StatementRun
    settings: RunSettings
    settings_digest: Digest
    retention: Retention
    units: Annotated[list[UnitStatement], Field(max_length=MAX_UNITS)]
    # The digest of the document of the resources a runtime check read that resolve to no unit, which every record of
    # the run keeps (``runtime_settings.check_unresolved_resources_digest``); null for any other run.
    unresolved_resources_digest: Digest | None
    gaps: Gaps
    latest_run_list: RunListReference | None
    replaces: RunStatementReplacement | None
    reissued_at: Timestamp | None

    @model_validator(mode="after")
    def _consistent(self) -> RunClosePredicate:
        if (self.replaces is None) != (self.reissued_at is None):
            raise ValueError("a run statement names its re-issue time exactly when it replaces another")
        if self.settings_digest != digest_of(self.settings.model_dump(mode="json", by_alias=True)):
            raise ValueError("settings_digest is the digest of the run's settings")
        if [unit.unit for unit in self.units] != self.run.units:
            raise ValueError("a run statement names every unit of the run once, in the order of run.units")
        check_unit_acceptances(self.run.activity, self.run.opened_at, self.settings, self.units)
        runs_in_one = ACTIVITIES[self.run.activity].run_type in RUN_TYPES_IN_AN_ENVIRONMENT
        if (self.run.environment is None) == runs_in_one:
            raise ValueError("a run names an environment exactly when its activity changes or reads one")
        if not set(self.settings.expected_stages) <= {stage.value for stage in ACTIVITIES[self.run.activity].stages}:
            raise ValueError(f"the settings of a run statement of an {self.run.activity} run expect only its stages")
        if self.run.environment is None and self.settings.allowed_pipeline_definitions:
            raise ValueError("a run of no environment names no allowed pipeline definitions")
        allowed = self.settings.allowed_pipeline_definitions
        if any(
            stage.ci_job.job_definition_admitted_by_protected_tag is not None
            and stage.ci_job.job_definition_admitted_by_protected_tag not in allowed
            for unit in self.units
            for stage in unit.stages
        ):
            raise ValueError(
                "a stage's CI job is admitted by a protected tag only by an entry of the run's allowed pipeline "
                "definitions"
            )
        check_scanner_requirements(
            ACTIVITIES[self.run.activity],
            self.settings.scanner_requirements,
            f"the settings of a run statement of an {self.run.activity} run",
        )
        check_vulnerability_database_settings(self.run.activity, self.run.environment, self.settings)
        check_exception_approver_setting(self.run.activity, self.settings)
        check_scanned_image_setting(self.run.activity, self.settings)
        check_checks_enforced_in_advisory_mode(self.run.activity, self.settings)
        check_runtime_statement(
            self.run.activity, self.settings, self.unresolved_resources_digest, self.units, self.run.opened_at
        )
        retention = self.retention
        days = retention.floor_days + retention.extension_days
        if nanoseconds_between(self.run.ended_at, retention.ends_at) != days * NANOSECONDS_PER_DAY:
            raise ValueError(
                "a run's records are kept until floor_days and extension_days whole days after the run ended"
            )
        exceeded = self.gaps.upload_budget_exceeded
        if exceeded is not None and not (
            nanoseconds_between(self.run.opened_at, exceeded.received_at) >= 0
            and nanoseconds_between(exceeded.received_at, self.run.ended_at) >= 0
        ):
            raise ValueError(
                "the server received the upload that exceeded the run's upload budget no earlier than the run opened "
                "and no later than it ended"
            )
        if ACTIVITIES[self.run.activity].upload_tokens_name_a_unit:
            for listed, verb in (
                (self.gaps.refused_records, "refused"),
                (self.gaps.records_not_checked, "could not check"),
            ):
                if any(entry.unit is None for entry in listed):
                    raise ValueError(
                        f"every upload token of an {self.run.activity} run names a unit, so every record the server "
                        f"{verb} names one"
                    )
        else:
            check_not_checked_is_not_refused_without_units(self.gaps)
        _check_gaps(self)
        stages = [stage for unit in self.units for stage in unit.stages]
        jobs = [stage.ci_job for stage in stages]
        check_one_ci_run(jobs)
        check_one_starter_per_attempt([(job, job.attempt_started_by) for job in jobs])
        check_run_starter(self.run, jobs)
        check_latest_attempt_as_read(self.run, jobs, [stage.token_issued_at for stage in stages])
        return self


def _check_gaps(predicate: RunClosePredicate) -> None:
    """Every stage of a unit is expected, and the gaps are those of the units' stages
    (``run_statement_gaps.check_gaps``)."""
    expected = predicate.settings.expected_stages
    if any(stage.stage not in expected for unit in predicate.units for stage in unit.stages):
        raise ValueError("a unit's stages are stages the run expects")
    activity = ACTIVITIES[predicate.run.activity]
    check_gaps(
        predicate.gaps,
        units=predicate.run.units,
        expected=expected,
        accepting={
            (unit.unit, stage.stage) for unit in predicate.units for stage in unit.stages if stage.accepted_records
        },
        accepted_or_conflicting={
            digest
            for unit in predicate.units
            for stage in unit.stages
            for digest in (*(record.digest for record in stage.accepted_records), *stage.conflicting_uploads)
        },
        required={stage.value: set(names) - {"record"} for stage, names in activity.required_documents.items()},
        named={stage.value: names for stage, names in activity.documents_a_stage_may_send.items()},
    )


class RunStatement(StrictModel):
    """The in-toto Statement a server signs when a run ends (see the module's description).

    Its subjects are the units that accepted a record, each once, sorted: each names the record that counts at the
    unit's latest stage that accepted one (``UnitStatement.final_record``). A unit that accepted none has no subject.
    """

    type: StatementType = Field(alias="_type")
    subject: Annotated[list[StatementSubject], Field(max_length=MAX_UNITS)]
    predicate_type: RunStatementPredicateType = Field(alias="predicateType")
    predicate: RunClosePredicate

    @model_validator(mode="after")
    def _consistent(self) -> RunStatement:
        names = [subject.name for subject in self.subject]
        if not sorted_unique(names):
            raise ValueError("a run statement names each subject once, sorted by unit")
        final = {unit.unit: unit.final_record for unit in self.predicate.units if unit.final_record is not None}
        if {subject.name: subject.record_digest for subject in self.subject} != final:
            raise ValueError(
                "a run statement's subjects are the record that counts at each unit's latest stage that accepted one, "
                "and no other"
            )
        return self
