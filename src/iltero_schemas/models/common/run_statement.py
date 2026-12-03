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

from iltero_schemas.canonical.common.encoding import INT_MAX, digest_of
from iltero_schemas.change_types.common.registry import ACTIVITIES
from iltero_schemas.change_types.common.scanner_requirements import check_scanner_requirements
from iltero_schemas.models.common.base import StrictModel, sorted_unique
from iltero_schemas.models.common.bundle import MAX_BUNDLE_ASSERTIONS
from iltero_schemas.models.common.change_type import ActivityName
from iltero_schemas.models.common.fields import (
    NANOSECONDS_PER_SECOND,
    RUN_STAGES,
    AssertionId,
    Digest,
    EnforcementMode,
    EnvironmentKey,
    Identifier,
    ReasonCode,
    RunStage,
    Timestamp,
    UnitName,
    Uuid,
    nanoseconds_between,
)
from iltero_schemas.models.common.in_toto import StatementType, SubjectDigest
from iltero_schemas.models.common.pipeline_definitions import AllowedPipelineDefinitions
from iltero_schemas.models.common.replacement import Replacement, ServerName
from iltero_schemas.models.common.run_settings_checks import (
    check_accepted_external_images,
    check_checks_enforced_in_advisory_mode,
    check_exception_approver_setting,
    check_scanned_image_setting,
    check_vulnerability_database_settings,
)
from iltero_schemas.models.common.run_statement_gaps import (
    MAX_UPLOADS_PER_STAGE,
    Gaps,
    check_gaps,
    in_lifecycle_order,
)
from iltero_schemas.models.common.scanners import MAX_SCANNER_REQUIREMENTS, ScannerRequirement
from iltero_schemas.models.common.server_held_parts import Text, VerifiedSource
from iltero_schemas.models.common.units_file import MAX_UNITS
from iltero_schemas.models.image.deploy import AcceptedBuild, DeployedImageRef
from iltero_schemas.models.image.external_images import AcceptedExternalImage
from iltero_schemas.models.image.served_databases import (
    MAX_SERVED_VULNERABILITY_DATABASES,
    ServedVulnerabilityDatabase,
    VulnerabilityDatabaseAgeLimit,
    check_served_databases,
)

RunStatementPredicateType = Literal["https://iltero.com/statements/run-close/v1"]
RUN_STATEMENT_PREDICATE_TYPE: Final[RunStatementPredicateType] = "https://iltero.com/statements/run-close/v1"
# How a run ended: closed by its pipeline, or abandoned before every stage it expects reported.
RunEnding = Literal["closed", "abandoned"]
# How a statement lists a record's digest: as its unit's subject; as the record that counts at a stage, a later one
# being the subject; as a record a stage accepted that a later one replaced; as an upload that conflicted with the one
# that counts; as a record it refused; or not at all. Of these, only the first three list the record as accepted
# (``ACCEPTED_LISTINGS``).
RecordListing = Literal["subject", "counting_record", "earlier_copy", "conflicting_upload", "refused", "not_listed"]
ACCEPTED_LISTINGS: frozenset[RecordListing] = frozenset({"subject", "counting_record", "earlier_copy"})
# Why a server re-issued a run statement: the key that signed the statement it replaces was revoked.
RunStatementReissueReason = Literal["signing_key_revoked"]
RunStatementReplacement = Replacement[RunStatementReissueReason]
# Why the server excluded an assertion from a run: the environment's policy excluded it. The policy's own words stay in
# the policy, which ``RunSettings.policy_digest`` covers.
ExclusionReason = Literal["excluded_by_policy"]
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


class StatementRun(StrictModel):
    """The run that ended: its id, the server that opened it (by its host name, as its keys name it), its activity, its
    environment key (null for a change for no environment, such as a build), its units, when it opened and ended by
    the server's clock, and how it ended and why.

    ``units`` is every unit the server accepted or served for the run: the units of a units file the run declared,
    whether or not a token named one, and each unit named by a token, a record the server kept (accepted or
    conflicting), a check result it kept, a resource identities document it kept, or a server reply it served. A unit
    that only a refusal names is never one of the run's units. A declared unit no token named has every stage the run
    expects under ``stages_never_accepted``. A run, however it ended, may hold no unit: its statement then lists each
    expected stage as never accepted, with no unit.
    """

    id: Uuid
    server: ServerName
    activity: ActivityName
    environment: EnvironmentKey | None
    units: Annotated[list[UnitName], Field(max_length=MAX_UNITS)]
    opened_at: Timestamp
    ended_at: Timestamp
    ending: RunEnding
    ending_reason: ReasonCode

    @model_validator(mode="after")
    def _consistent(self) -> StatementRun:
        if not sorted_unique(self.units):
            raise ValueError("a run statement names the run's units sorted, each once")
        if nanoseconds_between(self.opened_at, self.ended_at) < 0:
            raise ValueError("a run ends no earlier than it opened")
        return self


class ExcludedAssertion(StrictModel):
    """An assertion the server excluded from the run: its id, why, the digest of the reason the environment's policy
    gives in its own words (``digest_of`` the text as a JSON string; null when it gives none), and until when (null for
    no end)."""

    id: AssertionId
    reason: ExclusionReason
    reason_text_digest: Digest | None
    ends_at: Timestamp | None


class RunSettings(StrictModel):
    """What the server held the run to.

    The assertion bundle it served, by the digest of its content and of its tarball; the scanner check mapping it
    served, by the digest of its descriptor, and the scanner pin, by its digest (each null when the server served none,
    whether or not the run requires a scanner); the digest of the assertions each stage was required to evaluate
    (``canonical.required_assertion_digest``), by stage; the assertions it excluded; the stages the run expects; the
    groups of scanners it requires; the vulnerability databases it served the run's scans (empty when it served none)
    and the age limit they are measured with; the enforcement mode of the stages before the deployment (every stage
    after it enforces); the pipeline definitions the environment allows a run's job to come from
    (``models.common.pipeline_definitions``: sorted, each once, an empty list setting no restriction, and empty for an
    image build, which is of no environment); what to do with an exception approved by the run's starter
    (``ExceptionsApprovedByTheRunStarter``, null exactly when the run's activity applies no served exception, as the
    image build); the image the run was opened to scan (``scanned_image``, null exactly when the run's activity is not
    an external image scan); and the digest of the environment's policy, which only the server can read.

    ``required_assertion_digests`` names every expected stage and no other, a stage the server required no assertion of
    by the digest of the empty set.

    What the settings name of vulnerability databases depends on the run's activity
    (``Activity.vulnerability_database_settings``). An image build, which is of no environment, names the databases the
    server served its plan stage together with the age limit, set by the server's default or its build policy, and then
    the scanner pin the build ran its scans under. An image deploy downloads no database: it names the age limit, set by
    the server's default or the environment's policy, which its pre-deploy stage measures the accepted build's databases
    against, and its scanner groups are the environment's; the databases and the scanner pin are those of the accepted
    build's scans, which the statement signs in ``UnitStatement.accepted_build``. A change made with an IaC tool names
    neither.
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
    policy_digest: Digest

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
        return self


class Retention(StrictModel):
    """How long the run's records are kept: the shortest time in days, fixed when the run opened, and the rule that
    sets it; the days the environment's policy adds when the run ends (0 when it adds none) and the rule that adds them
    (null exactly when it adds none); and the time it ends, ``floor_days`` and ``extension_days`` whole days after the
    run ended."""

    floor_days: Annotated[int, Field(ge=1, le=INT_MAX)]
    citation: Text
    extension_days: Annotated[int, Field(ge=0, le=INT_MAX)]
    extension_citation: Text | None
    ends_at: Timestamp

    @model_validator(mode="after")
    def _extension_cited(self) -> Retention:
        if (self.extension_citation is None) != (self.extension_days == 0):
            raise ValueError("a retention names the rule that extends it exactly when extension_days is not 0")
        return self


class VerifiedCiJob(VerifiedSource):
    """The CI job the server verified held a stage's token: the CI run, repository, commit and pipeline definitions the
    CI system's identity named, and the job. ``ci_job_id`` is null when the CI system's identity names no job, as some
    CI instances send none; a job never named is never called verified. It also holds the server's
    admission of the job's definition by a protected tag, which is the server's decision, not something the identity
    named."""

    ci_job_id: Identifier | None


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


class AcceptedRecord(StrictModel):
    """A record the server accepted at a stage: its digest, whether it is the one that counts, and the version of the
    contract the server had installed when it accepted it, whose rules the record passed."""

    digest: Digest
    counts: bool
    contract_version: Identifier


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


class UnitStatement(StrictModel):
    """One unit of the run: its stages, and for an image deploy the build the server accepted for it, or the external
    image the environment accepted by its digest when Iltero recorded no build of it (``AcceptedExternalImage``), which
    a record of the deploy names too. Each is null when the server accepted none for the unit, and for every other
    activity; a unit never names both."""

    unit: UnitName
    stages: Annotated[list[StageStatement], Field(max_length=len(RUN_STAGES))]
    accepted_build: AcceptedBuild | None
    accepted_external_image: AcceptedExternalImage | None

    @model_validator(mode="after")
    def _stages_in_order(self) -> UnitStatement:
        if not in_lifecycle_order([stage.stage for stage in self.stages]):
            raise ValueError("a unit names each of its stages once, in the order of the lifecycle")
        if self.accepted_build is not None and self.accepted_external_image is not None:
            raise ValueError("a unit names an accepted build or an accepted external image, never both")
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
    """

    run: StatementRun
    settings: RunSettings
    settings_digest: Digest
    retention: Retention
    units: Annotated[list[UnitStatement], Field(max_length=MAX_UNITS)]
    gaps: Gaps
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
        if self.run.activity != "image_deploy" and any(unit.accepted_build is not None for unit in self.units):
            raise ValueError("a unit names an accepted build only when the run is an image deploy")
        check_accepted_external_images(
            self.run.activity, self.run.opened_at, self.settings, [unit.accepted_external_image for unit in self.units]
        )
        if (self.run.environment is None) != (ACTIVITIES[self.run.activity].run_type != "change"):
            raise ValueError("a run names an environment exactly when its activity changes something in one")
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
        if ACTIVITIES[self.run.activity].upload_tokens_name_a_unit and any(
            refused.unit is None for refused in self.gaps.refused_records
        ):
            raise ValueError(
                f"every upload token of an {self.run.activity} run names a unit, so every record the server refused "
                "names one"
            )
        _check_gaps(self)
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
