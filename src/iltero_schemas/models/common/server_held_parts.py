"""The parts only the server holds: approvals, earlier evaluations, the verified source and the verified attestation,
as an evaluation input carries them. Whether a change's commits were reviewed is in ``models.common.commit_review``;
the exceptions the server serves, which no evaluation input carries, are in ``models.common.served_exceptions``.

Each is normalised whatever produced it, so an assertion compares neutral
fields only.

- An **approval** names what it approves (``subject``): a change, by its digest, or a run, by Iltero's run id.
  ``method`` says how it was obtained; an approval obtained by a CI system's deployment review names no role, since
  none is verified. ``actor`` is the approver's account and its kind (``models.common.accounts``): an account of the CI
  system's namespace for a CI deployment review, an Iltero user id for a review in Iltero. ``independence`` says
  whether the approver is someone other than whoever started the run or the attempt; a self-approval the policy
  permitted names that policy's version. It is measured from the run's and the attempt's starter, not from the people
  who wrote the change, and it is the server's word. A verifier compares an ``independent`` approval of a CI
  deployment review with the starters the run statement signs (``statement.approval_differences``), by account and not
  by person; whatever else it says stays the server's word. ``actor.id`` is the provider's stable account id, or for a
  review in Iltero the approver's Iltero user id, never a login, a name or an address; only Iltero can say which
  person an Iltero user id stands for (``models.common.accounts``).
- An **earlier evaluation** is the result of one evaluation of an earlier stage.
- The **verified source** is the commit the server verified from the identity
  the continuous integration (CI) system gave the stage's own job, the job that
  asked for the stage's reply (at pre-deploy, the job that applies the change; at
  an image build's plan stage, the build job), not the commit the tool reads from
  its checkout, with the CI run, repository and pipeline definitions
  (``models.common.pipeline_definitions``) that identity named.
- The **verified attestation** is what the server found when it checked the
  signature of the build's attestation: the repository, commit, run and signer
  the signing certificate names, or why it refused the attestation, or that
  none was sent.

All are the server's claims, as served.
"""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import AfterValidator, Field, model_validator

from iltero_schemas.canonical.common.encoding import INT_MAX
from iltero_schemas.models.common.accounts import ACCOUNT_PROVIDER_OF_CI_SYSTEM, ILTERO_USER_ID_PROVIDER, Account
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.base import StageValue, StrictModel, TargetKindValue, sorted_unique
from iltero_schemas.models.common.checked_content import CheckedContent
from iltero_schemas.models.common.ci import CiJob, CiSystem
from iltero_schemas.models.common.fields import (
    AssertionKey,
    Commit,
    Digest,
    Identifier,
    Status,
    Timestamp,
    Uuid,
    parse_timestamp,
    plain_text,
)
from iltero_schemas.models.common.pipeline_definitions import AllowedPipelineDefinition, PipelineDefinition
from iltero_schemas.models.iac.scanner_tools import IAC_SCANNER_TOOLS, IacScannerTool
from iltero_schemas.models.image.attestation import ProvenancePredicateType
from iltero_schemas.profiles import reads_checked_content

__all__ = [
    "Approval",
    "ApprovalMethod",
    "ApprovalSubject",
    "Approvals",
    "AttestationCheck",
    "AttestationNotSent",
    "AttestationOutcome",
    "AttestationRefusal",
    "AttestationVerifier",
    "CertificateValue",
    "ChangeSubject",
    "CiRunSource",
    "ENGINES",
    "EarlierEvaluation",
    "Engine",
    "EvaluatedSubject",
    "Evaluations",
    "Independence",
    "MAX_ROLES",
    "MAX_SERVED_ITEMS",
    "RefusedAttestation",
    "Result",
    "RunSubject",
    "RunnerEnvironment",
    "TEXT_MAX_LENGTH",
    "Text",
    "TransparencyLogEntry",
    "TrustRoot",
    "VerifiedAttestation",
    "VerifiedSource",
]

# The most items of each kind one server reply carries: more than one stage needs.
MAX_SERVED_ITEMS = 256
MAX_ROLES = 32
# Free text a person wrote, such as why an exception was granted.
TEXT_MAX_LENGTH = 1024
Text = Annotated[str, Field(min_length=1, max_length=TEXT_MAX_LENGTH), AfterValidator(plain_text)]
# Whether an approver is someone other than whoever started the run or the attempt, as the server says: ``independent``,
# the server linked the approver to the accounts that started the run and the attempt and the approver is neither;
# ``self_permitted_by_policy``, the approver started the run or the attempt and the policy permits it;
# ``could_not_tell``, the server could not link the approver to the starters, or the attempt's starter was not named. It
# never means they differ.
Independence = Literal["independent", "self_permitted_by_policy", "could_not_tell"]
# How an approval was obtained: a CI system's deployment review, or a review in Iltero itself.
ApprovalMethod = Literal["ci_deployment_review", "iltero_review"]


class ChangeSubject(StrictModel):
    """An approval of one change: its digest (``canonical.change_digest``) binds it to that change type, unit,
    environment and checked content."""

    kind: Literal["change"]
    digest: Digest


class RunSubject(StrictModel):
    """An approval of one run, by Iltero's run id: it approves the run, not a plan's content."""

    kind: Literal["run"]
    id: Uuid


ApprovalSubject = Annotated[ChangeSubject | RunSubject, Field(discriminator="kind")]


class Approval(StrictModel):
    """One approval, normalised whatever produced it."""

    id: Identifier
    actor: Account
    roles: Annotated[list[Identifier], Field(max_length=MAX_ROLES)]
    status: Literal["approved"]
    subject: ApprovalSubject
    method: ApprovalMethod
    independence: Independence
    policy_version: Identifier | None
    # When Iltero received the approval, by its own clock.
    timestamp: Timestamp
    # The CI job a CI system's deployment review approved; null for a review in Iltero, which approves no one job.
    bound_to: CiJob | None

    @model_validator(mode="after")
    def _consistent(self) -> Approval:
        if (self.policy_version is not None) != (self.independence == "self_permitted_by_policy"):
            raise ValueError("an approval names the policy version exactly when the policy permitted a self-approval")
        if self.method == "ci_deployment_review" and self.roles:
            raise ValueError("an approval a CI deployment review gave names no role: none is verified")
        if (self.bound_to is not None) != (self.method == "ci_deployment_review"):
            raise ValueError("an approval names the CI job it approved exactly when a CI deployment review gave it")
        if self.method == "ci_deployment_review" and self.actor.provider not in ACCOUNT_PROVIDER_OF_CI_SYSTEM.values():
            raise ValueError(
                "an approval a CI deployment review gave names the approver's account at the CI system, never an "
                "Iltero user id"
            )
        if self.method == "iltero_review" and self.actor.provider != ILTERO_USER_ID_PROVIDER:
            raise ValueError(
                "an approval made in Iltero names the approver by their Iltero user id in the organization"
            )
        return self


class EvaluatedSubject(StrictModel):
    """What an earlier evaluation was about: its kind and its key (``models.common.subjects``)."""

    kind: TargetKindValue
    key: Digest


# The engines an evaluation may name: this CLI's evaluator, a scanner whose results a scanner checks entry read, or none
# when no evaluator ran.
Engine = Literal["opa", "none"] | IacScannerTool
ENGINES = ("opa", "none", *IAC_SCANNER_TOOLS)


class Result(StrictModel):
    """What an earlier stage found for one assertion about one subject: the verdict its evaluators combined into
    (``models.common.verdicts``), and the engine of each evaluator that reached it (``opa``, or a scanner), sorted, each
    once."""

    status: Status
    decided_by: Annotated[list[Engine], Field(min_length=1, max_length=len(ENGINES))]

    @model_validator(mode="after")
    def _engines_once_in_order(self) -> Result:
        if not sorted_unique(self.decided_by):
            raise ValueError("decided_by is sorted, each engine once")
        return self


class EarlierEvaluation(StrictModel):
    """The combined result of an earlier stage's evaluations of one assertion about one subject, as the server
    recorded it."""

    id: Identifier
    assertion: AssertionKey
    stage: StageValue
    subject: EvaluatedSubject
    result: Result
    # The content the evaluation read; null for an evaluation whose input carried none, such as at runtime.
    checked_content: CheckedContent | None
    observed_at: Timestamp

    @model_validator(mode="after")
    def _checked_content_where_it_was_read(self) -> EarlierEvaluation:
        kind = self.checked_content.kind if self.checked_content is not None else None
        if kind not in reads_checked_content(Stage(self.stage)):
            raise ValueError(
                "an earlier evaluation names the content it checked exactly when its stage reads that content"
            )
        return self


class CiRunSource(StrictModel):
    """A commit and the CI run a CI system's identity named it for: the CI system and the instance of it, the
    repository and the run.

    A CI system's ids are unique only within one instance of it, so each id is read with the system and instance.
    """

    commit: Commit
    ci_provider: CiSystem
    # The instance of the CI system, by its host name, such as github.com.
    ci_instance: Identifier
    # The repository's id at the CI system, which does not change when the repository is renamed.
    repository_id: Identifier
    ci_run_id: Identifier
    ci_run_attempt: Annotated[int, Field(ge=1, le=INT_MAX)]


class VerifiedSource(CiRunSource):
    """The commit the server verified from the CI system's identity for the stage's own job, the job that asked for the
    stage's reply (at pre-deploy, the job that applies the change; at an image build's plan stage, the build job), and
    what that identity named, with the repository's name: the pipeline definition the CI run started from
    (``pipeline_definition``), and the one the job's steps came from (``job_definition``), which is the same definition
    when the job runs no shared one.

    ``job_definition_admitted_by_protected_tag`` is null when the server did not admit the job's definition by a
    protected tag through an entry of the run's allowed pipeline definitions, as they stood when the run opened. When
    set, it is the entry of the environment's allowed pipeline definitions, read at a
    branch, that the server admitted the job's definition by, because the job started from a protected tag: the entry
    being present is the server's word that the Git host reported the tag protected and that the job's commit is on
    that branch."""

    repository: Identifier
    pipeline_definition: PipelineDefinition
    job_definition: PipelineDefinition
    job_definition_admitted_by_protected_tag: AllowedPipelineDefinition | None

    @model_validator(mode="after")
    def _admitted_by_a_branch_entry_for_a_tag_read_definition(self) -> VerifiedSource:
        entry = self.job_definition_admitted_by_protected_tag
        if entry is None:
            return self
        job = self.job_definition
        if job.ref is None or not job.ref.startswith("refs/tags/"):
            raise ValueError(
                "a job's definition is admitted by a protected tag only when the job's definition was read at a tag"
            )
        if (entry.repository, entry.path) != (job.repository, job.path):
            raise ValueError(
                "the allowed pipeline definition that admitted the job's definition by a protected tag names the "
                "same repository and path as the job's definition"
            )
        if entry.ref is None or not entry.ref.startswith("refs/heads/") or entry.commit is not None:
            raise ValueError(
                "the allowed pipeline definition that admitted the job's definition by a protected tag names a "
                "branch as its Git reference and no commit"
            )
        return self


# Why the server refused a build's attestation: it is no attestation of one signed statement, its signature does not
# hold, its certificate names another CI identity than the run's, it names another image, it is not the build's
# provenance, or it is BuildKit's provenance with a list of the build's secrets that holds anything but secret ids.
AttestationRefusal = Literal[
    "not_an_attestation",
    "signature_invalid",
    "identity_mismatch",
    "subject_mismatch",
    "predicate_not_provenance",
    "secrets_list_not_only_ids",
]
# Where the job that signed ran: on the CI system's own runners, or on runners the CI system's user runs.
RunnerEnvironment = Literal["ci_hosted", "self_hosted"]
# A value a signing certificate names, such as a workflow's address, which may be longer than an identifier.
CertificateValue = Annotated[str, Field(min_length=1, max_length=TEXT_MAX_LENGTH), AfterValidator(plain_text)]


class TransparencyLogEntry(StrictModel):
    """The entry of a transparency log that recorded the signature, so it can be found again."""

    log_id: Identifier
    log_index: Annotated[int, Field(ge=0, le=INT_MAX)]


class AttestationVerifier(StrictModel):
    """The program that verified the attestation, and its version."""

    name: Identifier
    version: Identifier


class TrustRoot(StrictModel):
    """The trust root the server checked the signature against: its name and the digest of its contents."""

    name: Identifier
    digest: Digest


class AttestationCheck(StrictModel):
    """The server's check of a build's attestation: the file it checked, what it checked it against, and when, so the
    check can be repeated."""

    # The digest of the attestation file the server checked; the server's word that it is the record's attestation.
    attestation_digest: Digest
    trust_root: TrustRoot
    verifier: AttestationVerifier
    verified_at: Timestamp


class VerifiedAttestation(CiRunSource, AttestationCheck):
    """A build's attestation whose signature the server verified: what its signing certificate names, the image it
    is about, and what is needed to check the verification again.

    The commit, repository and run come from the certificate the CI system's identity was issued, never from the
    statement the job wrote.
    """

    outcome: Literal["verified"]
    # The subject the server matched: the image's own digest.
    image_digest: Digest
    predicate_type: ProvenancePredicateType
    # Who issued the CI system's identity token, such as https://token.actions.githubusercontent.com.
    issuer: CertificateValue
    # The Git reference the run was for, such as refs/heads/main.
    source_ref: CertificateValue
    # The workflow that signed, by its path and reference, and the commit that workflow file was at.
    signer_identity: CertificateValue
    signer_commit: Commit
    # The workflow the run started from.
    build_config: CertificateValue
    # True when the job's own workflow signed, rather than a workflow separate from the job.
    signed_by_same_job: bool
    runner_environment: RunnerEnvironment
    signed_at: Timestamp
    # Where the signing time comes from: a transparency log's entry, or a timestamp authority, which logs nothing.
    timestamp_source: Literal["transparency_log", "timestamp_authority"]
    log_entry: TransparencyLogEntry | None

    @model_validator(mode="after")
    def _logged_and_signed_before_it_was_verified(self) -> VerifiedAttestation:
        if (self.log_entry is not None) != (self.timestamp_source == "transparency_log"):
            raise ValueError("an attestation names its transparency log entry exactly when the log timed its signature")
        if parse_timestamp(self.signed_at) > parse_timestamp(self.verified_at):
            raise ValueError("an attestation was signed no later than the server verified it")
        return self


class RefusedAttestation(AttestationCheck):
    """A build's attestation the server refused, why, and what it checked it against."""

    outcome: Literal["refused"]
    reason: AttestationRefusal


class AttestationNotSent(StrictModel):
    """No attestation was sent with the build."""

    outcome: Literal["not_sent"]


AttestationOutcome = Annotated[
    VerifiedAttestation | RefusedAttestation | AttestationNotSent, Field(discriminator="outcome")
]


Approvals = Annotated[list[Approval], Field(max_length=MAX_SERVED_ITEMS)]
Evaluations = Annotated[list[EarlierEvaluation], Field(max_length=MAX_SERVED_ITEMS)]
