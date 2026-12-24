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
  permitted names that policy's version. It is measured from the run's and the attempt's starter, and it is the
  server's word. ``authorship`` says whether the approver is none of the change's authors (see below). A verifier
  compares an ``independent`` approval of a CI deployment review with the starters the run statement signs
  (``statement.approval_differences``), by account and not by person; whatever else it says stays the server's word.
  ``actor.id`` is the provider's stable account id, or for a review in Iltero the approver's Iltero user id, never a
  login, a name or an address; only Iltero can say which person an Iltero user id stands for
  (``models.common.accounts``). ``reviewer_configuration`` is the environment's required reviewers as the server read
  them, which ``models.common.reviewer_configuration`` compares with the approver.
- ``authorship`` is the server's word on whether the approver is an author of the change: an account named in the role
  ``pull_request_author``, ``commit_author`` or ``commit_committer`` (``models.common.commit_writers``) on any commit
  after the review starting point up to the head commit, including the commits that a merge pushed directly to the
  branch brought in, but not the author or committer of a commit a merge made. The server compares accounts (provider
  and id), never people, and its set is not limited to the commits the commit review counted. ``could_not_tell``
  applies whenever the server did not read every author: when it read no commits for the change, when a commit limit
  was reached, when the git host gave a partial commit or pull request list, when the server did not read the commits a
  directly pushed merge brought in, when the head commit is the review starting point, when an author is not linked to
  an account the contract can compare, and when the approver's account cannot be linked to the git host's namespace.
  It never means the approver is not an author. Stated limits: author and committer are what a commit declares; who
  pushed is not checked; co-authors credited in commit message trailers are not listed; commits before the review
  starting point are not covered.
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
from iltero_schemas.models.common.reviewer_configuration import ReviewerConfiguration, check_reviewers_of_approval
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
    "Authorship",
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
# Whether an approver is an author of the change, as the server says: ``not_an_author``, the server linked the approver
# to every author and the approver is none of them; ``author_permitted_by_policy``, the approver is an author and the
# run's settings permit it; ``could_not_tell``, the server did not read every author or could not link the approver. It
# never means the approver is not an author.
Authorship = Literal["not_an_author", "author_permitted_by_policy", "could_not_tell"]
# How an approval was obtained: a CI system's deployment review, or a review in Iltero itself.
ApprovalMethod = Literal["ci_deployment_review", "iltero_review"]


class ChangeSubject(StrictModel):
    """An approval of one change: its change digest, the digest of the change type, unit, environment and checked
    content, binds it to that change."""

    kind: Literal["change"]
    """Always ``change``, which tells an approval of a change apart from an approval of a run."""
    digest: Digest
    """The change digest the approval covers, which binds the approval to the change type, unit, environment and
    checked content."""


class RunSubject(StrictModel):
    """An approval of one run, by Iltero's run id: it approves the run, not a plan's content."""

    kind: Literal["run"]
    """Always ``run``, which tells an approval of a run apart from an approval of a change."""
    id: Uuid
    """The Iltero run id of the run the approval covers."""


ApprovalSubject = Annotated[ChangeSubject | RunSubject, Field(discriminator="kind")]


class Approval(StrictModel):
    """One approval, normalized whatever produced it."""

    id: Identifier
    """The identifier of the approval."""
    actor: Account
    """The approver's account and its kind: an account of the CI system's namespace for a CI deployment review, an
    Iltero user id for a review in Iltero."""
    roles: Annotated[list[Identifier], Field(max_length=MAX_ROLES)]
    """The roles of the approver; empty for an approval a CI deployment review gave, since none is verified."""
    status: Literal["approved"]
    """Always ``approved``: the server serves only approvals that were given."""
    subject: ApprovalSubject
    """What the approval covers: a change by its digest, or a run by its Iltero run id, told apart by ``kind``."""
    method: ApprovalMethod
    """How the approval was obtained: ``ci_deployment_review``, a CI system's deployment review; ``iltero_review``, a
    review in Iltero."""
    independence: Independence
    """Whether the approver is someone other than whoever started the run or the attempt, as the server says:
    ``independent``, the server linked the approver to those starters and the approver is neither;
    ``self_permitted_by_policy``, the approver started the run or the attempt and the policy permits it;
    ``could_not_tell``, the server could not link them, which never means they differ."""
    authorship: Authorship
    """Whether the approver is an author of the change, as the server says: ``not_an_author``, the server linked the
    approver to the change's authors and the approver is none of them; ``author_permitted_by_policy``, the approver is
    one of them and the run's settings permit it; ``could_not_tell``, the server did not read every author or could not
    link the approver, which never means the approver is not an author."""
    policy_version: Identifier | None
    """The identifier of the policy version that permitted a self-approval or an approval by an author; null exactly
    for any other approval."""
    timestamp: Timestamp
    """When Iltero received the approval, by its own clock."""
    reviewer_configuration: ReviewerConfiguration
    """The reviewers the environment required, as the server read them when it received the approval: from the CI
    system's environment settings for a CI deployment review, from Iltero's for a review in Iltero."""
    bound_to: CiJob | None
    """The CI job a CI system's deployment review approved; null exactly for a review in Iltero, which approves no one
    job."""

    @model_validator(mode="after")
    def _consistent(self) -> Approval:
        if (self.policy_version is not None) != (
            self.independence == "self_permitted_by_policy" or self.authorship == "author_permitted_by_policy"
        ):
            raise ValueError(
                "an approval names the policy version exactly when the policy permitted a self-approval or an "
                "approval by an author of the change"
            )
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
        check_reviewers_of_approval(self.reviewer_configuration, self.actor.provider, self.timestamp)
        return self


class EvaluatedSubject(StrictModel):
    """What an earlier evaluation was about: its kind and its key, the digest of its kind and its local identity."""

    kind: TargetKindValue
    """The kind of the subject the earlier evaluation was about."""
    key: Digest
    """The subject's key: the digest of its kind and its local identity, such as a resource's address in its unit, so
    one subject has one key in every record."""


# The engines an evaluation may name: this CLI's evaluator, a scanner whose results a scanner checks entry read, or none
# when no evaluator ran.
Engine = Literal["opa", "none"] | IacScannerTool
ENGINES = ("opa", "none", *IAC_SCANNER_TOOLS)


class Result(StrictModel):
    """What an earlier stage found for one assertion about one subject: the verdict its evaluators combined into, and
    the engine of each evaluator that reached it (``opa``, the Open Policy Agent (OPA) evaluator, a scanner, or ``none``
    when no evaluator ran), sorted, each once."""

    status: Status
    """The status the evaluators of an earlier stage combined into for one assertion and subject, such as ``pass`` or
    ``fail``."""
    decided_by: Annotated[list[Engine], Field(min_length=1, max_length=len(ENGINES))]
    """The engines of the evaluators that reached the status: ``opa``, the Open Policy Agent (OPA) evaluator; a
    scanner, such as ``checkov``; or ``none`` when no evaluator ran. Sorted, each once."""

    @model_validator(mode="after")
    def _engines_once_in_order(self) -> Result:
        if not sorted_unique(self.decided_by):
            raise ValueError("decided_by is sorted, each engine once")
        return self


class EarlierEvaluation(StrictModel):
    """The combined result of an earlier stage's evaluations of one assertion about one subject, as the server
    recorded it."""

    id: Identifier
    """The identifier of the earlier evaluation."""
    assertion: AssertionKey
    """The assertion that was evaluated, by its id and version."""
    stage: StageValue
    """The stage in which the evaluation took place."""
    subject: EvaluatedSubject
    """What the evaluation was about."""
    result: Result
    """The combined result of the evaluation."""
    checked_content: CheckedContent | None
    """The content the evaluation read; null exactly when the evaluation's stage reads no such content, such as at
    runtime."""
    observed_at: Timestamp
    """The time at which the server recorded the evaluation."""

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
    """The Git commit the CI system's identity named for the run."""
    ci_provider: CiSystem
    """The CI system the run ran on, such as ``github_actions``."""
    ci_instance: Identifier
    """The instance of the CI system, by its host name, such as ``github.com``."""
    repository_id: Identifier
    """The repository's id at the CI system, which does not change when the repository is renamed."""
    ci_run_id: Identifier
    """The identifier of the CI run, which is unique only within one instance of the CI system."""
    ci_run_attempt: Annotated[int, Field(ge=1, le=INT_MAX)]
    """The attempt number of the CI run, starting at 1."""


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
    """The name of the repository the CI system's identity named."""
    pipeline_definition: PipelineDefinition
    """The pipeline definition the CI run started from."""
    job_definition: PipelineDefinition
    """The pipeline definition the job's steps came from, which is the same as the pipeline definition when the job
    runs no shared one."""
    job_definition_admitted_by_protected_tag: AllowedPipelineDefinition | None
    """The entry of the environment's allowed pipeline definitions, read at a branch, by which the server admitted the
    job's definition read at a protected tag: the server's word that the Git host reported the tag protected and that
    the job's commit is on that branch. Null when the server admitted the definition by no such entry."""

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
    """The identifier of the transparency log that recorded the signature."""
    log_index: Annotated[int, Field(ge=0, le=INT_MAX)]
    """The position of the entry in the transparency log."""


class AttestationVerifier(StrictModel):
    """A program that checks attestations: its name and its version."""

    name: Identifier
    """The name of the program that checked the attestation."""
    version: Identifier
    """The version of the program that checked the attestation."""


class TrustRoot(StrictModel):
    """The trust root the server checked the signature against: its name and the digest of its contents."""

    name: Identifier
    """The name of the trust root the server checked the signature against."""
    digest: Digest
    """The digest of the contents of the trust root."""


class AttestationCheck(StrictModel):
    """The server's check of a build's attestation: the file it checked, what it checked it against, and when, so the
    check can be repeated."""

    attestation_digest: Digest
    """The digest of the attestation file the server checked; the server's word that it is the record's attestation."""
    trust_root: TrustRoot
    """The trust root the server checked the signature against."""
    verifier: AttestationVerifier
    """The program that checked the attestation, and its version."""
    verified_at: Timestamp
    """The time at which the server checked the attestation."""


class VerifiedAttestation(CiRunSource, AttestationCheck):
    """A build's attestation whose signature the server verified: what its signing certificate names, the image it
    is about, and what is needed to check the verification again.

    The commit, repository and run come from the certificate the CI system's identity was issued, never from the
    statement the job wrote.
    """

    outcome: Literal["verified"]
    """Always ``verified``, which tells a verified attestation apart from a refused or an unsent one."""
    image_digest: Digest
    """The image's own digest, the subject the server matched in the attestation."""
    predicate_type: ProvenancePredicateType
    """The type of provenance statement the attestation holds, such as ``https://slsa.dev/provenance/v1``."""
    issuer: CertificateValue
    """Who issued the CI identity token, as the signing certificate names it, such as
    ``https://token.actions.githubusercontent.com``."""
    source_ref: CertificateValue
    """The Git reference the run was for, as the signing certificate names it, such as ``refs/heads/main``."""
    signer_identity: CertificateValue
    """The workflow that signed, by its path and reference, as the signing certificate names it."""
    signer_commit: Commit
    """The Git commit the signing workflow file was at."""
    build_config: CertificateValue
    """The workflow the run started from, as the signing certificate names it."""
    signed_by_same_job: bool
    """Whether the job's own workflow signed, rather than a workflow separate from the job."""
    runner_environment: RunnerEnvironment
    """Where the job that signed ran: ``ci_hosted``, on the CI system's own runners; ``self_hosted``, on runners the CI
    system's user runs."""
    signed_at: Timestamp
    """The time at which the attestation was signed, no later than it was verified."""
    timestamp_source: Literal["transparency_log", "timestamp_authority"]
    """Where the signing time comes from: ``transparency_log``, a transparency log's entry; ``timestamp_authority``, a
    timestamp authority, which logs nothing."""
    log_entry: TransparencyLogEntry | None
    """The transparency log entry that recorded the signature; null exactly when a timestamp authority, which logs
    nothing, gave the signing time."""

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
    """Always ``refused``, which tells a refused attestation apart from a verified or an unsent one."""
    reason: AttestationRefusal
    """Why the server refused the attestation, such as ``signature_invalid``, its signature does not hold, or
    ``identity_mismatch``, its certificate names another CI identity than the run's."""


class AttestationNotSent(StrictModel):
    """No attestation was sent with the build."""

    outcome: Literal["not_sent"]
    """Always ``not_sent``: no attestation was sent with the build."""


AttestationOutcome = Annotated[
    VerifiedAttestation | RefusedAttestation | AttestationNotSent, Field(discriminator="outcome")
]


Approvals = Annotated[list[Approval], Field(max_length=MAX_SERVED_ITEMS)]
Evaluations = Annotated[list[EarlierEvaluation], Field(max_length=MAX_SERVED_ITEMS)]
