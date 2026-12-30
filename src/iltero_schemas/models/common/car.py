"""``CAR`` v1: the Change Assurance Record — what was checked about one change, against what, with which result.

A Change Assurance Record (CAR) is a framework-neutral record of the
evidence, the evaluations, the approvals, the deployment and the verification
after deployment for one change, or of the checks on one build of an artifact
that a later change deploys. It keeps where each piece
came from. A CAR records technical and process assurance results. A record says what was checked
and how it came out; it never establishes compliance with a framework.

One CAR describes one attempted change, whatever its outcome: deployed,
failed, stopped, refused before deployment, or a plan that changes nothing.
It is not a certificate of success. It exists even when an evaluation fails, and it
need not reach every stage.

A record does not vouch for itself: it names neither its own trust level nor
how it is bound together. How far a reader can trust it is for the verifier to
decide.

A record is read by whoever receives it, including a verifier running on
someone else's machine against a record they were handed. So every field it
carries is described here and nothing else is accepted: a reader validates
the document once and then works with values whose shape it knows, rather
than indexing untrusted JSON.

Two rules in this model carry weight beyond tidiness. Every path to a file the
record keeps is a **relative path inside the record's own directory**, and
every path to a file of the project is a relative path inside the project's
directory (``subject.project_directory``) — never absolute, never upwards — so
following one can never reach the rest of the reader's disk. And the record's
own claims about itself (the counts, the
statuses) are bounded here, so a reader can report what does not hold
instead of failing on a missing key.
"""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import Field, ValidationInfo, model_validator

from iltero_schemas.change_types.iac.change import IacChange
from iltero_schemas.change_types.iac.runtime_check import IacRuntimeCheck
from iltero_schemas.change_types.image.build import ImageBuild
from iltero_schemas.change_types.image.deploy import ImageDeploy
from iltero_schemas.change_types.image.scan import ExternalImageScan
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.base import API_VERSION as API_VERSION
from iltero_schemas.models.common.base import StageValue, StrictModel
from iltero_schemas.models.common.bundle import MAX_BUNDLE_ASSERTIONS
from iltero_schemas.models.common.commit_review import CommitReview
from iltero_schemas.models.common.coverage import Coverage, StageOutcome, Verdict
from iltero_schemas.models.common.declared_in import DeclaredIn
from iltero_schemas.models.common.event import AssuranceEvent, Bundle, Compiler
from iltero_schemas.models.common.evidence_status import EvidenceStatus
from iltero_schemas.models.common.excluded_from_stage import ExcludedFromStageList, check_excluded_from_stage
from iltero_schemas.models.common.fields import (
    MOST_STAGES_OF_AN_ACTIVITY,
    AssertionId,
    Digest,
    EnforcementMode,
    Identifier,
    RunOpenedBy,
    Timestamp,
    UnitName,
    Uuid,
    parse_timestamp,
)
from iltero_schemas.models.common.given_file_digests import check_given_file_digest_form
from iltero_schemas.models.common.member_paths import check_uploaded_paths
from iltero_schemas.models.common.provenance import check_provenance
from iltero_schemas.models.common.record_files import AssertionIndex, EventsFile, EvidenceRef
from iltero_schemas.models.common.record_subject import RecordSubject
from iltero_schemas.models.common.redaction import RedactionPolicyDocument, RedactionReport
from iltero_schemas.models.common.reference_time import ReferenceTime
from iltero_schemas.models.common.register_order import (
    REGISTER_OUT_OF_ORDER,
    REGISTER_REPEATS_A_PATH,
    has_a_repeated_path,
    is_in_register_order,
)
from iltero_schemas.models.common.served_exceptions import ServedExceptionsUsed
from iltero_schemas.models.common.server_held_parts import Approval, Approvals
from iltero_schemas.models.common.stages import change_digest_problems, check_structure, integrity_problems
from iltero_schemas.models.common.units_file import UnitsFile
from iltero_schemas.models.common.unknown_markers import NotReadByTheStage, NotSuppliedByTheServer
from iltero_schemas.models.iac.apply_job_details import ApplyJobDetails
from iltero_schemas.models.iac.postponed_checks import PostponedChecks
from iltero_schemas.models.iac.stage_scanners import Scanners

__all__ = [
    "CAR",
    "Execution",
    "ExecutionBundle",
    "ExecutionEvaluator",
    "FILES_PER_EVENT",
    "FILES_PER_STAGE",
    "KIND",
    "LOCAL_BUNDLE_WITH_SIGNING_KEYS_FILE",
    "MAX_EVENTS",
    "MAX_EVIDENCE_REFS",
    "OutOfScope",
    "OutOfScopeReason",
    "PATH_OF_TWO_DIGESTS",
    "PATH_OF_TWO_FILES",
    "RUNTIME_RECORD_LISTS_NO_EVENTS",
    "RecordMetadata",
    "RecordRun",
    "SERVER_BUNDLE_WITHOUT_SIGNING_KEYS_FILE",
    "SKIP_INTEGRITY_CHECKS",
    "StageRecord",
]

KIND = "ChangeAssuranceRecord"
# Validation context key, set to True (any other value is ignored): the model skips the integrity checks, which compare
# each value a reader can recompute (the change digest and the digests bound to it, the counts, the verdicts) with what
# it recomputes to, so the reader can report an edited value as an integrity failure rather than as a record it cannot
# read. With it set, the model no longer checks that the change digest is the change's, or that an approval is of this
# change. A reader that sets it must call ``integrity_problems`` (not only ``change_digest_problems``) and refuse to
# trust the record while it returns any problem. Every reader of a record, with or without this key, calls
# ``kept_file_problems.kept_file_problems`` with the files its stages kept, its trust set and its signature check, which
# makes every check, and trusts the record only when it returns no problem.
SKIP_INTEGRITY_CHECKS = "skip_integrity_checks"
# Why a record is refused when two entries of its evidence register name one file but different digests.
PATH_OF_TWO_DIGESTS = "no two entries of the evidence register name one file by different digests"
# Why a record is refused when two entries of its evidence register name one file of one digest but describe it apart.
PATH_OF_TWO_FILES = (
    "two entries of the evidence register that name one file name it by the same size, media type and canonicalization"
)
# A run of one unit: far more evaluations than a plan of a few thousand resources needs, and bounded,
# because a reader of a record re-reads a file per entry.
MAX_EVENTS = 100_000
# The files a record keeps for each event, at most: the input it was evaluated over, and the four files its assertion
# was compiled into (its document, its syntax tree, its Rego module and its compiled policy), since every assertion a
# stage was required to evaluate has an event.
FILES_PER_EVENT = 5
# The files a stage keeps besides those, more than any stage writes: its events file, assertion index, redacted input,
# redaction policy and scanner check mappings, and the files the pipeline gave it.
FILES_PER_STAGE = 256
# A record has one stage record for each stage of its activity: at most the most stages any activity has.
MAX_EVIDENCE_REFS = FILES_PER_EVENT * MAX_EVENTS + MOST_STAGES_OF_AN_ACTIVITY * FILES_PER_STAGE


# Why a reader that reads a record's listed events is refused a runtime check's record.
RUNTIME_RECORD_LISTS_NO_EVENTS = (
    "a runtime check's record lists no events: its evaluations are in the files its body lists"
)


class RecordRun(StrictModel):
    """The run the record belongs to: its id, and who opened it, the server or the tool on its own."""

    id: Uuid
    """The id of the run the record belongs to."""
    opened_by: RunOpenedBy
    """Who opened the run: ``server`` for a tracked run, ``local`` for a local run, which the Iltero CLI opened on its
    own."""


class ExecutionEvaluator(StrictModel):
    """The program that ran a stage's evaluations; the limits it ran each one under are on the events."""

    engine: Literal["opa"]
    """Always ``opa``, Open Policy Agent (OPA), the policy engine that ran the evaluations."""
    version: Identifier
    """The version of the Open Policy Agent (OPA) release that ran the evaluations."""
    digest: Digest
    """The digest of the Open Policy Agent (OPA) program file that ran the evaluations."""


# Why a record is refused when a stage that loaded the server's bundle names no signing keys file.
SERVER_BUNDLE_WITHOUT_SIGNING_KEYS_FILE = (
    "a stage that loads the server's bundle names the signing keys file it checked it against"
)
# Why a record is refused when a stage that loaded its project's own assertions names a signing keys file.
LOCAL_BUNDLE_WITH_SIGNING_KEYS_FILE = (
    "a stage that loads its project's own assertions checks no signature, so it names no signing keys file"
)


class ExecutionBundle(Bundle):
    """The bundle a stage loaded, named as an event names it, the allowlist its programs were built under, and the
    signing keys file the stage says it checked the bundle's signature against.

    ``signing_keys_file_digest`` is the digest of the signing keys file the stage says it read, which lists the keys it
    checked the bundle and any scanner check mapping descriptor against. It does not show that the file is the
    server's; a verifier checks the signature again under the file it holds itself. A stage that loads its project's
    own assertions checked no signature, so it is null there.
    """

    capabilities_digest: Digest
    """The digest of the Open Policy Agent (OPA) capabilities the bundle's modules were built under: the list of
    built-in functions a module may call."""
    signing_keys_file_digest: Digest | None
    """The digest of the signing keys file the stage says it checked the bundle's signature against, which does not show
    that the file is the server's; null for a stage that loaded its project's own assertions, which checks no
    signature."""

    @model_validator(mode="after")
    def _a_server_bundle_names_its_signing_keys_file(self) -> ExecutionBundle:
        if self.kind == "server" and self.signing_keys_file_digest is None:
            raise ValueError(SERVER_BUNDLE_WITHOUT_SIGNING_KEYS_FILE)
        if self.kind != "server" and self.signing_keys_file_digest is not None:
            raise ValueError(LOCAL_BUNDLE_WITH_SIGNING_KEYS_FILE)
        return self


class Execution(StrictModel):
    """What ran a stage's evaluations, or why nothing did. A stage may name the bundle it loaded although no evaluator
    ran, when its checks are decided by other means, such as a scanner's results."""

    evaluator: ExecutionEvaluator | None
    """The program that ran the stage's evaluations; null when none ran."""
    bundle: ExecutionBundle | None
    """The bundle of assertions the stage loaded; null when it loaded none."""
    reason: Identifier | None
    """A short code for why nothing ran the stage's evaluations, such as ``no_evaluator_available`` or
    ``no_assertion_required``; null when an evaluator ran."""
    detail: str | None
    """A sentence for a person that explains the reason nothing ran, such as which platform has no evaluator; null when
    the tool gives none."""

    @model_validator(mode="after")
    def _absent_together(self) -> Execution:
        if self.evaluator is not None and self.bundle is None:
            raise ValueError("a stage that ran an evaluator names the bundle it loaded")
        if (self.evaluator is None) != (self.reason is not None):
            raise ValueError("a stage that ran nothing says why, and one that ran gives no reason")
        return self


class StageRecord(StrictModel):
    """What one stage did: what ran it, under which limits, what it hid, what it wrote, and its own verdict."""

    stage: StageValue
    """The stage of the lifecycle this stage record is about."""
    observed_at: Timestamp
    """When the stage ran, by the clock of the machine the stage ran on."""
    reference_time: ReferenceTime
    """The time the stage used for every expiry or ordering comparison, and where it came from."""
    execution: Execution
    """What ran the stage's evaluations, or why nothing did."""
    enforcement_mode: EnforcementMode
    """The mode the stage's gate ran in: ``enforcing``, a stage that is not ``met`` stops the pipeline, unless its
    verdict is ``not_met`` only for failures that exceptions cover (``every_failure_excepted``); ``advisory``, the
    Iltero CLI lets a failed or undecided check pass, but never a check that was not made, an evaluator error, or a
    result other than ``pass`` or ``not_applicable`` of a check the stage enforces in advisory mode. Always
    ``enforcing`` at a stage after the deployment."""
    checks_enforced_in_advisory_mode: Annotated[list[AssertionId], Field(max_length=MAX_BUNDLE_ASSERTIONS)] | None
    """The ids of the checks the stage's gate stops on even in advisory mode, sorted, each once: every check the
    activity always enforces and, in a tracked run, any other the server enforces for the run; exactly the activity's
    in a local run; never one the stage lists as outside its activity. The same at every stage before the deployment;
    null at a stage after it."""
    approvals: Approvals | NotSuppliedByTheServer | NotReadByTheStage | None
    """The approvals the stage's evaluations read, each of the record's change or run, or the unknown marker the input
    held in their place; null at a stage whose input carries no approvals."""
    commit_review: CommitReview | NotSuppliedByTheServer | NotReadByTheStage | None
    """The commit review the stage's evaluations read from the server, or the unknown marker the input held in its
    place; null at a stage whose input carries no commit review."""
    apply_job_details: ApplyJobDetails | NotSuppliedByTheServer | None
    """What the server said about the job that applies an infrastructure change, as the stage's input carried it, or the
    unknown marker in its place: set at the pre-deploy stage of an infrastructure change in a tracked run; null at every
    other stage."""
    compiler: Compiler
    """The compiler that built the stage's policy modules: its version, and the version and digest of the installed
    contract package."""
    redaction: RedactionReport
    """What the stage's redaction hid, left unknown or exempted, by path and reason, never the values."""
    events: EventsFile | None
    """The file the stage wrote its evaluations to; null at the runtime stage of a runtime check, which keeps its
    evaluations in numbered files beside the record."""
    assertions: AssertionIndex
    """The index file of the assertions the stage compiled: where it sits in the record's directory, its digest and how
    many assertions it lists."""
    excluded_assertions: ExcludedFromStageList
    """The assertions the stage loaded that its activity does not evaluate, sorted by id, each once, as the tool that
    wrote the record lists them; empty when the stage loaded none or evaluates every one. No evaluation of the record
    names one."""
    scanners: Scanners | None
    """The scanner reports the stage was given and the scanner check mappings it read their results with; null for a
    stage that was given no scanner report and requires none, and for a runtime stage whose pipeline said the scanner
    wrote no report."""
    served_exceptions: ServedExceptionsUsed | None
    """The exceptions the server served the stage and the failed results they cover, at the one stage of a tracked run
    where its activity applies served exceptions, even when the server served none; null at every other stage and in a
    local run."""
    values_known_after_deployment: Literal["block", "postpone"] | None
    """What the plan stage's gate does with a check that read a value the plan knows only after the deployment:
    ``block`` stops on it, ``postpone`` postpones it until after the deployment; null at every other stage."""
    postponed_checks: PostponedChecks | None
    """The checks the plan stage postponed until after the deployment; set exactly when the stage postpones such checks,
    null otherwise."""
    resource_redaction: RedactionReport | None
    """What the post-verify stage redacted of the values after the apply that the checks it settles read; null at every
    other stage, and at a post-verify stage that settles none."""
    coverage: Coverage
    """The counts every verdict of the stage is read against."""
    verdict: Verdict
    """The stage's own verdict, which follows from its counts: ``met``, ``not_met``, ``undecided`` or ``incomplete``,
    with its reason."""
    evidence_status: EvidenceStatus
    """Whether the evidence behind the stage's verdict is whole or has gaps, with every reason it has gaps."""

    @model_validator(mode="after")
    def _excluded_assertions_sorted_once(self) -> StageRecord:
        check_excluded_from_stage(self.excluded_assertions)
        return self

    @model_validator(mode="after")
    def _clock_time_is_when_it_was_observed(self) -> StageRecord:
        if self.reference_time.source == "runner_clock" and parse_timestamp(
            self.reference_time.value
        ) != parse_timestamp(self.observed_at):
            raise ValueError("a stage that reads its runner's clock uses the time it observed")
        return self

    @property
    def outcome(self) -> StageOutcome:
        return StageOutcome(coverage=self.coverage, verdict=self.verdict, evidence_status=self.evidence_status)

    @property
    def listed_approvals(self) -> list[Approval]:
        """The approvals the stage lists: none when it keeps the unknown marker or its input carries no approvals."""
        return self.approvals if isinstance(self.approvals, list) else []


# Why a stage of the lifecycle is not in a record's scope.
OutOfScopeReason = Literal["project_config", "environment_policy", "not_supported", "needs_the_server"]


class OutOfScope(StrictModel):
    """A stage of the lifecycle the record does not expect, and why.

    ``project_config``: the project declared it out of scope, in the file
    ``declared_in`` names.
    ``environment_policy``: the policy of the environment does not require it, so only a record of a tracked run says
    so; the record does not name the policy, which the server holds.
    ``not_supported``: the tool that wrote the record cannot run that stage.
    ``needs_the_server``: the stage reads what only the server supplies in a tracked run, and the record is of a local
    run.

    Which stages each reason may leave out is fixed by the record's activity.
    """

    stage: StageValue
    """The stage of the lifecycle that the record does not expect."""
    reason: OutOfScopeReason
    """Why the stage is not expected: ``project_config``, the project declared it out of scope; ``environment_policy``,
    the environment's policy does not require it, in a tracked run only; ``not_supported``, the tool that wrote the
    record does not run that stage; ``needs_the_server``, the stage reads what only the server supplies, and the run is
    a local run."""
    declared_in: DeclaredIn | None
    """The file in which the project declared the stage out of scope; set exactly when the reason is ``project_config``,
    null otherwise."""

    @model_validator(mode="after")
    def _declared(self) -> OutOfScope:
        if (self.reason == "project_config") != (self.declared_in is not None):
            raise ValueError("a stage the project left out names the file that says so, and only such a stage")
        return self


class RecordMetadata(StrictModel):
    """The record's fixed values: its id."""

    uuid: Uuid
    """The id of the record."""


class CAR(StrictModel):
    """One record, for one unit of one run."""

    api_version: Literal["iltero.com/v1"] = Field(alias="apiVersion")
    """Always ``iltero.com/v1``, the version of the document format."""
    kind: Literal["ChangeAssuranceRecord"]
    """Always ``ChangeAssuranceRecord``, which tells this document apart from the contract's other documents."""
    metadata: RecordMetadata
    """The record's fixed values, which hold the record's id."""
    run: RecordRun
    """The run the record belongs to and who opened it."""
    unit: UnitName
    """The name of the unit the record is for; one the project's units file declares, when the project has one."""
    subject: RecordSubject
    """What the record is about: the change, in an environment, of one unit, from one commit, and where the project
    sits in its repository."""
    change: Annotated[
        IacChange | IacRuntimeCheck | ImageBuild | ImageDeploy | ExternalImageScan, Field(discriminator="activity")
    ]
    """The change the record is about: the body of its activity, told apart by its ``activity`` value."""
    units_file: UnitsFile | None
    """The project's units file; null for a project that declares none."""
    redaction_policy: RedactionPolicyDocument
    """The redaction policy every stage ran: its id, its version and the project's own paths. The built-in rules are not
    written out. A reader takes them from the contract release that gives this policy the digest each stage names."""
    stages: dict[StageValue, StageRecord]
    """The record of each stage that has reported, by stage."""
    events: Annotated[list[AssuranceEvent], Field(max_length=MAX_EVENTS)] | None
    """Every evaluation of the record, grouped by stage in the order the stages run and, within a stage, in order of
    assertion id, version, document digest, subject key and evaluator; null for a runtime check's record, whose
    evaluations are in the files its body lists."""
    coverage: Coverage
    """The counts the record's verdict is read against."""
    verdict: Verdict
    """The record's verdict: the verdict of the stage whose verdict ranks first, such as ``not_met`` over
    ``incomplete``, naming that stage."""
    evidence_status: EvidenceStatus
    """Whether the evidence behind the record's verdict is whole or has gaps, with every reason it has gaps."""
    all_expected_stages_reported: bool
    """Whether every stage the record expects has reported: true exactly when the reported stages are the expected
    ones."""
    expected_stages: Annotated[list[StageValue], Field(max_length=len(Stage))]
    """The stages the record expects to report, each once, in the order they run, starting at its activity's first
    stage."""
    out_of_scope: Annotated[list[OutOfScope], Field(max_length=len(Stage))]
    """Every stage of the lifecycle the record does not expect, each with the reason; with the expected stages, they
    name every stage of the lifecycle once."""
    evidence_refs: Annotated[list[EvidenceRef], Field(max_length=MAX_EVIDENCE_REFS)]
    """The register of every file the record keeps, sorted by path and, within one path, by name; no two entries share a
    name, and two entries for one path name the same file."""

    @property
    def outcome(self) -> StageOutcome:
        return StageOutcome(coverage=self.coverage, verdict=self.verdict, evidence_status=self.evidence_status)

    @property
    def listed_events(self) -> list[AssuranceEvent]:
        """The evaluations the record lists. A runtime check's record lists none (its ``events`` is null): its
        evaluations are in the files its body lists, so a reader that gets here with one has missed that."""
        if self.events is None:
            raise ValueError(RUNTIME_RECORD_LISTS_NO_EVENTS)
        return self.events

    @property
    def events_if_listed(self) -> list[AssuranceEvent]:
        """The evaluations the record lists, none for a runtime check's record. Only a check that has nothing to say
        of a runtime check's evaluations reads them this way; every other one reads its rows or its files
        (``tests/common/test_runtime_event_readers.py`` says which, for each reader)."""
        return [] if self.events is None else self.events

    @model_validator(mode="after")
    def _consistent(self, info: ValidationInfo) -> CAR:
        # A record package keeps a file by its digest, so two entries may name one path: then they name one file.
        by_path: dict[str, tuple[object, ...]] = {}
        for ref in self.evidence_refs:
            file = (ref.digest, ref.size_bytes, ref.media_type, ref.canonicalization)
            known = by_path.setdefault(ref.path, file)
            if known[0] != file[0]:
                raise ValueError(PATH_OF_TWO_DIGESTS)
            if known != file:
                raise ValueError(PATH_OF_TWO_FILES)
        paths = [ref.path for ref in self.evidence_refs]
        if not is_in_register_order(self.evidence_refs, lambda ref: (ref.path, ref.ref_id)):
            raise ValueError(REGISTER_OUT_OF_ORDER)
        ref_ids = [ref.ref_id for ref in self.evidence_refs]
        if len(set(ref_ids)) != len(ref_ids):
            raise ValueError("no two entries of the evidence register share a name")
        checks_integrity = (info.context or {}).get(SKIP_INTEGRITY_CHECKS) is not True
        if self.units_file is not None and self.unit not in self.units_file.names:
            raise ValueError("the record's unit is one of the units its units file declares")
        # Approvals bind to the change digest, so a reader that checks integrity is refused on it first.
        if checks_integrity:
            _raise_first(change_digest_problems(self))
        check_structure(self)
        if self.all_expected_stages_reported != (set(self.stages) == {Stage(stage) for stage in self.expected_stages}):
            raise ValueError("all_expected_stages_reported is true exactly when every expected stage has reported")
        if self.subject.unit != self.unit:
            raise ValueError("the record's subject is its own unit")
        check_provenance(self)
        check_given_file_digest_form(self)
        if checks_integrity:
            # A record as uploaded cites its files inside its unit's folder; a packaged one cites package-root paths.
            check_uploaded_paths(self)
            if has_a_repeated_path(paths):
                raise ValueError(REGISTER_REPEATS_A_PATH)
            _raise_first(integrity_problems(self))
        return self


def _raise_first(problems: list[tuple[str, str]]) -> None:
    if problems:
        raise ValueError(" ".join(problems[0]))
