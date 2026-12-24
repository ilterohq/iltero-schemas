"""What a verification report says about the record's trust: the level the verifier assigns it, the key that signed
the run statement it rests on, and what the verifier found reading that statement with the record.

A record names no trust level of its own: the verifier assigns one. ``policy_enforced`` means a run statement the
verifier checked, signed by a trusted key of the server that opened the run, lists the record as one the server
accepted, and the record differs from it in nothing. Every other record is ``self_attested``: the record's own word.
A statement that is given but does not verify, or that does not hold for the record, is a problem the report lists,
never a quiet fall back to a lower level.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Annotated, Literal

from pydantic import AfterValidator, Field, model_validator

from iltero_schemas.models.common.accepted_record import ScannerResultsCounted
from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.fields import RUN_STAGES, Digest, ReasonCode, RunStage, Timestamp, plain_text
from iltero_schemas.models.common.kept_file_storage import KeptFileStorage, KeptFileStorageSetting
from iltero_schemas.models.common.replacement import KeyId
from iltero_schemas.models.common.run_end import (
    LatestAttemptAsRead,
    RunEnding,
    RunEndingReason,
    check_ending_and_reading,
)
from iltero_schemas.models.common.run_settings import RunSettings
from iltero_schemas.models.common.run_settings_values import ExceptionsApprovedByTheRunStarter
from iltero_schemas.models.common.run_statement import (
    ACCEPTED_LISTINGS,
    CI_JOB_OF_THE_EVALUATION_INPUTS,
    RecordListing,
    RunStatementReissueReason,
)
from iltero_schemas.models.common.run_statement_gaps import UploadBudgetExceeded
from iltero_schemas.models.common.run_statement_server_parts import ServedPartDigests
from iltero_schemas.models.common.verification_states import (
    BUNDLE_SIGNATURE_CHECKED,
    INTEGRITY_FAILED,
    REFUSED_BY_SERVER,
    RUN_STATEMENT,
    RUNTIME_FILES_NOT_GIVEN,
    Result,
)
from iltero_schemas.statement.reasons import (
    ANOTHER_RUN,
    POLICY_RESULTS_REFUSALS,
    RECORD_DIFFERENCES,
    RECORD_NOTES,
    RECORD_REFUSED_BY_THE_SERVER,
    RUN_STATEMENT_DOES_NOT_HOLD,
    SCANNER_RESULTS_REFUSALS,
)
from iltero_schemas.trust.operator import MAX_OPERATOR_NAME_LENGTH, ListedIn

__all__ = [
    "AssignedTrustLevel",
    "COMPARED_PART_NAMES",
    "ComparedPartName",
    "NO_STATEMENT_REASONS",
    "OTHER_RECORDS_NOT_GIVEN",
    "OTHER_RECORD_WRONG_FILE",
    "OperatorName",
    "PartNotCompared",
    "RECORDS_OF_THE_UNIT_DISAGREE",
    "ReportedReplacement",
    "ReportedRunEnd",
    "RunStatementFindings",
    "STATEMENT_PROBLEMS",
    "STATEMENT_PROBLEM_MAX_LENGTH",
    "Sentence",
    "StatementFinding",
    "StatementTrustRoot",
    "TRUST_LEVEL_RESULTS",
    "TrustLevel",
    "WITH_A_PROBLEM_REASONS",
    "trust_level_problem",
]

TrustLevel = Literal["policy_enforced", "self_attested"]
RECORDS_OF_THE_UNIT_DISAGREE = "records_of_the_unit_disagree"
OTHER_RECORD_WRONG_FILE = "other_record_wrong_file"
OTHER_RECORDS_NOT_GIVEN = "other_records_not_given"
# The trust level a verifier assigns a record, each with its reason. run_statement: a run statement that verified lists
# the record as one the server accepted (the record that counts, or an earlier copy, for the stages it holds), and the
# record differs from it in nothing. run_opened_locally: the tool opened the run, so no server signs for it.
# no_statement_given: the record says the server opened the run, and no run statement was given. refused_by_server: the
# run statement lists the record as one the server refused. not_checked_by_the_server: the run statement lists the
# record as one the server received and could not check. When it lists the same bytes both ways, the entry at the
# record's own unit and latest stage decides, and a refusal when neither is there (``record_listing.gap_listing``).
# run_statement_does_not_hold: the statement given does not verify, or does not hold for this record; the report lists
# why. integrity_failed: the record and the files it cites do not hold together, so whatever a statement says of it,
# nothing it says of itself is taken.
# runtime_files_not_given: a file of a runtime check the record lists is not given and the run statement, if one is
# given, accepts the record, so the record is not verified. When the files not given are the only problem and the
# statement does not accept the record, the reason is the statement's own (refused_by_server,
# not_checked_by_the_server or run_statement_does_not_hold).
# records_of_the_unit_disagree: the record disagrees with another record of its unit and run the verifier was given
# (``unit_records`` lists where; ``UnitRecordsFinding.fails_the_record`` decides). When a run statement verified, only a
# disagreement between two records that each count at a stage of the unit fails the record, and so does a fixed part
# that differs between two records the statement accepted; with none, any disagreement the record is part of fails it.
# Any other disagreement stays a finding of the report. A reason that already
# says the record itself does not hold wins: integrity_failed, then the run statement's own refused_by_server,
# not_checked_by_the_server and run_statement_does_not_hold. Otherwise this reason replaces run_statement,
# run_opened_locally, no_statement_given and runtime_files_not_given: a disagreement that was found is a problem the
# report states, which a file not given only leaves undecided.
# other_record_wrong_file: the verifier was required to compare every record the run statement lists as accepted
# for the unit, and for one of them it was given a file that is not that record (``unit_records`` names the records).
# It is a problem like a disagreement and wins over the same reasons, but not over a reason that already says the
# record itself does not hold or a disagreement.
# other_records_not_given: the verifier was required to compare every accepted record, the run statement accepts the
# record, nothing fails it, and some accepted record of the unit was not given or was left unread (``unit_records``
# names them), so the record is not policy_enforced. It comes after runtime_files_not_given; the lists of records not
# given and not read are filled whatever reason comes first.
TRUST_LEVEL_RESULTS: frozenset[tuple[TrustLevel, str]] = frozenset(
    {
        ("policy_enforced", "run_statement"),
        ("self_attested", "run_opened_locally"),
        ("self_attested", "no_statement_given"),
        ("self_attested", "refused_by_server"),
        ("self_attested", "not_checked_by_the_server"),
        ("self_attested", "run_statement_does_not_hold"),
        ("self_attested", "integrity_failed"),
        ("self_attested", "runtime_files_not_given"),
        ("self_attested", RECORDS_OF_THE_UNIT_DISAGREE),
        ("self_attested", OTHER_RECORD_WRONG_FILE),
        ("self_attested", OTHER_RECORDS_NOT_GIVEN),
    }
)
# Long enough for a sentence about what a comparison found.
STATEMENT_PROBLEM_MAX_LENGTH = 1024
# The differences a report lists as problems: every one but a refusal, which the integrity property and the trust
# level report instead.
STATEMENT_PROBLEMS = RUN_STATEMENT_DOES_NOT_HOLD | (RECORD_DIFFERENCES - {RECORD_REFUSED_BY_THE_SERVER})
Sentence = Annotated[str, Field(min_length=1, max_length=STATEMENT_PROBLEM_MAX_LENGTH), AfterValidator(plain_text)]
OperatorName = Annotated[str, Field(min_length=1, max_length=MAX_OPERATOR_NAME_LENGTH), AfterValidator(plain_text)]


class AssignedTrustLevel(StrictModel):
    """The trust level the verifier assigns the record, and why: one of the fixed pairs of a level and a reason that the
    contract defines."""

    level: TrustLevel
    """The trust level the verifier gives the record: ``policy_enforced``, a run statement that verified lists the
    record as accepted and the record differs from it in nothing; ``self_attested``, the record's own word."""
    reason: str
    """Why the verifier gave the level, as one of the fixed reasons that go with it, such as ``run_statement`` or
    ``run_opened_locally``."""

    @model_validator(mode="after")
    def _known(self) -> AssignedTrustLevel:
        if (self.level, self.reason) not in TRUST_LEVEL_RESULTS:
            raise ValueError("a trust level is one a verifier assigns, with one of its reasons")
        return self


class StatementTrustRoot(StrictModel):
    """The key that signed the run statement, the file of the trust set that lists it (``iltero``, the file the contract
    package ships, or ``operator``, an operator's trust file the reader gave), the operator's name when an operator's
    file lists it (null otherwise), and the digest of the trust data the reader checked against: the digest of Iltero's
    file alone, or, with an operator's file too, the digest of the sorted list of the two files' digests."""

    key_id: KeyId
    """The id of the key that signed the run statement."""
    listed_in: ListedIn
    """The trust file that lists the key: ``iltero``, the file the contract package ships; ``operator``, an
    operator's trust file the reader gave."""
    operator: OperatorName | None
    """The operator's name when an operator's trust file lists the key; null otherwise."""
    trust_data_digest: Digest
    """The digest of the trust data the reader checked the key against."""

    @model_validator(mode="after")
    def _operator_named(self) -> StatementTrustRoot:
        if (self.operator is not None) != (self.listed_in == "operator"):
            raise ValueError("a trust root names an operator exactly when an operator's trust file lists its key")
        return self


class StatementFinding(StrictModel):
    """One thing reading the run statement found: its reason code and a sentence."""

    reason: ReasonCode
    """The reason code of the finding: why the run statement was refused, how it differs from the record, or a note
    from comparing them."""
    sentence: Sentence
    """A plain sentence saying what was found."""


class ReportedRunEnd(StrictModel):
    """How the run ended, as its statement says: closed or abandoned, why, when by the server's clock, how many units
    the run was held to (0 for a run that held none, which accepted no record), how many results it required that no
    accepted record answered, how many expected stages accepted no record, how many documents its stages were to send
    beside their records the server never accepted, how many records it received and could not check, and the upload
    that exceeded the run's upload budget (its stage, unit, when the server received it and the digest of the bytes
    received; null when no upload did). The server refused that upload and every later upload of the run, and listed
    none of them. ``latest_attempt_as_read`` is the server's reading of the CI run's latest attempt, copied from the
    statement; null for a run that ended without one. ``exceptions_approved_by_the_run_starter`` is the run's setting
    for an exception approved by the person who started the run, as the settings the run statement signs give it; null
    for a run whose activity applies no served exception. ``kept_file_storage`` is the state of the storage of the run's
    kept files when the run opened, with its problem when it was not attested and the server's latest check of it, as
    the statement signs it. ``when_kept_file_storage_is_not_attested`` is the run's setting for a storage that is not
    attested or when no storage is connected, with where it came from."""

    ending: RunEnding
    """How the run ended: ``closed`` or ``abandoned``."""
    ending_reason: RunEndingReason
    """Why the run ended the way it did, as one of a fixed list of reasons, such as ``completed`` or ``idle``."""
    latest_attempt_as_read: LatestAttemptAsRead | None
    """How the server read the latest attempt of the run's CI run when it ended the run, copied from the statement;
    null for a run that ended without a reading."""
    ended_at: Timestamp
    """When the run ended, by the server's clock."""
    units: Annotated[int, Field(ge=0)]
    """How many units the run was held to; 0 for a run that held none, which accepted no record."""
    unanswered_results: Annotated[int, Field(ge=0)]
    """How many results the run required that no accepted record answered."""
    stages_never_accepted: Annotated[int, Field(ge=0)]
    """How many stages the run expected at which the server accepted no record."""
    documents_never_accepted: Annotated[int, Field(ge=0)]
    """How many documents the stages were to send beside their records that the server never accepted."""
    records_not_checked: Annotated[int, Field(ge=0)]
    """How many records the server received and could not check."""
    upload_budget_exceeded: UploadBudgetExceeded | None
    """The upload that went over the run's upload budget: its stage, its unit, when the server received it and the
    digest of the bytes received; null when no upload did. The server refused it and every later upload of the
    run."""
    exceptions_approved_by_the_run_starter: ExceptionsApprovedByTheRunStarter | None
    """What the run's settings say the server does with a served exception approved by the person who started the
    run: ``recorded`` or ``refused``; null for a run whose activity applies no served exception."""
    kept_file_storage: KeptFileStorage
    """The state of the storage of the run's kept files when the run opened: ``attested``, ``not_attested`` with its
    problem, or ``no_storage``. When it is not ``attested``, nothing shows that the storage for the run's kept
    files keeps files where they cannot be deleted before the retention period ends; a copy of a kept file can still be
    checked against the digest its record names."""
    when_kept_file_storage_is_not_attested: KeptFileStorageSetting
    """What the run's settings say to do when the storage is not attested or no storage is connected, and where that
    came from; a run that opened under ``run_refused`` has an attested storage."""

    @model_validator(mode="after")
    def _ending_agrees_with_its_reason_and_reading(self) -> ReportedRunEnd:
        check_ending_and_reading(self.ending, self.ending_reason, self.latest_attempt_as_read)
        return self


class ReportedReplacement(StrictModel):
    """What a re-issued run statement says it replaces, in the server's signed words: the digest of the statement it
    replaces and the id of the key that signed it, why the server re-issued it, and when, by the server's clock."""

    digest: Digest
    """The digest of the replaced run statement: the sha256 digest of its payload."""
    key_id: KeyId
    """The id of the key that signed the replaced run statement."""
    reason: RunStatementReissueReason
    """Why the server re-issued the run statement, such as ``signing_key_revoked``."""
    reissued_at: Timestamp
    """When the server re-issued the statement, by the server's clock."""


# The parts a record may not be compared on, by stage: the parts a run statement signs for a stage, by their names in
# ``ServedPartDigests``, in its order, then the CI job the stage's evaluation inputs name.
ComparedPartName = Literal[
    "approvals",
    "commit_review",
    "served_exceptions",
    "apply_job_details",
    "evaluations",
    "attestation_outcome",
    "ci_job_of_the_evaluation_inputs",
]
COMPARED_PART_NAMES: tuple[str, ...] = (*ServedPartDigests.model_fields, CI_JOB_OF_THE_EVALUATION_INPUTS)


class PartNotCompared(StrictModel):
    """A part the run statement signs for a stage that the verifier could not compare: the record keeps no copy of it
    (it keeps a marker or nothing), or, for ``ci_job_of_the_evaluation_inputs``, a kept evaluation input of the stage
    is not given or cannot be read. The stage, and the part's name: the name the run statement
    gives the served part, or ``ci_job_of_the_evaluation_inputs``."""

    stage: RunStage
    """The stage of the run the part belongs to."""
    part: ComparedPartName
    """The part the run statement signs that could not be compared with the record: ``approvals``,
    ``commit_review``, ``served_exceptions``, ``apply_job_details``, ``evaluations``, ``attestation_outcome``, or
    ``ci_job_of_the_evaluation_inputs``, the CI job the stage's evaluation inputs name."""


class RunStatementFindings(StrictModel):
    """What the verifier found reading the run statement it was given with the record.

    ``digest`` is the statement's digest (the SHA-256 digest of its payload), ``listed_as`` how it lists the record and
    ``run`` how the run ended; all three are null when the statement did not verify, and ``run`` is null too for the
    statement of another run, whose ending is not that of the record's run. ``problems`` are why it does not verify (one
    reason the statement is refused, such as ``signature_invalid``) or every way it does not hold for the record (every
    difference the comparison of the statement with the record finds but a refusal), ``notes`` what the comparison says
    that is not a problem, and ``not_compared`` the parts the statement signs that the record keeps no copy of, by stage
    in the order of the lifecycle, then part in the order ``approvals``, ``commit_review``, ``served_exceptions``,
    ``apply_job_details``, ``evaluations``, ``attestation_outcome``, ``ci_job_of_the_evaluation_inputs``, each once;
    empty when the statement did not verify.
    ``replaces`` is what a re-issued statement that verified replaces, and null for any other statement; a re-issue
    neither raises nor lowers the record's trust level. ``settings`` are what the server held the run to, as the
    statement signs them, only when the statement holds for the record (the trust level is ``policy_enforced``); null
    otherwise, so a reader never takes a setting from a statement that does not hold for the record.
    """

    digest: Digest | None
    """The run statement's digest, the sha256 digest of its payload; null when the statement did not verify."""
    listed_as: RecordListing | None
    """How the statement lists the record, such as ``subject``, ``refused`` or ``not_listed``; null when the statement
    did not verify."""
    scanner_results_counted: ScannerResultsCounted | None
    """What the statement says of the server's counting of the record's scanner results (``counted``,
    ``no_scanner_results`` or ``not_counted_for_this_activity``), copied from the statement's entry for the record; null
    when the statement did not verify or has no entry for the record."""
    run: ReportedRunEnd | None
    """How the run ended, as the statement says; null when the statement did not verify or is the statement of
    another run."""
    replaces: ReportedReplacement | None
    """What a re-issued statement that verified replaces; null for any other statement."""
    settings: RunSettings | None
    """What the server held the run to, as the statement signs it; set only when the statement holds for the record
    and the trust level is ``policy_enforced``, null otherwise."""
    problems: list[StatementFinding]
    """Why the statement does not verify, as exactly one finding, or every way it does not hold for the record."""
    notes: list[StatementFinding]
    """What the comparison of the statement with the record says that is not a problem."""
    not_compared: Annotated[list[PartNotCompared], Field(max_length=len(RUN_STAGES) * len(COMPARED_PART_NAMES))]
    """The parts the statement signs for a stage that could not be compared with the record, because the record keeps
    no copy of them or a kept evaluation input is not given or cannot be read; by stage in lifecycle order, then by
    part, each once. Empty when the statement did not verify."""

    @model_validator(mode="after")
    def _consistent(self) -> RunStatementFindings:
        verified = self.digest is not None
        reasons = [problem.reason for problem in self.problems]
        of_another_run = ANOTHER_RUN in reasons
        if (self.listed_as is not None) != verified or (self.run is not None) != (verified and not of_another_run):
            raise ValueError(
                "a run statement that verified names its digest, how it lists the record and, unless it is the "
                "statement of another run, how the run ended"
            )
        if self.scanner_results_counted is not None and not verified:
            raise ValueError(
                "a run statement's findings say how the server counted scanner results only when it verified"
            )
        if self.replaces is not None and not verified:
            raise ValueError("a run statement's findings name what it replaces only when it verified")
        if not verified and (len(reasons) != 1 or reasons[0] not in RUN_STATEMENT_DOES_NOT_HOLD):
            raise ValueError("a run statement that did not verify has exactly one problem, why it does not hold")
        if verified and not set(reasons) <= STATEMENT_PROBLEMS - RUN_STATEMENT_DOES_NOT_HOLD:
            raise ValueError("the problems of a run statement that verified are differences from the record")
        if not {note.reason for note in self.notes} <= RECORD_NOTES:
            raise ValueError("a run statement's notes are notes of a record comparison")
        keys = [(RUN_STAGES.index(part.stage), COMPARED_PART_NAMES.index(part.part)) for part in self.not_compared]
        if not verified and keys:
            raise ValueError("a run statement that did not verify names no part it could not compare")
        if not all(earlier < later for earlier, later in zip(keys, keys[1:], strict=False)):
            raise ValueError(
                "a run statement's parts not compared are named each once, by stage in the order of the lifecycle, "
                "then part"
            )
        return self


# The trust level reasons of a record read with no run statement, and those a statement with a problem may give.
NO_STATEMENT_REASONS = frozenset({"run_opened_locally", "no_statement_given"})
WITH_A_PROBLEM_REASONS = frozenset(
    {
        "run_statement_does_not_hold",
        "refused_by_server",
        "not_checked_by_the_server",
        "integrity_failed",
        RECORDS_OF_THE_UNIT_DISAGREE,
        OTHER_RECORD_WRONG_FILE,
    }
)


def trust_level_problem(
    level: AssignedTrustLevel,
    root: StatementTrustRoot | None,
    found: RunStatementFindings | None,
    results: Mapping[str, Result],
) -> str | None:
    """Why the trust level, the trust root, the run statement's findings and the property ``results`` of one report
    conflict, or None when they agree. What the report says of the other records of the unit is checked apart
    (``report_trust_unit_records``)."""
    integrity = results["integrity"]
    reason = level.reason
    verified = found is not None and found.digest is not None
    problems = found is not None and bool(found.problems)
    policy_enforced = level.level == "policy_enforced"
    accepted_without_problem = verified and found is not None and found.listed_as in ACCEPTED_LISTINGS and not problems
    signed = [
        name for name, result in results.items() if result[0] == "verified" and result != BUNDLE_SIGNATURE_CHECKED
    ]
    rules = (
        ((root is not None) == verified, "a report names a trust root exactly when a run statement verified"),
        (
            reason not in NO_STATEMENT_REASONS or found is None,
            f"a record whose trust level reason is {reason} was given no run statement",
        ),
        (
            not problems or reason in WITH_A_PROBLEM_REASONS - {RECORDS_OF_THE_UNIT_DISAGREE, OTHER_RECORD_WRONG_FILE},
            "a run statement with a problem gives a trust level whose reason says so",
        ),
        (
            reason != "run_statement_does_not_hold" or problems,
            "a run statement that does not hold has a problem the report lists",
        ),
        (
            reason != "refused_by_server" or (found is not None and found.listed_as == "refused"),
            "a record whose trust level reason is refused_by_server is one the run statement lists as refused",
        ),
        (
            reason != "not_checked_by_the_server" or (found is not None and found.listed_as == "not_checked"),
            "a record whose trust level reason is not_checked_by_the_server is one the run statement lists as not "
            "checked",
        ),
        (
            integrity == RUNTIME_FILES_NOT_GIVEN or (reason == "refused_by_server") == (integrity == REFUSED_BY_SERVER),
            "a record's integrity failed as refused_by_server exactly when its trust level reason is refused_by_server",
        ),
        (
            (reason == "integrity_failed") == (integrity == INTEGRITY_FAILED),
            "a record's integrity failed on its files exactly when its trust level reason is integrity_failed",
        ),
        (
            reason != "runtime_files_not_given" or found is None or accepted_without_problem,
            "a record whose trust level reason is runtime_files_not_given was given no run statement, or one that "
            "verified, lists the record as accepted and has no problem",
        ),
        (
            (reason == "runtime_files_not_given")
            or integrity != RUNTIME_FILES_NOT_GIVEN
            or reason
            in (
                "refused_by_server",
                "not_checked_by_the_server",
                "run_statement_does_not_hold",
                RECORDS_OF_THE_UNIT_DISAGREE,
                OTHER_RECORD_WRONG_FILE,
            ),
            "a record's integrity could not be decided for want of its files only when its trust level reason is "
            "runtime_files_not_given, records_of_the_unit_disagree, other_record_wrong_file, or the run "
            "statement's own: refused_by_server, not_checked_by_the_server or run_statement_does_not_hold",
        ),
        (
            reason != "runtime_files_not_given" or integrity == RUNTIME_FILES_NOT_GIVEN,
            "a record whose trust level reason is runtime_files_not_given has its integrity not decided for want of "
            "its files",
        ),
        (
            not policy_enforced or (found is not None and found.listed_as in ACCEPTED_LISTINGS),
            "a policy_enforced record is one a run statement that verified lists as accepted",
        ),
        (
            (integrity == RUN_STATEMENT) == policy_enforced,
            "a record's integrity is verified by a run statement exactly when its trust level is policy_enforced",
        ),
        (
            (found is not None and found.settings is not None) == policy_enforced,
            "a report shows a run statement's settings exactly when its trust level is policy_enforced",
        ),
        (not signed or policy_enforced, "a property is verified by a run statement only for a policy_enforced record"),
        (
            results["policy_results"][1] not in POLICY_RESULTS_REFUSALS or reason == "refused_by_server",
            "a record's policy results failed with a refusal only when its trust level reason is refused_by_server",
        ),
        (
            results["scanner_reports"][1] not in SCANNER_RESULTS_REFUSALS or reason == "refused_by_server",
            "a record's scanner reports failed with a refusal only when its trust level reason is refused_by_server",
        ),
    )
    return next((message for holds, message in rules if not holds), None)
