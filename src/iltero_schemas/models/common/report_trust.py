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

from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.fields import RUN_STAGES, Digest, ReasonCode, RunStage, Timestamp, plain_text
from iltero_schemas.models.common.replacement import KeyId
from iltero_schemas.models.common.run_end import (
    LatestAttemptAsRead,
    RunEnding,
    RunEndingReason,
    check_ending_and_reading,
)
from iltero_schemas.models.common.run_statement import (
    ACCEPTED_LISTINGS,
    CI_JOB_OF_THE_EVALUATION_INPUTS,
    ExceptionsApprovedByTheRunStarter,
    RecordListing,
    RunSettings,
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
)
from iltero_schemas.trust.operator import MAX_OPERATOR_NAME_LENGTH, ListedIn

__all__ = [
    "AssignedTrustLevel",
    "COMPARED_PART_NAMES",
    "ComparedPartName",
    "NO_STATEMENT_REASONS",
    "OperatorName",
    "PartNotCompared",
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
    """The trust level the verifier assigns the record, and why (``TRUST_LEVEL_RESULTS``)."""

    level: TrustLevel
    reason: str

    @model_validator(mode="after")
    def _known(self) -> AssignedTrustLevel:
        if (self.level, self.reason) not in TRUST_LEVEL_RESULTS:
            raise ValueError("a trust level is one a verifier assigns, with one of its reasons")
        return self


class StatementTrustRoot(StrictModel):
    """The key that signed the run statement, the file of the trust set that lists it (``iltero``, the file shipped with
    this contract, or ``operator``, an operator's trust file the reader gave), the operator's name when an operator's
    file lists it (null otherwise), and the digest of the trust data the reader checked against
    (``trust.trust_data_digest``)."""

    key_id: KeyId
    listed_in: ListedIn
    operator: OperatorName | None
    trust_data_digest: Digest

    @model_validator(mode="after")
    def _operator_named(self) -> StatementTrustRoot:
        if (self.operator is not None) != (self.listed_in == "operator"):
            raise ValueError("a trust root names an operator exactly when an operator's trust file lists its key")
        return self


class StatementFinding(StrictModel):
    """One thing reading the run statement found: its reason code and a sentence."""

    reason: ReasonCode
    sentence: Sentence


class ReportedRunEnd(StrictModel):
    """How the run ended, as its statement says: closed or abandoned, why, when by the server's clock, how many units
    the run was held to (0 for a run that held none, which accepted no record), how many results it required that no
    accepted record answered, how many expected stages accepted no record, how many documents its stages were to send
    beside their records the server never accepted, how many records it received and could not check, and the upload
    that exceeded the run's upload budget (its stage, unit, when the server received it and the digest of the bytes
    received; null when no upload did). The server refused that upload and every later upload of the run, and
    listed none of them. ``latest_attempt_as_read`` is the server's reading of the CI run's latest attempt, copied
    from the statement (``run_end.LatestAttemptAsRead``); null for a run that ended without one.
    ``exceptions_approved_by_the_run_starter`` is the run's setting for an exception approved by the person who started
    the run (``RunSettings.exceptions_approved_by_the_run_starter``); null for a run whose activity applies no served
    exception."""

    ending: RunEnding
    ending_reason: RunEndingReason
    latest_attempt_as_read: LatestAttemptAsRead | None
    ended_at: Timestamp
    units: Annotated[int, Field(ge=0)]
    unanswered_results: Annotated[int, Field(ge=0)]
    stages_never_accepted: Annotated[int, Field(ge=0)]
    documents_never_accepted: Annotated[int, Field(ge=0)]
    records_not_checked: Annotated[int, Field(ge=0)]
    upload_budget_exceeded: UploadBudgetExceeded | None
    exceptions_approved_by_the_run_starter: ExceptionsApprovedByTheRunStarter | None

    @model_validator(mode="after")
    def _ending_agrees_with_its_reason_and_reading(self) -> ReportedRunEnd:
        check_ending_and_reading(self.ending, self.ending_reason, self.latest_attempt_as_read)
        return self


class ReportedReplacement(StrictModel):
    """What a re-issued run statement says it replaces, in the server's signed words: the digest of the statement it
    replaces and the id of the key that signed it, why the server re-issued it, and when, by the server's clock."""

    digest: Digest
    key_id: KeyId
    reason: RunStatementReissueReason
    reissued_at: Timestamp


# The parts a record may not be compared on, by stage: the parts a run statement signs for a stage, by their names in
# ``ServedPartDigests``, in its order, then the CI job the stage's evaluation inputs name.
ComparedPartName = Literal[
    "approvals", "commit_review", "served_exceptions", "apply_job_details", "ci_job_of_the_evaluation_inputs"
]
COMPARED_PART_NAMES: tuple[str, ...] = (*ServedPartDigests.model_fields, CI_JOB_OF_THE_EVALUATION_INPUTS)


class PartNotCompared(StrictModel):
    """A part the run statement signs for a stage that the verifier could not compare: the record keeps no copy of it
    (it keeps a marker or nothing), or, for ``ci_job_of_the_evaluation_inputs``, a kept evaluation input of the stage
    is not given or cannot be read. The stage, and the part's name in ``ServedPartDigests`` or that one."""

    stage: RunStage
    part: ComparedPartName


class RunStatementFindings(StrictModel):
    """What the verifier found reading the run statement it was given with the record.

    ``digest`` is the statement's digest (the sha256 digest of its payload), ``listed_as`` how it lists the record and
    ``run`` how the run ended; all three are null when the statement did not verify, and ``run`` is null too for the
    statement of another run, whose ending is not this record's run's. ``problems`` are why it does not
    verify (one reason of ``statement.RUN_STATEMENT_DOES_NOT_HOLD``) or every way it does not hold for the record (the
    differences of ``statement.compare_record`` but a refusal), ``notes`` what the comparison says that is not a
    problem, and ``not_compared`` the parts the statement signs that the record keeps no copy of, by stage in the order
    of the lifecycle, then part in the order of ``ServedPartDigests``, each once; empty when the statement did not
    verify. ``replaces`` is what a re-issued statement that verified replaces, and null for any other statement; a
    re-issue neither raises nor lowers the record's trust level. ``settings`` are what the server held the run to, as
    the statement signs them, only when the statement holds for the record (the trust level is ``policy_enforced``);
    null otherwise, so a reader never takes a setting from a statement that does not hold for the record.
    """

    digest: Digest | None
    listed_as: RecordListing | None
    run: ReportedRunEnd | None
    replaces: ReportedReplacement | None
    settings: RunSettings | None
    problems: list[StatementFinding]
    notes: list[StatementFinding]
    not_compared: Annotated[list[PartNotCompared], Field(max_length=len(RUN_STAGES) * len(COMPARED_PART_NAMES))]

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
    {"run_statement_does_not_hold", "refused_by_server", "not_checked_by_the_server", "integrity_failed"}
)


def trust_level_problem(
    level: AssignedTrustLevel,
    root: StatementTrustRoot | None,
    found: RunStatementFindings | None,
    results: Mapping[str, Result],
) -> str | None:
    """Why the trust level, the trust root, the run statement's findings and the property ``results`` of one report
    disagree, or None when they agree."""
    integrity = results["integrity"]
    reason = level.reason
    verified = found is not None and found.digest is not None
    problems = found is not None and bool(found.problems)
    policy_enforced = level.level == "policy_enforced"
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
            not problems or reason in WITH_A_PROBLEM_REASONS,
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
            reason != "runtime_files_not_given"
            or found is None
            or (verified and found.listed_as in ACCEPTED_LISTINGS and not problems),
            "a record whose trust level reason is runtime_files_not_given was given no run statement, or one that "
            "verified, lists the record as accepted and has no problem",
        ),
        (
            (reason == "runtime_files_not_given")
            or integrity != RUNTIME_FILES_NOT_GIVEN
            or reason in ("refused_by_server", "not_checked_by_the_server", "run_statement_does_not_hold"),
            "a record's integrity could not be decided for want of its files only when its trust level reason is "
            "runtime_files_not_given, or the run statement's own: refused_by_server, not_checked_by_the_server or "
            "run_statement_does_not_hold",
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
    )
    return next((message for holds, message in rules if not holds), None)
