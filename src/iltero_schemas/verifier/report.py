"""The verification report of one record: the one function a verifier calls.

``verification_report`` takes a record whose structure holds, the files its stages kept, whether the reader's own
checks of it held, the run statement it was given (the envelope's bytes, or None), the trust set (Iltero's keys and,
when the reader was given one, an operator's trust file) and the reader's signature check, and gives the report
together with the problems ``kept_file_problems`` found, so a reader that shows those problems need not run the checks
again. It is pure: it opens no file, reads no clock or environment, and holds no cryptography.

It works out, in this order:

1. integrity: the reader's own checks (that every file the record cites is present with its digest and size, except a
   runtime file the reader may leave out of ``KeptFiles.evaluation_files`` or ``KeptFiles.resolution_files``, and that
   the record is its own canonical form) and every check of ``change_types.common.kept_file_problems``. When either
   finds a problem, the integrity failed and no other property is decided. When the reader's own checks hold and the
   only problems found are runtime files the record lists that are not given (``only_runtime_files_not_given``),
   integrity is not decided, for want of the files, and no other property is decided either; the detail of integrity
   names the first file not given. The trust level reason is then the run statement's own when it refuses the record or
   does not hold, ``records_of_the_unit_disagree`` when it disagrees with another record of its unit in a way that
   fails it (``UnitRecordsFinding.fails_the_record``), ``other_record_wrong_file`` when a file given for an
   accepted record of its unit is not that record, and ``runtime_files_not_given`` otherwise;
2. the run statement: verified against the trust set (``statement.verify_run_statement``), then compared with the
   record (``statement.compare_record``). Bytes that are not a run statement are refused with ``RunStatementError``;
   a statement that does not verify, or does not hold for the record, is a problem the report lists;
3. the trust level (``models.common.report_trust``), and the trust root when the statement verified: its key, the file
   that lists it, the operator's name for an operator's key, and the digest of the trust data the reader holds;
4. each property: from the record alone (``record_results``), upgraded where a statement that holds covers it, or
   failed where the statement shows otherwise (``statement_results``). ``bundle_signature`` is verified when every stage
   that names the server's bundle read it back under the trust set, which the integrity checks require, and names the
   trust data the reader holds; a stage that names other trust data fails it. Its detail names each key that signed a
   served bundle, the stages it signed, and the trust file and server that list it.
"""

from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING

from iltero_schemas.canonical.common.encoding import digest_of
from iltero_schemas.change_types.common.kept_file_problems import (
    first_runtime_file_not_given,
    kept_file_findings,
    only_runtime_files_not_given,
)
from iltero_schemas.models.common.base import API_VERSION
from iltero_schemas.models.common.fields import RUN_STAGES
from iltero_schemas.models.common.kept_bundles import key_id_of
from iltero_schemas.models.common.report_trust import (
    OTHER_RECORD_WRONG_FILE,
    OTHER_RECORDS_NOT_GIVEN,
    RECORDS_OF_THE_UNIT_DISAGREE,
    AssignedTrustLevel,
    PartNotCompared,
    ReportedReplacement,
    ReportedRunEnd,
    RunStatementFindings,
    StatementFinding,
    StatementTrustRoot,
)
from iltero_schemas.models.common.report_unit_records import UnitRecordsFinding
from iltero_schemas.models.common.run_statement import ACCEPTED_LISTINGS
from iltero_schemas.models.common.verification import KIND, Properties, PropertyResult, VerificationReport
from iltero_schemas.models.common.verification_states import (
    BUNDLE_SIGNATURE_CHECKED,
    COULD_NOT_DECIDE,
    INTEGRITY_FAILED,
    REFUSED_BY_SERVER,
    RUNTIME_FILES_NOT_GIVEN,
)
from iltero_schemas.statement.differences import RecordComparison, compare_record
from iltero_schemas.statement.reasons import (
    ANOTHER_RUN,
    NOT_A_RUN_STATEMENT,
    RECORD_REFUSED_BY_THE_SERVER,
    RunStatementError,
)
from iltero_schemas.statement.record_listing import refusal_listing
from iltero_schemas.statement.verify import VerifiedRunStatement, verify_run_statement
from iltero_schemas.trust.keys import KeyNotHeldError
from iltero_schemas.trust.operator import OperatorSigningKeys, TrustedKey, trust_data_digest, trusted_keys
from iltero_schemas.verifier.record_results import record_results, result
from iltero_schemas.verifier.statement_results import (
    failed_by_differences,
    held_by_run_statement,
    refusal_detail,
    refusal_result,
    scanner_results_stated,
)
from iltero_schemas.verifier.unit_records import unit_records_finding

if TYPE_CHECKING:
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.kept_files import KeptFiles
    from iltero_schemas.models.iac.runtime_resolution_reading import ResolutionsRead
    from iltero_schemas.trust.keys import TrustFile
    from iltero_schemas.trust.signature_check import SignatureCheck

__all__ = ["VERIFIER_NAME", "VerificationReportWithProblems", "verification_report"]

# The name a verification report gives its verifier.
VERIFIER_NAME = "iltero"


@dataclass(frozen=True)
class VerificationReportWithProblems:
    """The verification report of a record, and the problems ``kept_file_problems`` found in that record, as (where,
    what) pairs in the order that function gives them. The tuple is empty when every check made from the kept files
    holds."""

    report: VerificationReport
    kept_file_problems: tuple[tuple[str, str], ...]
    # What reading a runtime check's resolution files gave, in the same pass as the problems; None for a record of
    # another kind and for a record whose integrity does not hold.
    resolutions_read: ResolutionsRead | None


def _findings(
    car: CAR,
    statement: bytes,
    keys: Mapping[str, TrustedKey],
    signature_check: SignatureCheck,
    files: KeptFiles,
    unpackaged_paths: Mapping[str, str] | None,
) -> tuple[RunStatementFindings, VerifiedRunStatement[TrustedKey] | None, RecordComparison | None]:
    """What reading ``statement`` with ``car``, whose kept files are ``files``, found, the statement when
    it verified, and the comparison."""
    try:
        verified = verify_run_statement(statement, keys, signature_check)
    except RunStatementError as error:
        if error.reason in NOT_A_RUN_STATEMENT:
            raise
        problem = StatementFinding(reason=error.reason, sentence=str(error))
        findings = RunStatementFindings(
            digest=None,
            listed_as=None,
            scanner_results_counted=None,
            run=None,
            replaces=None,
            settings=None,
            problems=[problem],
            notes=[],
            not_compared=[],
        )
        return findings, None, None
    comparison = compare_record(car, verified, keys, files, unpackaged_paths)
    predicate = verified.statement.predicate
    run = ReportedRunEnd(
        ending=predicate.run.ending,
        ending_reason=predicate.run.ending_reason,
        latest_attempt_as_read=predicate.run.latest_attempt_as_read,
        ended_at=predicate.run.ended_at,
        units=len(predicate.run.units),
        unanswered_results=len(predicate.gaps.unanswered_results),
        stages_never_accepted=len(predicate.gaps.stages_never_accepted),
        documents_never_accepted=len(predicate.gaps.documents_never_accepted),
        records_not_checked=len(predicate.gaps.records_not_checked),
        upload_budget_exceeded=predicate.gaps.upload_budget_exceeded,
        exceptions_approved_by_the_run_starter=predicate.settings.exceptions_approved_by_the_run_starter,
        kept_file_storage=predicate.kept_file_storage,
        when_kept_file_storage_is_not_attested=predicate.settings.when_kept_file_storage_is_not_attested,
    )
    # A statement of another run says nothing of this record's run, its ending included.
    of_another_run = any(found.reason == ANOTHER_RUN for found in comparison.differences)
    replaces, reissued_at = predicate.replaces, predicate.reissued_at
    findings = RunStatementFindings(
        digest=verified.digest,
        listed_as=comparison.listed_as,
        scanner_results_counted=scanner_results_stated(car, verified.statement, comparison.record_digest),
        run=None if of_another_run else run,
        replaces=None
        if replaces is None or reissued_at is None
        else ReportedReplacement(
            digest=replaces.digest, key_id=replaces.key_id, reason=replaces.reason, reissued_at=reissued_at
        ),
        settings=None,
        problems=[
            StatementFinding(reason=found.reason, sentence=found.problem)
            for found in comparison.differences
            if found.reason != RECORD_REFUSED_BY_THE_SERVER
        ],
        notes=[StatementFinding(reason=note.reason, sentence=note.problem) for note in comparison.notes],
        not_compared=[
            PartNotCompared.model_validate({"stage": part.stage, "part": part.part}) for part in comparison.not_compared
        ],
    )
    return findings, verified, comparison


def _trust_level(
    car: CAR,
    integrity_holds: bool,
    files_not_given: bool,
    findings: RunStatementFindings | None,
    unit_records: UnitRecordsFinding | None,
) -> AssignedTrustLevel:
    """The trust level of the record, by the first reason that holds. A reason that says the record itself does not
    hold wins: integrity_failed, then the run statement's own. After those, records of the unit that disagree give
    ``records_of_the_unit_disagree`` (``UnitRecordsFinding.fails_the_record``), then a file given for an accepted
    record of the unit that is not that record gives ``other_record_wrong_file``, both before
    ``runtime_files_not_given``, which only leaves the record undecided. A record whose only problem is runtime files
    not given is never verified: its reason is the run statement's when the statement does not accept the record, and
    ``runtime_files_not_given`` otherwise. Last, an accepted record of the unit that was not given gives
    ``other_records_not_given``, whether it was not given or left unread."""
    verified = findings is not None and findings.digest is not None
    disagree = unit_records is not None and unit_records.fails_the_record(verified)
    given_wrong = unit_records is not None and unit_records.some_given_file_is_wrong
    not_all_compared = unit_records is not None and unit_records.some_accepted_record_is_not_compared
    if not integrity_holds and not files_not_given:
        reason = "integrity_failed"
    elif findings is None:
        if disagree:
            reason = RECORDS_OF_THE_UNIT_DISAGREE
        elif files_not_given:
            reason = "runtime_files_not_given"
        elif car.run.opened_by == "server":
            reason = "no_statement_given"
        else:
            reason = "run_opened_locally"
    elif findings.listed_as == "refused":
        reason = "refused_by_server"
    elif findings.listed_as == "not_checked":
        reason = "not_checked_by_the_server"
    elif findings.problems or findings.listed_as not in ACCEPTED_LISTINGS:
        reason = "run_statement_does_not_hold"
    elif disagree:
        reason = RECORDS_OF_THE_UNIT_DISAGREE
    elif given_wrong:
        reason = OTHER_RECORD_WRONG_FILE
    elif files_not_given:
        reason = "runtime_files_not_given"
    elif not_all_compared:
        reason = OTHER_RECORDS_NOT_GIVEN
    else:
        return AssignedTrustLevel(level="policy_enforced", reason="run_statement")
    return AssignedTrustLevel(level="self_attested", reason=reason)


def _clause(key: TrustedKey, stages: list[str], operator: OperatorSigningKeys | None) -> str:
    """The sentence part naming ``key``, the ``stages`` whose bundles it signed, the trust file that lists it and the
    server that file lists it for."""
    if len(stages) == 1:
        subject = f"the {stages[0]} stage's bundle is"
    else:
        subject = f"the {', '.join(stages[:-1])} and {stages[-1]} stages' bundles are"
    if key.listed_in == "operator" and operator is not None:
        file = f"the operator trust file of {operator.operator}"
    else:
        file = "Iltero's trust file"
    return f"{subject} signed by key {key.key_id}, which {file} lists for the server {key.server}"


def _bundle_signature(
    car: CAR, held_trust_data: str, keys: Mapping[str, TrustedKey], operator: OperatorSigningKeys | None
) -> PropertyResult:
    """``bundle_signature`` of a record whose integrity holds, so every served bundle its stages kept read back under
    the trust set: failed for the first stage that names other trust data than the reader holds, otherwise verified,
    its detail naming each key that signed a served bundle, the stages it signed, and the trust file and server that
    list it.

    Raises ``KeyNotHeldError`` when a served bundle names a key ``keys`` lacks, which integrity rules out.
    """
    served = [
        (stage.value, kept.execution.bundle)
        for stage, kept in sorted(car.stages.items(), key=lambda item: RUN_STAGES.index(item[0].value))
        if kept.execution.bundle is not None and kept.execution.bundle.kind == "server"
    ]
    if not served:
        return result("not_performed", "local_assertions")
    other = [(name, bundle.trust_data_digest) for name, bundle in served if bundle.trust_data_digest != held_trust_data]
    if other:
        name, named = other[0]
        detail = (
            f"the {name} stage checked its bundle against the trust data {named}, and the reader holds "
            f"{held_trust_data}"
        )
        return result("failed", "trust_data_differs", detail)
    stages_of_key: dict[str, list[str]] = {}
    for name, bundle in served:
        stages_of_key.setdefault(key_id_of(bundle), []).append(name)
    clauses = []
    for key_id, stages in stages_of_key.items():
        if key_id not in keys:
            raise KeyNotHeldError(key_id)
        clauses.append(_clause(keys[key_id], stages, operator))
    state, reason = BUNDLE_SIGNATURE_CHECKED
    return result(state, reason, "; ".join(clauses))


def _properties(
    car: CAR,
    files: KeptFiles,
    *,
    finished: bool,
    scanner_report_problems: list[tuple[str, str]],
    level: AssignedTrustLevel,
    held_trust_data: str,
    keys: Mapping[str, TrustedKey],
    operator: OperatorSigningKeys | None,
    verified: VerifiedRunStatement[TrustedKey] | None,
    comparison: RecordComparison | None,
) -> Properties:
    """The properties of a record whose integrity holds."""
    found: dict[str, PropertyResult] = {
        "integrity": result("claimed_by_record", "file_digests"),
        "bundle_signature": _bundle_signature(car, held_trust_data, keys, operator),
        **record_results(car, files, finished=finished, scanner_report_problems=scanner_report_problems),
    }
    if verified is None or comparison is None:
        return Properties.model_validate(found)
    refusal = refusal_listing(car, comparison.record_digest, verified.statement)
    if level.reason == "refused_by_server" and refusal is not None:
        found["integrity"] = result(*REFUSED_BY_SERVER, refusal_detail(refusal))
        refused_for = refusal_result(refusal)
        if refused_for is not None:
            found[refused_for[0]] = refused_for[1]
    if level.level == "policy_enforced":
        found = held_by_run_statement(car, files, found, verified.statement, comparison, scanner_report_problems)
    else:
        found.update(failed_by_differences(car, comparison))
    return Properties.model_validate(found)


def verification_report(
    car: CAR,
    files: KeptFiles,
    *,
    other_records: Sequence[CAR],
    every_accepted_record_required: bool,
    records_given_with_a_wrong_file: Collection[str],
    records_not_read: Collection[str],
    reader_checks_hold: bool,
    unpackaged_paths: Mapping[str, str] | None,
    statement: bytes | None,
    iltero: TrustFile,
    operator: OperatorSigningKeys | None,
    signature_check: SignatureCheck,
    verifier_version: str,
    verified_at: str,
) -> VerificationReportWithProblems:
    """The verification report of ``car``, written by version ``verifier_version`` of the verifier at ``verified_at``,
    by its own clock. It comes with the problems ``kept_file_problems`` found in the record.

    ``other_records`` are the other records the verifier was given, of any unit or run, empty when none: those of
    ``car``'s unit and run are compared with it (``verifier.unit_records_finding``), and ``unit_records`` of the report
    says what that found. Give each other record as it was written, never in its packaged form: a run statement names a
    record by that digest.

    ``every_accepted_record_required`` says whether the verifier is required to have compared every record the run
    statement lists as accepted for the unit (counting or replaced; never a conflicting upload), other than ``car``.
    When it is true and a run statement verified, ``unit_records`` is never null, ``accepted_records_not_given`` names
    each such record not in ``other_records``, an empty list means the comparison was complete, and a record not given
    keeps the record from ``policy_enforced`` (``other_records_not_given``). When it is false the three lists of
    ``unit_records`` are null: the comparison was not required, which is not the same as nothing missing.
    ``records_given_with_a_wrong_file`` are the digests of accepted records for which the reader was given a file that
    is not that record (``audit_package.unit_records_given`` finds them); they are named, not compared, and give the
    reason ``other_record_wrong_file``. ``records_not_read`` are the digests of accepted records the reader left
    unread because it compares at most ``MAX_UNIT_RECORDS`` other records of a unit and run
    (``audit_package.UnitRecordsGiven.over_the_limit``); they are named, not compared, and give the reason
    ``other_records_not_given``. Each digest must be an accepted record of the unit, and both are used only when every
    accepted record is required.

    ``files`` are the files its stages kept (``KeptFiles``). ``reader_checks_hold`` says the reader's own checks of the
    record, which need the files it cites and this function cannot make, found nothing; it never covers the problems
    ``kept_file_problems`` finds. ``unpackaged_paths`` is given exactly when ``car`` is a packaged record
    (``statement.package_record``), and so also marks the record as finished: a stage it lacks will never be reported.
    ``statement`` is the run statement's envelope, as read, or None when none was given. ``iltero`` is Iltero's signing
    keys file, its keys and digest together (``trust.SHIPPED_TRUST_FILE``), and ``operator`` the operator's trust file
    the reader was given, or None. ``signature_check`` verifies an ES256 signature.

    Raises ``RunStatementError`` when ``statement`` is not a run statement (a reason of
    ``statement.NOT_A_RUN_STATEMENT``), ``TrustFileError`` when the operator's file cannot be combined with Iltero's,
    ``KeyNotHeldError`` (never when integrity holds) when a served bundle names a key the trust set lacks, and
    ``PackagedRecordError`` when ``unpackaged_paths`` do not make the record ``car`` was packaged from.
    """
    keys = trusted_keys(iltero.keys, operator)
    held_trust_data = trust_data_digest(iltero.file_digest, None if operator is None else operator.file_digest)
    kept = kept_file_findings(car, files, keys, signature_check)
    problems = kept.problems
    integrity_holds = reader_checks_hold and not problems
    findings, verified, comparison = (
        (None, None, None)
        if statement is None
        else _findings(car, statement, keys, signature_check, files, unpackaged_paths)
    )
    files_not_given = reader_checks_hold and only_runtime_files_not_given(problems)
    not_given = first_runtime_file_not_given(problems)
    not_given_detail = (
        None
        if not_given is None
        else f"The first file not given is the one at {not_given[0]}, which the record names by {not_given[1].digest}."
    )
    unit_records = unit_records_finding(
        car,
        other_records,
        None if verified is None else verified.statement.predicate,
        unpackaged_paths,
        every_accepted_record_required=every_accepted_record_required,
        records_given_with_a_wrong_file=records_given_with_a_wrong_file,
        records_not_read=records_not_read,
    )
    level = _trust_level(car, integrity_holds, files_not_given, findings, unit_records)
    if findings is not None and verified is not None and level.level == "policy_enforced":
        findings = findings.model_copy(update={"settings": verified.statement.predicate.settings})
    # A packaged record is finished, and so is the record a statement that holds names as its unit's subject: the run
    # ended, so a stage the record lacks will never be reported.
    finished = unpackaged_paths is not None or (
        level.level == "policy_enforced" and findings is not None and findings.listed_as == "subject"
    )
    if integrity_holds:
        properties = _properties(
            car,
            files,
            finished=finished,
            scanner_report_problems=kept.scanner_report_problems,
            level=level,
            held_trust_data=held_trust_data,
            keys=keys,
            operator=operator,
            verified=verified,
            comparison=comparison,
        )
    elif files_not_given:
        # A refusal the statement lists is named first; the policy results stay not decided with the other properties.
        refusal = (
            None
            if verified is None or comparison is None
            else refusal_listing(car, comparison.record_digest, verified.statement)
        )
        if level.reason == "refused_by_server" and refusal is not None:
            not_given_detail = f"{refusal_detail(refusal)}. {not_given_detail}"
        properties = Properties.model_validate(
            {
                name: result(*RUNTIME_FILES_NOT_GIVEN, not_given_detail if name == "integrity" else None)
                for name in Properties.model_fields
            }
        )
    else:
        undecided = {name: result(*COULD_NOT_DECIDE) for name in Properties.model_fields}
        properties = Properties.model_validate({**undecided, "integrity": result(*INTEGRITY_FAILED)})
    root = None
    if verified is not None:
        key = verified.key
        root = StatementTrustRoot(
            key_id=key.key_id,
            listed_in=key.listed_in,
            operator=operator.operator if key.listed_in == "operator" and operator is not None else None,
            trust_data_digest=held_trust_data,
        )
    report = VerificationReport.model_validate(
        {
            "apiVersion": API_VERSION,
            "kind": KIND,
            "metadata": {"verifier": {"name": VERIFIER_NAME, "version": verifier_version}, "verified_at": verified_at},
            "record": {"uuid": car.metadata.uuid, "digest": digest_of(car.model_dump(mode="json", by_alias=True))},
            "trust_level": level,
            "trust_root": root,
            "run_statement": findings,
            "stage_trust_data_digests": {
                stage: None if each.execution.bundle is None else each.execution.bundle.trust_data_digest
                for stage, each in car.stages.items()
            },
            "properties": properties,
            "unit_records": unit_records,
        }
    )
    resolutions_read = kept.runtime.resolutions_read if integrity_holds and kept.runtime is not None else None
    return VerificationReportWithProblems(report, tuple(problems), resolutions_read)
