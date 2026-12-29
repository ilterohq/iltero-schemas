"""The verification report of one record: the one function a verifier calls.

``verification_report`` takes a record whose structure holds, the files its stages kept, whether the reader's own checks
of it held, the run statement it was given (the envelope's bytes, or None), the server's signing keys file (or None) and
the reader's signature check, and gives the report together with the problems ``kept_file_problems`` found, so a reader
that shows those problems need not run the checks again. It is pure: it opens no file, reads no clock or environment,
and holds no cryptography.

It works out, in this order:

1. integrity: the reader's own checks (that every file the record cites is present with its digest and size, except a
   runtime file the reader may leave out of ``KeptFiles.evaluation_files`` or ``KeptFiles.resolution_files``, and that
   the record is its own canonical form) and every check of ``change_types.common.kept_file_problems``. When either
   finds a problem, the integrity failed and no other property is decided. When the reader's own checks hold and the
   only problems found are served bundles signed with a key the reader does not hold, or runtime files the record lists
   that are not given (``only_keys_or_runtime_files_not_given``), integrity is not decided, and no other property is
   decided either; the detail of integrity names the first such key and the first such file. The trust level reason is
   then the run statement's own when it refuses the record or does not hold, ``records_of_the_unit_disagree`` when it
   disagrees with another record of its unit in a way that fails it (``UnitRecordsFinding.fails_the_record``),
   ``other_record_wrong_file`` when a file given for an accepted record of its unit is not that record,
   ``run_statement_key_not_held`` when the run statement's key is one the reader does not hold, and
   ``signing_key_not_held`` or else ``runtime_files_not_given`` otherwise;
2. the run statement: verified against the trust set (``statement.verify_run_statement``), then compared with the
   record (``statement.compare_record``). Bytes that are not a run statement are refused with ``RunStatementError``;
   a statement that does not verify, or does not hold for the record, is a problem the report lists;
3. the trust level (``models.common.report_trust``), and the trust root when the statement verified: its key;
4. each property: from the record alone (``record_results``), upgraded where a statement that holds covers it, or
   failed where the statement shows otherwise (``statement_results``). ``bundle_signature`` is verified when every stage
   that names the server's bundle read it back under the trust set, which the integrity checks require, whatever
   signing keys file each stage says it used. Its detail names each key that signed a served bundle, the
   stages it signed, and each stage that names another file than the reader holds.
"""

from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING

from iltero_schemas.canonical.common.encoding import digest_of
from iltero_schemas.change_types.common.kept_file_problems import (
    first_runtime_file_not_given,
    kept_file_findings,
    only_keys_or_runtime_files_not_given,
)
from iltero_schemas.models.common.base import API_VERSION
from iltero_schemas.models.common.fields import RUN_STAGES
from iltero_schemas.models.common.kept_bundles import KEY_NOT_IN_THE_TRUST_SET, key_id_of, revoked_key_detail
from iltero_schemas.models.common.report_trust import (
    OTHER_RECORD_WRONG_FILE,
    OTHER_RECORDS_NOT_GIVEN,
    RECORDS_OF_THE_UNIT_DISAGREE,
    RUN_STATEMENT_KEY_NOT_HELD,
    AssignedTrustLevel,
    PartNotCompared,
    ReportedReplacement,
    ReportedRunEnd,
    ReportedSigningKeysFile,
    RunStatementFindings,
    StatementFinding,
    StatementTrustRoot,
)
from iltero_schemas.models.common.report_trust_agreement import statement_key_not_held
from iltero_schemas.models.common.report_unit_records import UnitRecordsFinding
from iltero_schemas.models.common.run_statement import ACCEPTED_LISTINGS
from iltero_schemas.models.common.verification import KIND, Properties, PropertyResult, VerificationReport
from iltero_schemas.models.common.verification_states import (
    BUNDLE_SIGNATURE_CHECKED,
    COULD_NOT_DECIDE,
    INTEGRITY_FAILED,
    REFUSED_BY_SERVER,
    RUNTIME_FILES_NOT_GIVEN,
    SIGNING_KEY_NOT_HELD,
    VerificationState,
)
from iltero_schemas.statement.differences import RecordComparison, compare_record
from iltero_schemas.statement.reasons import (
    ANOTHER_RUN,
    BUNDLE_SIGNING_KEY_NOT_HELD,
    NOT_A_RUN_STATEMENT,
    RECORD_REFUSED_BY_THE_SERVER,
    RunStatementError,
)
from iltero_schemas.statement.record_listing import refusal_listing
from iltero_schemas.statement.verify import VerifiedRunStatement, verify_run_statement
from iltero_schemas.trust.keys import KeyNotHeldError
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
    from iltero_schemas.trust.keys import SigningKey, SigningKeysFile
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
    keys: Mapping[str, SigningKey],
    signature_check: SignatureCheck,
    files: KeptFiles,
    unpackaged_paths: Mapping[str, str] | None,
    *,
    undecided_for_a_key: bool,
) -> tuple[RunStatementFindings, VerifiedRunStatement | None, RecordComparison | None]:
    """What reading ``statement`` with ``car``, whose kept files are ``files``, found, the statement when
    it verified, and the comparison. ``undecided_for_a_key``: the record is undecided because the reader does not hold
    the key that signed a bundle, so that difference is no problem of the statement's."""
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
            and not (undecided_for_a_key and found.reason == BUNDLE_SIGNING_KEY_NOT_HELD)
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
    not_given: str | None,
    findings: RunStatementFindings | None,
    unit_records: UnitRecordsFinding | None,
) -> AssignedTrustLevel:
    """The trust level of the record, by the first reason that holds. A reason that says the record itself does not
    hold wins: integrity_failed, then the run statement's own. After those, records of the unit that disagree give
    ``records_of_the_unit_disagree`` (``UnitRecordsFinding.fails_the_record``), then a file given for an accepted
    record of the unit that is not that record gives ``other_record_wrong_file``, and a statement whose only problem is
    a key the reader does not hold gives ``run_statement_key_not_held``. These problems all come before ``not_given``,
    the reason of a record that is only undecided because the reader does not hold the key of a bundle or was not given
    a runtime file, so leaving out a file never hides a problem. Last, an accepted record of the unit that was not given
    gives ``other_records_not_given``, whether it was not given or left unread."""
    verified = findings is not None and findings.digest is not None
    key_not_held = statement_key_not_held(findings)
    disagree = unit_records is not None and unit_records.fails_the_record(verified)
    given_wrong = unit_records is not None and unit_records.some_given_file_is_wrong
    not_all_compared = unit_records is not None and unit_records.some_accepted_record_is_not_compared
    if not integrity_holds and not_given is None:
        reason = "integrity_failed"
    elif findings is None:
        if disagree:
            reason = RECORDS_OF_THE_UNIT_DISAGREE
        elif not_given is not None:
            reason = not_given
        elif car.run.opened_by == "server":
            reason = "no_statement_given"
        else:
            reason = "run_opened_locally"
    elif findings.listed_as == "refused":
        reason = "refused_by_server"
    elif findings.listed_as == "not_checked":
        reason = "not_checked_by_the_server"
    elif not key_not_held and (findings.problems or findings.listed_as not in ACCEPTED_LISTINGS):
        reason = "run_statement_does_not_hold"
    elif disagree:
        reason = RECORDS_OF_THE_UNIT_DISAGREE
    elif given_wrong:
        reason = OTHER_RECORD_WRONG_FILE
    elif key_not_held:
        reason = RUN_STATEMENT_KEY_NOT_HELD
    elif not_given is not None:
        reason = not_given
    elif not_all_compared:
        reason = OTHER_RECORDS_NOT_GIVEN
    else:
        return AssignedTrustLevel(level="policy_enforced", reason="run_statement")
    return AssignedTrustLevel(level="self_attested", reason=reason)


def _signed_clause(key_id: str, stages: list[str]) -> str:
    """The sentence part naming the key ``key_id`` and the ``stages`` whose bundles it signed."""
    if len(stages) == 1:
        return f"the {stages[0]} stage's bundle is signed by key {key_id}"
    return f"the {', '.join(stages[:-1])} and {stages[-1]} stages' bundles are signed by key {key_id}"


def _bundle_signature(car: CAR, signing_keys_file: SigningKeysFile | None) -> PropertyResult:
    """``bundle_signature`` of a record whose integrity holds, so every served bundle its stages kept read back under
    the reader's keys: verified, its detail naming each key that signed a served bundle and the stages it signed, then
    each stage that names another signing keys file than the reader's: another issue of it, or another file altogether,
    which nothing here tells apart. The signature was checked again here, so the difference is information, never a
    failure.

    Raises ``KeyNotHeldError`` when a served bundle names a key the reader's file lacks, which integrity rules out.
    """
    served = [
        (stage.value, kept.execution.bundle)
        for stage, kept in sorted(car.stages.items(), key=lambda item: RUN_STAGES.index(item[0].value))
        if kept.execution.bundle is not None and kept.execution.bundle.kind == "server"
    ]
    if not served:
        return result("not_performed", "local_assertions")
    stages_of_key: dict[str, list[str]] = {}
    for name, bundle in served:
        stages_of_key.setdefault(key_id_of(bundle), []).append(name)
    for key_id in stages_of_key:
        if signing_keys_file is None or key_id not in signing_keys_file.keys:
            raise KeyNotHeldError(key_id)
    clauses = [_signed_clause(key_id, stages) for key_id, stages in stages_of_key.items()]
    clauses += [
        f"the {name} stage says it checked its bundle with another signing keys file, {bundle.signing_keys_file_digest}"
        for name, bundle in served
        if signing_keys_file is not None and bundle.signing_keys_file_digest != signing_keys_file.file_digest
    ]
    state, reason = BUNDLE_SIGNATURE_CHECKED
    return result(state, reason, "; ".join(clauses))


def _properties(
    car: CAR,
    files: KeptFiles,
    *,
    finished: bool,
    scanner_report_problems: list[tuple[str, str]],
    level: AssignedTrustLevel,
    signing_keys_file: SigningKeysFile | None,
    verified: VerifiedRunStatement | None,
    comparison: RecordComparison | None,
) -> Properties:
    """The properties of a record whose integrity holds."""
    found: dict[str, PropertyResult] = {
        "integrity": result("claimed_by_record", "file_digests"),
        "bundle_signature": _bundle_signature(car, signing_keys_file),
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


def _not_given(
    car: CAR, problems: Sequence[tuple[str, str]], signing_keys_file: SigningKeysFile | None
) -> tuple[tuple[VerificationState, str], str]:
    """The result of a record whose only ``problems`` are signing keys the reader does not hold or runtime files not
    given, and the detail of its integrity."""
    details = []
    held = {} if signing_keys_file is None else signing_keys_file.keys
    for stage, kept in car.stages.items():
        bundle = kept.execution.bundle
        if bundle is not None and bundle.kind == "server" and key_id_of(bundle) not in held:
            why = "no signing keys file was given" if signing_keys_file is None else "the file given does not list it"
            details.append(
                f"The {stage.value} stage's bundle names key {key_id_of(bundle)} as its signer, and {why}, "
                "so its signature was not checked."
            )
            break
    missing = first_runtime_file_not_given(problems)
    if missing is not None:
        details.append(
            f"The first file not given is the one at {missing[0]}, which the record names by {missing[1].digest}."
        )
    key_missing = any(what == KEY_NOT_IN_THE_TRUST_SET for _, what in problems)
    return SIGNING_KEY_NOT_HELD if key_missing else RUNTIME_FILES_NOT_GIVEN, " ".join(details)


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
    signing_keys_file: SigningKeysFile | None,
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
    ``statement`` is the run statement's envelope, as read, or None when none was given. ``signing_keys_file`` is the
    signing keys file of the server (``trust.read_signing_keys_file``), or None when the reader was given none: no
    signature then verifies, and a record that names a served bundle is undecided (``signing_key_not_held``).
    ``signature_check`` verifies an ES256 signature.

    Raises ``RunStatementError`` when ``statement`` is not a run statement (a reason of
    ``statement.NOT_A_RUN_STATEMENT``), ``KeyNotHeldError`` (never when integrity holds) when a served bundle names a
    key the trust set lacks, and ``PackagedRecordError`` when ``unpackaged_paths`` do not make the record ``car`` was
    packaged from.
    """
    keys: Mapping[str, SigningKey] = {} if signing_keys_file is None else signing_keys_file.keys
    kept = kept_file_findings(car, files, keys, signature_check)
    problems = kept.problems
    integrity_holds = reader_checks_hold and not problems
    undecided, undecided_detail = (
        _not_given(car, problems, signing_keys_file)
        if reader_checks_hold and only_keys_or_runtime_files_not_given(problems)
        else (None, None)
    )
    findings, verified, comparison = (
        (None, None, None)
        if statement is None
        else _findings(
            car,
            statement,
            keys,
            signature_check,
            files,
            unpackaged_paths,
            undecided_for_a_key=undecided == SIGNING_KEY_NOT_HELD,
        )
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
    level = _trust_level(car, integrity_holds, None if undecided is None else undecided[1], findings, unit_records)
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
            signing_keys_file=signing_keys_file,
            verified=verified,
            comparison=comparison,
        )
    elif undecided is not None:
        # A refusal the statement lists is named first; the policy results stay not decided with the other properties.
        refusal = (
            None
            if verified is None or comparison is None
            else refusal_listing(car, comparison.record_digest, verified.statement)
        )
        if level.reason == "refused_by_server" and refusal is not None:
            undecided_detail = f"{refusal_detail(refusal)}. {undecided_detail}"
        properties = Properties.model_validate(
            {
                name: result(*undecided, undecided_detail if name == "integrity" else None)
                for name in Properties.model_fields
            }
        )
    else:
        revoked_detail = revoked_key_detail(problems, reader_checks_hold=reader_checks_hold)
        others = {name: result(*COULD_NOT_DECIDE) for name in Properties.model_fields}
        properties = Properties.model_validate({**others, "integrity": result(*INTEGRITY_FAILED, revoked_detail)})
    report = VerificationReport.model_validate(
        {
            "apiVersion": API_VERSION,
            "kind": KIND,
            "metadata": {"verifier": {"name": VERIFIER_NAME, "version": verifier_version}, "verified_at": verified_at},
            "record": {"uuid": car.metadata.uuid, "digest": digest_of(car.model_dump(mode="json", by_alias=True))},
            "trust_level": level,
            "trust_root": None if verified is None else StatementTrustRoot(key_id=verified.key.key_id),
            "signing_keys_file": None
            if signing_keys_file is None
            else ReportedSigningKeysFile(
                operator=signing_keys_file.operator,
                server=signing_keys_file.server,
                issued_at=signing_keys_file.issued_at,
                expires_at=signing_keys_file.expires_at,
                digest=signing_keys_file.file_digest,
            ),
            "run_statement": findings,
            "stage_signing_keys_file_digests": {
                stage: None if each.execution.bundle is None else each.execution.bundle.signing_keys_file_digest
                for stage, each in car.stages.items()
            },
            "properties": properties,
            "unit_records": unit_records,
        }
    )
    resolutions_read = kept.runtime.resolutions_read if integrity_holds and kept.runtime is not None else None
    return VerificationReportWithProblems(report, tuple(problems), resolutions_read)
