"""What a run statement changes in a record's results.

A run statement that verified and holds for the record (it lists the record as one the server accepted, and the record
differs from it in nothing) covers the values it signs, so each result that rests on them becomes ``verified``, naming
that basis (``UPGRADED_BY_RUN_STATEMENT``): the record's integrity, the CI jobs of its stages (whose detail names the
pipeline definition the CI system's identity token named for each job), the approvals, commit review and exceptions the
server served, the reference times, the bundle the run was held to, and the apply job's details (only the server's own
times, limit and pinned plan). A stage that ran its scanners under another scanner pin than the shipped one is held to
it by a statement that holds (a statement of another pin differs from the record), so its ``scanner_reports`` result is
the one a run under the shipped pin gets; vulnerability scans of an image keep the result that says they were not
compared with the shipped pin. What the statement does not sign stays the record's claim: the received plan file and
rendered plan the apply job reported, the re-plan, the evaluator, the scanners and the check after deployment.

``stage_completeness`` is decided only for the stages the record holds: for the unit's subject that reports every stage
it expects, by the gaps the statement names of the unit, its unanswered results first, then the documents its stages
were to send beside their records that the server never accepted; for the subject that lacks one, as the record alone
gives it (the run ended, so the stage will never be reported); for a record a later one replaced, which holds none of
the later stages, ``later_record_holds_the_later_stages``, which the check after deployment of such a record names too
in place of a stage still pending.

A statement that verified and differs from the record fails each property a difference is about
(``FAILED_BY_DIFFERENCE``, ``FAILED_BY_SERVED_PART``), the first difference in the comparison's order giving the
detail; every other result stays as the record alone gives it. Another build than the one the server accepted fails
``scanner_reports``, since an image deploy's vulnerability checks read the scans that build cites, as do other scanner
groups, vulnerability databases, database age limit or scanner pin than the run's settings. An exception the
settings refuse fails ``exceptions``. An independent approval by the account that started the run or the attempt fails
``approval_identity``. The differences that fail no property, another run, unit, activity, environment,
another external image than the one the server accepted, an accepted external image the settings refuse (a statement
that signs one is refused, so no report holds it), enforcement mode or allowed pipeline definitions, a run the server
did not open, and a record the statement does not list as accepted, show only in the trust level and the run
statement's problems.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import TYPE_CHECKING

from iltero_schemas.change_types.common.registry import ACTIVITIES
from iltero_schemas.change_types.iac.runtime_check import IacRuntimeCheck
from iltero_schemas.models.common.accepted_record import AcceptedRecord, ScannerResultsCounted
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.evaluation_batches import evaluation_counts, scanner_results_when_counted
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.models.common.pinned_scanner import stages_under_another_scanner_pin
from iltero_schemas.models.common.pipeline_definitions import PipelineDefinition
from iltero_schemas.models.common.policy_result_differences import stated_process_failures
from iltero_schemas.models.common.report_results import scanner_reports_result
from iltero_schemas.models.common.run_statement import RunStatement
from iltero_schemas.models.common.run_statement_gaps import RefusedRecord, RefusedUpload
from iltero_schemas.models.common.verification import PropertyResult
from iltero_schemas.models.common.verification_states import (
    LATER_RECORD_HOLDS_THE_LATER_STAGES,
    RUN_STATEMENT,
    SERVED_PART_DIFFERS,
    Result,
)
from iltero_schemas.models.iac.apply_job_results import CHECK_OF_PROPERTY
from iltero_schemas.statement.differences import RecordComparison, ServedPartDiffers, StatementDifference
from iltero_schemas.statement.reasons import (
    ANOTHER_APPLIED_IDENTITIES,
    ANOTHER_BUILD,
    ANOTHER_CLOUD_ACCOUNT,
    ANOTHER_UNRESOLVED_RESOURCES,
    ASSERTIONS_OUTSIDE_THE_ACTIVITY_DIFFER,
    AUTHOR_APPROVAL_THE_SETTINGS_REFUSE,
    BUNDLE_DIFFERS,
    BUNDLE_OF_ANOTHER_SERVER,
    CI_JOB_DIFFERS,
    DRIFT_READING_MADE_AFTER_THE_RUN_ENDED,
    DRIFT_READING_MADE_TOO_LONG_BEFORE_THE_TOKEN,
    EXCEPTION_THE_SETTINGS_REFUSE_SERVED,
    EXPECTED_STAGES_DIFFER,
    INDEPENDENT_APPROVAL_BY_THE_RUN_OR_ATTEMPT_STARTER,
    NOT_AN_AUTHOR_APPROVAL_BY_AN_AUTHOR,
    POLICY_RESULTS_REFUSALS,
    READING_MADE_AFTER_THE_RUN_ENDED,
    READING_MADE_TOO_LONG_BEFORE_THE_TOKEN,
    REFERENCE_TIME_DIFFERS,
    REPLY_ISSUED_BEFORE_TOKEN_ISSUED,
    REQUIRED_ASSERTIONS_DIFFER,
    REQUIRED_RESULTS_LEFT_OUT_NOT_LISTED,
    SCANNER_CHECK_MAPPING_DIFFERS,
    SCANNER_PIN_DIFFERS,
    SCANNER_REPORT_WRITTEN_AFTER_RUN_ENDED,
    SCANNER_REPORT_WRITTEN_BEFORE_TOKEN_ISSUED,
    SCANNER_REQUIREMENTS_DIFFER,
    SCANNER_RESULTS_REFUSALS,
    STAGE_NOT_LISTED,
    VERIFIED_SOURCE_DIFFERS,
    VULNERABILITY_DATABASE_AGE_LIMIT_DIFFERS,
    VULNERABILITY_DATABASE_DIFFERS,
)
from iltero_schemas.statement.scan_settings import scans_accepted_for
from iltero_schemas.verifier.record_results import exceptions_result, result

if TYPE_CHECKING:
    from iltero_schemas.models.common.car import CAR

__all__ = [
    "FAILED_BY_DIFFERENCE",
    "FAILED_BY_SERVED_PART",
    "STAGE_PENDING",
    "UPGRADED_BY_RUN_STATEMENT",
    "failed_by_differences",
    "held_by_run_statement",
    "pins_held_by_statement",
    "policy_results_held",
    "refusal_detail",
    "refusal_result",
    "scanner_pin_held",
    "scanner_results_entry_held",
    "scanner_results_stated",
]

# The result of the check after deployment a later record's result replaces for a record that lacks the stage.
STAGE_PENDING: Result = ("not_assessed", "stage_pending")
# Each result a run statement that holds for the record upgrades, by property, and what it becomes.
UPGRADED_BY_RUN_STATEMENT: Mapping[tuple[str, Result], Result] = MappingProxyType(
    {
        ("integrity", ("claimed_by_record", "file_digests")): RUN_STATEMENT,
        ("source_identity", ("not_assessed", "ci_job_held_by_server")): RUN_STATEMENT,
        ("approval_identity", ("claimed_by_record", "approvals_listed")): RUN_STATEMENT,
        ("commit_review", ("claimed_by_record", "reviewed")): RUN_STATEMENT,
        ("reference_time", ("claimed_by_record", "server")): RUN_STATEMENT,
        ("bundle_used", ("claimed_by_record", "server_bundle_named")): (
            "verified",
            "served_and_named_by_every_accepted_result",
        ),
        ("plan_age", ("claimed_by_record", "plan_age_within_limit")): RUN_STATEMENT,
        ("apply_job_approval_order", ("claimed_by_record", "approved_after_plan_stage_record_accepted")): RUN_STATEMENT,
        ("pinned_plan", ("claimed_by_record", "checked_plan_is_run_plan")): (
            "verified",
            "pinned_and_named_by_accepted_record",
        ),
    }
)
# The properties each difference of a record from its statement fails, with the difference's code as the reason.
FAILED_BY_DIFFERENCE: Mapping[str, tuple[str, ...]] = MappingProxyType(
    {
        CI_JOB_DIFFERS: ("source_identity",),
        VERIFIED_SOURCE_DIFFERS: ("source_identity",),
        REFERENCE_TIME_DIFFERS: ("reference_time",),
        REPLY_ISSUED_BEFORE_TOKEN_ISSUED: ("reference_time",),
        BUNDLE_DIFFERS: ("bundle_used",),
        BUNDLE_OF_ANOTHER_SERVER: ("bundle_signature",),
        EXPECTED_STAGES_DIFFER: ("stage_completeness",),
        STAGE_NOT_LISTED: ("stage_completeness",),
        REQUIRED_ASSERTIONS_DIFFER: ("stage_completeness",),
        ASSERTIONS_OUTSIDE_THE_ACTIVITY_DIFFER: ("stage_completeness",),
        REQUIRED_RESULTS_LEFT_OUT_NOT_LISTED: ("stage_completeness",),
        SCANNER_CHECK_MAPPING_DIFFERS: ("scanner_reports",),
        SCANNER_REPORT_WRITTEN_BEFORE_TOKEN_ISSUED: ("scanner_reports",),
        SCANNER_REPORT_WRITTEN_AFTER_RUN_ENDED: ("scanner_reports",),
        ANOTHER_BUILD: ("scanner_reports",),
        SCANNER_REQUIREMENTS_DIFFER: ("scanner_reports",),
        VULNERABILITY_DATABASE_DIFFERS: ("scanner_reports",),
        VULNERABILITY_DATABASE_AGE_LIMIT_DIFFERS: ("scanner_reports",),
        SCANNER_PIN_DIFFERS: ("scanner_reports",),
        EXCEPTION_THE_SETTINGS_REFUSE_SERVED: ("exceptions",),
        INDEPENDENT_APPROVAL_BY_THE_RUN_OR_ATTEMPT_STARTER: ("approval_identity",),
        NOT_AN_AUTHOR_APPROVAL_BY_AN_AUTHOR: ("approval_identity",),
        AUTHOR_APPROVAL_THE_SETTINGS_REFUSE: ("approval_identity",),
        ANOTHER_APPLIED_IDENTITIES: ("scanner_reports",),
        ANOTHER_CLOUD_ACCOUNT: ("scanner_reports",),
        ANOTHER_UNRESOLVED_RESOURCES: ("scanner_reports",),
        READING_MADE_TOO_LONG_BEFORE_THE_TOKEN: ("scanner_reports",),
        READING_MADE_AFTER_THE_RUN_ENDED: ("scanner_reports",),
        DRIFT_READING_MADE_TOO_LONG_BEFORE_THE_TOKEN: ("check_after_deployment",),
        DRIFT_READING_MADE_AFTER_THE_RUN_ENDED: ("check_after_deployment",),
    }
)
# The properties a served part whose kept copy differs from the signed one fails, by the part's name in
# ``ServedPartDigests``: every property about the apply job reads its details, and the approval order its approvals too.
FAILED_BY_SERVED_PART: Mapping[str, tuple[str, ...]] = MappingProxyType(
    {
        "approvals": ("approval_identity", "apply_job_approval_order"),
        "commit_review": ("commit_review",),
        "served_exceptions": ("exceptions",),
        "apply_job_details": tuple(CHECK_OF_PROPERTY),
    }
)


def _with_count(difference: StatementDifference, count: int) -> str:
    """The sentence of ``difference``, and how many more differences fail the same property."""
    more = "" if count == 0 else f" (and {count} more difference{'s' if count > 1 else ''})"
    return f"{difference.problem}{more}"


def _carries_a_drift_check(car: CAR) -> bool:
    return isinstance(car.change, IacRuntimeCheck) and car.change.drift_check is not None


def failed_by_differences(car: CAR, comparison: RecordComparison) -> dict[str, PropertyResult]:
    """The result of each property a difference of ``comparison`` fails, by property name: other applied identities
    documents than the statement signs fail the ``check_after_deployment`` of a record that carries a drift check too,
    which is compared with one of them."""
    found: dict[str, list[tuple[Result, StatementDifference]]] = {}
    for difference in comparison.differences:
        if isinstance(difference, ServedPartDiffers):
            names, failed = FAILED_BY_SERVED_PART[difference.part], SERVED_PART_DIFFERS
        else:
            names, failed = FAILED_BY_DIFFERENCE.get(difference.reason, ()), ("failed", difference.reason)
            if difference.reason == ANOTHER_APPLIED_IDENTITIES and _carries_a_drift_check(car):
                names = (*names, "check_after_deployment")
        for name in names:
            found.setdefault(name, []).append((failed, difference))
    return {name: result(*listed[0][0], _with_count(listed[0][1], len(listed) - 1)) for name, listed in found.items()}


def _counted(count: int, one: str, many: str) -> str:
    return f"{count} {one if count == 1 else many}"


def _stage_completeness(car: CAR, statement: RunStatement) -> PropertyResult:
    """``stage_completeness`` of the unit's subject that reports every stage it expects: verified when the run left no
    result it required of the record's unit unanswered and the server accepted every document its stages were to send
    beside their records; otherwise failed with the counts: for an unanswered result, as abandoned when the run was;
    for documents alone, as documents never accepted. Every expected stage of the unit accepted a record, since its
    subject holds them all."""
    gaps = statement.predicate.gaps
    unanswered = sum(gap.unit == car.unit for gap in gaps.unanswered_results)
    documents = sum(gap.unit == car.unit for gap in gaps.documents_never_accepted)
    if not unanswered and not documents:
        return result(*RUN_STATEMENT)
    run = statement.predicate.run
    ended = "was abandoned" if run.ending == "abandoned" else "closed"
    never_accepted = f"{_counted(documents, 'document', 'documents')} never accepted"
    if not unanswered:
        return result("failed", "documents_never_accepted", f"the run {ended} at {run.ended_at}: {never_accepted}")
    count = f"{_counted(unanswered, 'required result', 'required results')} never answered"
    if documents:
        count = f"{count}, and {never_accepted}"
    reason = "run_abandoned" if run.ending == "abandoned" else "required_results_unanswered"
    return result("failed", reason, f"the run {ended} at {run.ended_at}: {count}")


def _decided_again_detail(car: CAR) -> str:
    """The sentence of a ``verified`` ``policy_results``: how many evaluations the server decided again, from which
    inputs, and what it did not, counted from the record's evaluations. The inputs of an infrastructure record are the
    ones the record kept, so every value in them that the server did not serve stays the pipeline's word. Those of an
    image record are worked out from the record and what the server served, and the sentence names the parts that stay
    the pipeline's word."""
    total, again, scanners, other = evaluation_counts(car)
    failures = stated_process_failures(car)
    results = f"it got the same result for {again - failures}"
    if failures:
        results = (
            f"it got the same result for {again - failures}, and pass or not applicable for "
            f"{_counted(failures, 'error', 'errors')} the record states because the evaluator ran out of time or "
            "memory, or crashed (each stays an error in the record)"
        )
    vouches = ACTIVITIES[car.change.activity].inputs_the_pipeline_vouches_for
    if vouches is not None:
        pipeline = vouches([Stage(each) for each in car.stages])
        return (
            f"the server decided again {again} of {total} evaluations from inputs it worked out from the record and "
            f"from what it served: {results}; the pipeline's word: {pipeline}, and which assertions were evaluated; "
            f"not decided again: {other} the policy engine did not run over an input (no subject in scope, or no "
            f"evaluator ran: the pipeline's word) and {scanners} from a scanner, including scanners not run "
            "(see scanner_reports)"
        )
    return (
        f"the server decided again {again} of {total} evaluations from the inputs the record kept: {results}; not "
        f"decided again: {other} the policy engine did not run over an input (no subject in scope, or no evaluator "
        f"ran: the pipeline's word) and {scanners} from a scanner, including scanners not run (see scanner_reports); "
        "the pipeline's word: which assertions and subjects were evaluated, and every value in the inputs that the "
        "server did not serve"
    )


def policy_results_held(car: CAR, statement: RunStatement, record_digest: str) -> PropertyResult:
    """``policy_results`` of the record ``record_digest``, which ``statement`` holds for: what the statement says of the
    policy results of that record, read in the entry the statement has for it, against what the record holds."""
    # A statement that holds lists the record, so the entry is there; a reader that finds none stays with the pipeline's
    # word.
    accepted = _accepted_entry(car, statement, record_digest)
    entry = None if accepted is None else accepted.policy_results_decided_again
    if entry is None:
        return result("claimed_by_record", "decided_by_the_pipeline")
    held = evaluation_counts(car)[1]
    if held == 0:
        if entry == "no_result_to_decide_again":
            return result("not_assessed", "no_result_to_decide_again")
        detail = f"the run statement says {entry}, and the record holds no evaluation to decide again"
        return result("not_assessed", "no_result_to_decide_again", detail)
    if entry == "same_results":
        return result("verified", "decided_again_by_the_server", _decided_again_detail(car))
    if entry == "server_could_not_evaluate":
        return result("claimed_by_record", "server_could_not_evaluate")
    if entry == "not_decided_again":
        return result(
            "claimed_by_record",
            "decided_by_the_pipeline",
            "the run statement says the server did not decide this record's policy results again",
        )
    detail = f"the run statement says the record holds no evaluation to decide again, and it holds {held}"
    return result("claimed_by_record", "entry_does_not_match_the_record", detail)


def refusal_result(refusal: RefusedRecord | RefusedUpload) -> tuple[str, PropertyResult] | None:
    """The property and its result a record ``refusal`` lists as refused gives, when the server read it and refused it
    for a reason of ``POLICY_RESULTS_REFUSALS`` (``policy_results``) or of ``SCANNER_RESULTS_REFUSALS``
    (``scanner_reports``); None otherwise."""
    if not isinstance(refusal, RefusedRecord):
        return None
    if refusal.reason in POLICY_RESULTS_REFUSALS:
        return "policy_results", result("failed", refusal.reason, refusal_detail(refusal))
    if refusal.reason in SCANNER_RESULTS_REFUSALS:
        return "scanner_reports", result("failed", refusal.reason, refusal_detail(refusal))
    return None


def _accepted_entry(car: CAR, statement: RunStatement, record_digest: str) -> AcceptedRecord | None:
    """The entry ``statement`` has for the accepted record ``record_digest`` of ``car``'s unit, or None."""
    unit = next((listed for listed in statement.predicate.units if listed.unit == car.unit), None)
    return next(
        (
            accepted
            for stage in (unit.stages if unit is not None else [])
            for accepted in stage.accepted_records
            if accepted.digest == record_digest
        ),
        None,
    )


def scanner_results_stated(car: CAR, statement: RunStatement, record_digest: str) -> ScannerResultsCounted | None:
    """What ``statement`` says of the counting of the scanner results of the record ``record_digest`` of ``car``'s unit,
    copied from its entry for the record; None when it has no entry for it."""
    entry = _accepted_entry(car, statement, record_digest)
    return None if entry is None else entry.scanner_results_counted


def scanner_results_entry_held(
    found: PropertyResult, car: CAR, statement: RunStatement, record_digest: str, pin_held: bool
) -> PropertyResult:
    """``found``, the ``scanner_reports`` result, as a run statement that holds for the record leaves it: the same,
    unless the statement says the server counted the record's scanner results differently from what the record holds
    (``scanner_results_when_counted``) and the result has not failed. When the statement also holds a scanner pin the
    record names (``pin_held``), the result keeps the reason ``ran_by_iltero_cli`` and says the difference in its
    detail. Otherwise the result becomes ``claimed_by_record`` with the reason
    ``scanner_results_entry_does_not_match_the_record``."""
    stated = scanner_results_stated(car, statement, record_digest)
    held = scanner_results_when_counted(car)
    if stated is None or stated == held or found.state == "failed":
        return found
    detail = f"the run statement says {stated} for this record's scanner results, but the record gives {held}"
    if pin_held:
        return result(found.state, found.reason, detail)
    return result("claimed_by_record", "scanner_results_entry_does_not_match_the_record", detail)


def held_by_run_statement(
    car: CAR,
    files: KeptFiles,
    found: Mapping[str, PropertyResult],
    statement: RunStatement,
    comparison: RecordComparison,
    scanner_report_problems: list[tuple[str, str]],
) -> dict[str, PropertyResult]:
    """The results ``found`` of ``car``, which ``comparison`` shows its run statement holds for, as that statement
    leaves them. ``scanner_report_problems`` are those ``record_results`` read its ``scanner_reports`` result from."""
    held = dict(found)
    if (found["scanner_reports"].state, found["scanner_reports"].reason) == ("failed", "unknown_scanner_pin"):
        # Read again, so a scanner pin the statement holds is no longer unknown.
        held["scanner_reports"] = scanner_reports_result(
            car, scanner_report_problems, held_pins=pins_held_by_statement(car, statement)
        )
    held["exceptions"] = exceptions_result(
        car,
        files,
        served_copy_signed=True,
        approved_by_the_run_starter=statement.predicate.settings.exceptions_approved_by_the_run_starter,
    )
    if comparison.listed_as == "subject":
        if car.all_expected_stages_reported:
            held["stage_completeness"] = _stage_completeness(car, statement)
    else:
        detail = f"the run statement names a later record, {comparison.replaced_by}, that holds the later stages"
        held["stage_completeness"] = result(*LATER_RECORD_HOLDS_THE_LATER_STAGES, detail)
        if (held["check_after_deployment"].state, held["check_after_deployment"].reason) == STAGE_PENDING:
            held["check_after_deployment"] = result(*LATER_RECORD_HOLDS_THE_LATER_STAGES, detail)
    held = {name: _upgraded(name, kept) for name, kept in held.items()}
    unpinned = held["scanner_reports"]
    held["scanner_reports"] = scanner_pin_held(unpinned, car)
    held["scanner_reports"] = scanner_results_entry_held(
        held["scanner_reports"], car, statement, comparison.record_digest, held["scanner_reports"] != unpinned
    )
    held["policy_results"] = policy_results_held(car, statement, comparison.record_digest)
    if held["source_identity"].state == "verified":
        held["source_identity"] = result(*RUN_STATEMENT, _job_definitions(car, statement))
    return held


def _definition_words(definition: PipelineDefinition) -> str:
    """A pipeline definition as a reader names it: its repository and path, and the Git reference it was read at with
    its commit, or its commit alone when it was pinned to one."""
    read_at = (
        f"commit {definition.commit}" if definition.ref is None else f"{definition.ref} (commit {definition.commit})"
    )
    return f"{definition.repository}/{definition.path} at {read_at}"


def _job_definitions(car: CAR, statement: RunStatement) -> str:
    """The pipeline definition the CI system's identity token named for the job of each of the record's stages, as the
    statement signs it, each once, in the order of the stages."""
    # Only a statement that holds for the record is read here, and it lists the record as accepted for the record's
    # unit, so it names that unit.
    unit = next(listed for listed in statement.predicate.units if listed.unit == car.unit)
    held = {stage.value for stage in car.stages}
    named: list[str] = []
    for stage in unit.stages:
        words = _definition_words(stage.ci_job.job_definition)
        if stage.stage in held and words not in named:
            named.append(words)
    one = "the pipeline definition" if len(named) == 1 else "the pipeline definitions"
    return f"{one} the CI system's identity token named for each job: {'; '.join(named)}"


def refusal_detail(refusal: RefusedRecord | RefusedUpload) -> str:
    """Where the run statement lists a record as refused, from the entry ``refusal`` that lists it so: the list, the
    stage and the reason the server signed."""
    where = (
        "records the server read and refused"
        if isinstance(refusal, RefusedRecord)
        else "uploads refused before reading"
    )
    return f"the run statement lists this record among the {where}, at the {refusal.stage} stage, for {refusal.reason}"


def pins_held_by_statement(car: CAR, statement: RunStatement) -> frozenset[str]:
    """The scanner pins ``statement``, a run statement that holds for ``car``, holds: the one pin it signs for the
    record's unit, when a stage of ``car`` that names a scanner pin other than the shipped one states that same pin in
    its scan settings, which the statement was compared with (``Activity.stated_scan_settings``). Otherwise none. The
    pin it signs is the one its settings name or, for an image deploy, the one the scans of the build or external image
    accepted for the unit ran under."""
    unit = next((listed for listed in statement.predicate.units if listed.unit == car.unit), None)
    accepted = scans_accepted_for(unit)
    signed = accepted.scanner_pin_digest if accepted is not None else statement.predicate.settings.scanner_pin_digest
    activity = ACTIVITIES[car.change.activity]
    for stage, _ in stages_under_another_scanner_pin(car):
        stated = activity.stated_scan_settings(car, Stage(stage))
        if signed is not None and stated is not None and stated.stated_scanner_pin_digest == signed:
            return frozenset({signed})
    return frozenset()


def scanner_pin_held(found: PropertyResult, car: CAR) -> PropertyResult:
    """``found``, the ``scanner_reports`` result, as a run statement that holds for the record leaves it. A stage under
    another scanner pin than the shipped one is held to that pin by the statement only when the statement was compared
    with the pin the stage states (``Activity.stated_scan_settings``; a statement that held another would differ from
    the record). When every such stage is one whose scanners the record names in the stage itself, as a change made with
    an IaC tool does, the result is the one a run under the shipped pin gets. Otherwise it is left as it is: a stage
    that states no scan settings, and the vulnerability scans of an image build, scan or deploy, whose statement signs
    the pin and nothing of how each scan was run."""
    if (found.state, found.reason) != ("claimed_by_record", "ran_under_another_scanner_pin"):
        return found
    under = stages_under_another_scanner_pin(car)
    activity = ACTIVITIES[car.change.activity]
    stated = [activity.stated_scan_settings(car, Stage(stage)) for stage, _ in under]
    if any(settings is None or settings.vulnerability_scans is not None for settings in stated):
        return found
    pins = ", ".join(sorted({pin for _, pin in under}))
    return result("claimed_by_record", "ran_by_iltero_cli", f"the run statement holds the scanner pin {pins}")


def _upgraded(name: str, found: PropertyResult) -> PropertyResult:
    """``found``, the result of the property ``name``, as a run statement that holds for the record leaves it."""
    after = UPGRADED_BY_RUN_STATEMENT.get((name, (found.state, found.reason)))
    return found if after is None else result(*after, found.detail)
