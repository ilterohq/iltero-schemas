"""Comparing a record with the run statement it is read with.

``compare_record`` computes the record's digest itself: of the record's canonical JSON (RFC 8785), or, for a packaged
record, of the record it was packaged from (``packaged.unpackaged_record_digest``). It says how the statement lists
that digest (``RecordListing``) and lists, in this order, every way the record says what the statement does not:

1. another run: the statement of another run, listed alone, since nothing else of it applies;
2. a record of a run the server did not open;
3. another unit (left out for a record the statement lists as refused, whose unit need not be one of the run's),
   activity or environment;
4. a record the statement refused (as a record or as an upload), lists as received but not checked, lists as a
   conflicting upload, or does not list; when it lists the same bytes as refused and as not checked, the entry at the
   record's own unit and stage decides (``record_listing.gap_listing``), and the other entries are notes;
5. other expected stages than the run's settings, then, for a record of an environment, other allowed pipeline
   definitions than the settings (the unknown marker in their place is never the settings' list);
6. for each stage of the record, in the order of the lifecycle: a stage the statement does not list; a served part the
   record keeps a copy of whose digest is not the one signed; a commit, or a repository (only a record of a run the
   tool opened can name none, and then only its commit is compared), other than those of the CI job the server
   verified held the stage's token; an evaluation input of the stage that names another verified source than that CI
   job (``verified_sources``); other required assertions than the settings; fewer unanswered results of the unit and
   stage, of assertions the stage holds no evaluation of, than the required assertions the record's own coverage says
   it holds no evaluation of, at a stage where the statement does not list the record as an earlier copy; a reference
   time the record took from the server other than the signed time its activity binds the stage's server time to
   (``Activity.server_reference_times``): when the server issued the stage's token, or the reply it served the stage,
   a stage it issued no reply differing; another served bundle than the settings; for a stage that loaded it, other
   assertions listed as outside its activity than the settings exclude for that reason; a served bundle signed by a
   key the reader's trust set does not hold, or holds for another server than the statement's; another enforcement
   mode than the settings, at a stage before the deployment (every stage after it enforces: the record model refuses
   an advisory one); other checks enforced in advisory mode than the settings list, at a stage before the deployment;
   another served scanner check mapping than the settings; what the stage says it was held to for its scanners
   (``Activity.stated_scan_settings``) other than the settings: other scanner groups, then, at a stage that holds
   vulnerability scans, each database its scans matched against that is not the one of its scanner and role the
   settings name, by its registry, digest, size, schema version or build time (the same instant), another database age
   limit, and another scanner pin; for a unit that names the build the server accepted, an image deploy's, its
   databases and scanner pin are compared with that build's, which the statement signs, not with the settings; for the
   plan stage of an image build, a scanner report written before the stage's token was issued, allowing
   ``RUNNER_CLOCK_ALLOWANCE_SECONDS`` for the runner's clock (there is no later bound: the statement does not sign
   when the token expires, and the server checks that); an exception the settings refuse, which the stage's kept copy
   of its served exceptions holds (``served_exception_differences``); an ``independent`` approval of a CI deployment
   review whose approver is the account the statement names as the run's starter or as the starter of the attempt the
   approval is for (``approval_differences``); a reply the statement says the server issued the stage before it issued
   the stage's token, which the server never does: the CLI asks for the reply with the token;
7. for an image deploy, another build than the one the server accepted, then another external image than the one it
   accepted (``deploy_acceptance_differences``); for an external image scan, another image than the settings name;
8. for a runtime check, other applied identities documents than the settings name, a cloud account the settings do not
   expect, another document of unresolved resources than the statement signs, and a reading made before the runtime
   stage's token was issued or after the run ended (``runtime_differences``).

It never raises for a difference. An accepted record that a later one replaced at its stage is listed, with the note
``record_not_the_one_that_counts``. A record of an image deploy whose accepted external image is the one the statement
signs has the note ``external_image_accepted_by_its_digest``. When the statement names the upload that exceeded the
run's upload budget, the record whose digest it names has the note ``record_exceeded_the_upload_budget``, and any other
record the statement does not list the note ``record_may_have_been_refused_for_the_upload_budget``: the server refused
every later upload without listing it. The upload budget never changes how a record is listed. A part the server
signed for a stage that the record keeps no copy of (it keeps a marker or nothing) is not compared, and is returned in
``not_compared``, as is a stage's CI job when an evaluation input of the stage is not given or cannot be read. A stage's
served
exceptions are compared by the digest the record names for its copy, which is the digest of the copy's canonical JSON
(RFC 8785), the form ``payload.served_part_digest`` takes; the record's kept-file checks hold the copy to that digest.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from iltero_schemas.canonical.common.encoding import digest_of
from iltero_schemas.change_types.common.registry import ACTIVITIES
from iltero_schemas.models.common.advisory_mode_checks import ADVISORY_STAGES
from iltero_schemas.models.common.car import CAR, StageRecord
from iltero_schemas.models.common.fields import (
    OUTSIDE_THE_ACTIVITY,
    RUN_STAGES,
    nanoseconds_between,
    parse_timestamp,
)
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.models.common.run_settings import RunSettings
from iltero_schemas.models.common.run_statement import (
    CI_JOB_OF_THE_EVALUATION_INPUTS,
    RecordListing,
    StageStatement,
)
from iltero_schemas.models.common.run_statement_gaps import Gaps
from iltero_schemas.models.common.run_statement_server_parts import ServedPartDigests
from iltero_schemas.models.common.unknown_markers import NotReadByTheStage, NotSuppliedByTheServer
from iltero_schemas.models.iac.apply_job_details import ApplyJobDetails
from iltero_schemas.models.image.deploy import AcceptedImageScans, accepted_scans
from iltero_schemas.statement.approval_differences import Starters, approval_differences, starters_of
from iltero_schemas.statement.deploy_acceptance_differences import deploy_acceptance_differences
from iltero_schemas.statement.packaged import unpackaged_record_digest
from iltero_schemas.statement.payload import apply_job_details_digest, served_part_digest
from iltero_schemas.statement.reasons import (
    ALLOWED_PIPELINE_DEFINITIONS_DIFFER,
    ANOTHER_ACTIVITY,
    ANOTHER_ENVIRONMENT,
    ANOTHER_PRODUCTION_FLAG,
    ANOTHER_RUN,
    ANOTHER_UNIT,
    ASSERTIONS_OUTSIDE_THE_ACTIVITY_DIFFER,
    BUNDLE_DIFFERS,
    BUNDLE_OF_ANOTHER_SERVER,
    CHECKS_ENFORCED_IN_ADVISORY_MODE_DIFFER,
    CI_JOB_DIFFERS,
    ENFORCEMENT_MODE_DIFFERS,
    EXPECTED_STAGES_DIFFER,
    REFERENCE_TIME_DIFFERS,
    REPLY_ISSUED_BEFORE_TOKEN_ISSUED,
    REQUIRED_ASSERTIONS_DIFFER,
    REQUIRED_RESULTS_LEFT_OUT_NOT_LISTED,
    RUN_NOT_OPENED_BY_THE_SERVER,
    SCANNER_CHECK_MAPPING_DIFFERS,
    SERVED_PART_DIFFERS,
    STAGE_NOT_LISTED,
)
from iltero_schemas.statement.record_listing import listing_difference, listing_of, notes_of
from iltero_schemas.statement.runtime_differences import runtime_differences
from iltero_schemas.statement.scan_settings import (
    scan_settings_differences,
    scanner_report_after_the_run_ended,
    scanner_report_before_the_token,
)
from iltero_schemas.statement.scan_target_differences import scan_target_differences
from iltero_schemas.statement.served_exception_differences import served_exception_differences
from iltero_schemas.statement.served_input_parts import INPUT_SERVED_PARTS, served_input_part_digests
from iltero_schemas.statement.verified_sources import verified_source_differences
from iltero_schemas.statement.verify import Key, VerifiedRunStatement
from iltero_schemas.trust import SigningKey

__all__ = [
    "NotCompared",
    "RecordComparison",
    "ServedPartDiffers",
    "StatementDifference",
    "compare_record",
    "kept_served_parts",
]


@dataclass(frozen=True)
class StatementDifference:
    """One thing a comparison found: a code of ``reasons.RECORD_DIFFERENCES`` or ``reasons.RECORD_NOTES``, and a
    sentence."""

    reason: str
    problem: str


@dataclass(frozen=True)
class ServedPartDiffers(StatementDifference):
    """A ``served_part_differs`` difference, with the stage and the part's name in ``ServedPartDigests`` it is about, so
    a verifier tells which property it fails."""

    stage: str
    part: str


@dataclass(frozen=True)
class NotCompared:
    """A part of a stage the comparison could not make: one the server signed that the record keeps no copy of, by the
    part's name in ``ServedPartDigests``, or the CI job of the stage's evaluation inputs
    (``CI_JOB_OF_THE_EVALUATION_INPUTS``) when an input is not given or cannot be read."""

    stage: str
    part: str


@dataclass(frozen=True)
class RecordComparison:
    """What comparing a record with its statement found: the record's digest, how the statement lists it, the record
    that replaced it (for a counting record that is not the subject, the subject; for an earlier copy, the record that
    counts at its stage; otherwise None), the differences, the notes, and the parts not compared."""

    record_digest: str
    listed_as: RecordListing
    replaced_by: str | None
    differences: list[StatementDifference]
    notes: list[StatementDifference]
    not_compared: list[NotCompared]


def kept_served_parts(stage: StageRecord) -> ServedPartDigests:
    """The digest of each served part ``stage`` keeps a copy of, in the shape a statement signs them; None for a part
    it keeps a marker in place of, or nothing."""
    commit_review = stage.commit_review
    return ServedPartDigests(
        approvals=served_part_digest([approval.model_dump(mode="json") for approval in stage.approvals])
        if isinstance(stage.approvals, list)
        else None,
        commit_review=None
        if commit_review is None or isinstance(commit_review, (NotSuppliedByTheServer, NotReadByTheStage))
        else served_part_digest(commit_review.model_dump(mode="json", by_alias=True)),
        served_exceptions=None if stage.served_exceptions is None else stage.served_exceptions.digest,
        apply_job_details=apply_job_details_digest(stage.apply_job_details)
        if isinstance(stage.apply_job_details, ApplyJobDetails)
        else None,
        evaluations=None,
        attestation_outcome=None,
    )


def _served_part_differs(name: str, part: str) -> ServedPartDiffers:
    what = f"the {name} stage's copy of its {part.replace('_', ' ')} is not the one the run statement signs"
    return ServedPartDiffers(SERVED_PART_DIFFERS, what, name, part)


def _served_parts(
    car: CAR, stage: StageRecord, signed: StageStatement, files: KeptFiles, not_compared: list[NotCompared]
) -> list[StatementDifference]:
    """How the parts served ``stage`` differ from ``signed``'s digests: the parts the record keeps, then the inputs'."""
    name = stage.stage.value
    kept, served = kept_served_parts(stage), signed.served_parts
    found: list[StatementDifference] = []
    for part in ServedPartDigests.model_fields:
        if part in INPUT_SERVED_PARTS:
            continue
        copy, signed_digest = getattr(kept, part), getattr(served, part)
        if copy is None:
            if signed_digest is not None:
                not_compared.append(NotCompared(name, part))
        elif copy != signed_digest:
            found.append(_served_part_differs(name, part))
    carried = served_input_part_digests(car, signed, files.inputs)
    for part in INPUT_SERVED_PARTS:
        signed_digest = getattr(served, part)
        digests = carried.digests[part]
        if (digests and digests != {signed_digest}) or (carried.marked[part] and signed_digest is not None):
            found.append(_served_part_differs(name, part))
        elif signed_digest is not None and (carried.unread or not digests):
            not_compared.append(NotCompared(name, part))
    return found


def _ci_job(name: str, car: CAR, signed: StageStatement) -> list[StatementDifference]:
    source = car.subject.source
    found: list[StatementDifference] = []
    if source.commit.sha != signed.ci_job.commit:
        found.append(
            StatementDifference(
                CI_JOB_DIFFERS, f"the record's commit is not the one the CI job of the {name} stage was verified for"
            )
        )
    if source.repository is not None and source.repository.name != signed.ci_job.repository:
        found.append(
            StatementDifference(
                CI_JOB_DIFFERS, f"the record's repository is not the one the CI job of the {name} stage ran in"
            )
        )
    return found


@dataclass(frozen=True)
class _Run:
    """What a record's stages are compared with besides the statement's stages: the run's settings, the server that
    opened it, the trust set the reader holds, the record's unit and digest, the statement's gaps, the build the
    server accepted for the unit, or the external image it accepted, as the scans it cites (None for a unit that
    names neither), the files the record's stages kept, the time
    the run ended, and the starters the statement names."""

    settings: RunSettings
    server: str
    keys: Mapping[str, SigningKey]
    unit: str
    record_digest: str
    gaps: Gaps
    accepted: AcceptedImageScans | None
    files: KeptFiles
    ended_at: str
    starters: Starters


def _server_time_differs(car: CAR, stage: StageRecord, signed: StageStatement) -> bool:
    """Whether ``stage`` took its reference time from the server, and it is not the signed time its activity binds
    the stage's server time to; a stage the server issued no reply differs when that time is when it issued one."""
    if stage.reference_time.source != "server":
        return False
    bound = ACTIVITIES[car.change.activity].server_reference_times.get(stage.stage)
    if bound == "token_issued_at":
        signed_time: str | None = signed.token_issued_at
    else:
        signed_time = signed.reply.issued_at if bound == "reply_issued_at" and signed.reply is not None else None
    return signed_time is None or parse_timestamp(stage.reference_time.value) != parse_timestamp(signed_time)


def _left_out_not_listed(stage: StageRecord, signed: StageStatement, run: _Run) -> bool:
    """Whether the statement lists fewer unanswered results of the unit at ``stage`` than the required assertions the
    record's own coverage holds no evaluation of, counting only assertions the stage holds no evaluation of: an
    assertion it evaluated, with any status, answers itself. The record is one that stands at the stage, not an earlier
    copy a later record replaced there. The record names how many required assertions it left out, not which: their
    ids are only in the stage's kept assertion index."""
    if any(accepted.digest == run.record_digest and not accepted.counts for accepted in signed.accepted_records):
        return False
    coverage = stage.coverage
    answered = {key.rpartition("@")[0] for key in coverage.subjects_per_assertion}
    left_out = coverage.assertions_required.value - len(coverage.subjects_per_assertion)
    listed = {
        gap.assertion
        for gap in run.gaps.unanswered_results
        if gap.unit == run.unit and gap.stage == signed.stage and gap.assertion not in answered
    }
    return len(listed) < left_out


def _held_to_the_settings(car: CAR, stage: StageRecord, signed: StageStatement, run: _Run) -> list[str]:
    """The codes of the ways ``stage`` was not held to the run's settings and gaps, the server's times and its keys."""
    settings = run.settings
    found: list[str] = []
    if settings.required_assertion_digests.get(signed.stage) != (
        stage.coverage.assertions_required.required_assertion_digest
    ):
        found.append(REQUIRED_ASSERTIONS_DIFFER)
    if _left_out_not_listed(stage, signed, run):
        found.append(REQUIRED_RESULTS_LEFT_OUT_NOT_LISTED)
    if _server_time_differs(car, stage, signed):
        found.append(REFERENCE_TIME_DIFFERS)
    bundle = stage.execution.bundle
    if (
        bundle is not None
        and bundle.kind == "server"
        and (bundle.content_digest, bundle.tarball_digest)
        != (
            settings.bundle_content_digest,
            settings.bundle_tarball_digest,
        )
    ):
        found.append(BUNDLE_DIFFERS)
    if (
        bundle is not None
        and bundle.kind == "server"
        and {each.id for each in stage.excluded_assertions}
        != {each.id for each in settings.excluded_assertions if each.reason == OUTSIDE_THE_ACTIVITY}
    ):
        found.append(ASSERTIONS_OUTSIDE_THE_ACTIVITY_DIFFER)
    if bundle is not None and bundle.kind == "server":
        key = run.keys.get(bundle.key_id or "")
        if key is None or key.server != run.server:
            found.append(BUNDLE_OF_ANOTHER_SERVER)
    if stage.enforcement_mode != settings.enforcement_mode and stage.stage in ADVISORY_STAGES:
        found.append(ENFORCEMENT_MODE_DIFFERS)
    if (
        stage.stage in ADVISORY_STAGES
        and stage.checks_enforced_in_advisory_mode != settings.checks_enforced_in_advisory_mode
    ):
        found.append(CHECKS_ENFORCED_IN_ADVISORY_MODE_DIFFER)
    served = [used.descriptor_digest for used in (stage.scanners.scanner_check_mappings if stage.scanners else [])]
    if any(found_digest not in (None, settings.scanner_check_mapping_descriptor_digest) for found_digest in served):
        found.append(SCANNER_CHECK_MAPPING_DIFFERS)
    return found


_SETTINGS_SENTENCES = {
    REQUIRED_ASSERTIONS_DIFFER: "the assertions the {} stage was required to evaluate are not those of the run's "
    "settings",
    REQUIRED_RESULTS_LEFT_OUT_NOT_LISTED: "the {} stage left out required assertions that the run statement does not "
    "list as unanswered",
    REFERENCE_TIME_DIFFERS: "the {} stage's reference time is not the time the run statement signs for its server time",
    ASSERTIONS_OUTSIDE_THE_ACTIVITY_DIFFER: "the {} stage lists other assertions as outside its activity than the "
    "run's settings",
    BUNDLE_DIFFERS: "the {} stage loaded another bundle than the one the run's settings name",
    BUNDLE_OF_ANOTHER_SERVER: "the {} stage loaded a bundle signed by a key that is not one of the server that opened "
    "the run",
    ENFORCEMENT_MODE_DIFFERS: "the {} stage ran in another enforcement mode than the run's settings",
    CHECKS_ENFORCED_IN_ADVISORY_MODE_DIFFER: "the {} stage was held to other checks enforced in advisory mode than the "
    "run's settings list",
    SCANNER_CHECK_MAPPING_DIFFERS: "the {} stage applied another served scanner check mapping than the run's settings",
}


def _stage_differences(
    car: CAR, stage: StageRecord, signed: StageStatement, run: _Run, not_compared: list[NotCompared]
) -> list[StatementDifference]:
    """How one stage of ``car`` differs from what the statement signs of it, in the order the module describes."""
    name = stage.stage.value
    found = _served_parts(car, stage, signed, run.files, not_compared) + _ci_job(name, car, signed)
    source_differences, inputs_unread = verified_source_differences(car, signed, run.files.inputs)
    found += [StatementDifference(code, sentence) for code, sentence in source_differences]
    if inputs_unread:
        not_compared.append(NotCompared(name, CI_JOB_OF_THE_EVALUATION_INPUTS))
    found += [
        StatementDifference(code, _SETTINGS_SENTENCES[code].format(name))
        for code in _held_to_the_settings(car, stage, signed, run)
    ]
    found += [
        StatementDifference(code, sentence)
        for code, sentence in [
            *scan_settings_differences(car, stage, run.settings, run.accepted),
            *scanner_report_before_the_token(car, stage, signed),
            *scanner_report_after_the_run_ended(car, stage, run.ended_at),
        ]
    ]
    found += [
        StatementDifference(code, sentence)
        for code, sentence in served_exception_differences(stage, run.settings, run.files)
    ]
    found += [
        StatementDifference(code, sentence)
        for code, sentence in approval_differences(stage, run.starters, run.settings.change_author_approvals)
    ]
    if signed.reply is not None and nanoseconds_between(signed.token_issued_at, signed.reply.issued_at) < 0:
        found.append(
            StatementDifference(
                REPLY_ISSUED_BEFORE_TOKEN_ISSUED,
                f"the run statement says the server issued the {name} stage its reply before it issued the stage's "
                "token",
            )
        )
    return found


def compare_record(
    car: CAR,
    verified: VerifiedRunStatement[Key],
    keys: Mapping[str, SigningKey],
    files: KeptFiles,
    unpackaged_paths: Mapping[str, str] | None = None,
) -> RecordComparison:
    """``car`` compared with ``verified``, a statement ``verify.verify_run_statement`` verified against the trust set
    ``keys``, which the stages' bundle keys are looked up in. ``files`` are the files the record's stages kept: the
    evaluation inputs (``KeptFiles.inputs``) and the exceptions the server served (``KeptFiles.served_exceptions``).
    ``unpackaged_paths`` is given exactly when ``car`` is a packaged record: the paths its path fields held before it
    was packaged (``packaged.package_record``).

    Raises ``packaged.PackagedRecordError`` when those paths do not make the record it was packaged from.
    """
    record_digest = (
        digest_of(car.model_dump(mode="json", by_alias=True))
        if unpackaged_paths is None
        else unpackaged_record_digest(car, unpackaged_paths)
    )
    statement = verified.statement
    predicate = statement.predicate
    run = predicate.run
    if car.run.id != run.id:
        another = StatementDifference(ANOTHER_RUN, "the run statement is the statement of another run")
        return RecordComparison(record_digest, "not_listed", None, [another], [], [])
    found: list[StatementDifference] = []
    if car.run.opened_by != "server":
        found.append(
            StatementDifference(RUN_NOT_OPENED_BY_THE_SERVER, "the record says the server did not open its run")
        )
    unit = next((listed for listed in predicate.units if listed.unit == car.unit), None)
    listed_as, replaced_by = listing_of(car, record_digest, unit, statement)
    # A refused record's, or a record not checked's, unit need not be one of the run's: that is the difference that
    # matters.
    if unit is None and listed_as not in ("refused", "not_checked"):
        found.append(StatementDifference(ANOTHER_UNIT, "the record's unit is not a unit of the run statement"))
    if car.change.activity != run.activity:
        found.append(StatementDifference(ANOTHER_ACTIVITY, "the record's activity is not the run's"))
    if car.subject.environment_name != run.environment:
        found.append(StatementDifference(ANOTHER_ENVIRONMENT, "the record's environment is not the run's"))
    served = car.subject.environment.production if car.subject.environment is not None else None
    if isinstance(served, bool) and served != run.production:
        found.append(StatementDifference(ANOTHER_PRODUCTION_FLAG, "the record's production flag is not the run's"))
    listing = listing_difference(car, listed_as, record_digest, statement)
    if listing is not None:
        found.append(StatementDifference(*listing))
    notes = [StatementDifference(*each) for each in notes_of(car, unit, listed_as, record_digest, statement)]
    settings = predicate.settings
    if [stage.value for stage in car.expected_stages] != settings.expected_stages:
        found.append(StatementDifference(EXPECTED_STAGES_DIFFER, "the record's expected stages are not the run's"))
    environment = car.subject.environment
    if environment is not None and environment.allowed_pipeline_definitions != settings.allowed_pipeline_definitions:
        found.append(
            StatementDifference(
                ALLOWED_PIPELINE_DEFINITIONS_DIFFER,
                "the pipeline definitions the record's environment allows are not those of the run's settings",
            )
        )
    not_compared: list[NotCompared] = []
    against = _Run(
        settings,
        verified.key.server,
        keys,
        car.unit,
        record_digest,
        predicate.gaps,
        accepted_scans(unit.accepted_build if unit.accepted_build is not None else unit.accepted_external_image)
        if unit is not None
        else None,
        files,
        run.ended_at,
        starters_of(predicate),
    )
    if unit is not None:
        signed_stages: dict[str, StageStatement] = {signed.stage: signed for signed in unit.stages}
        for stage, kept in sorted(car.stages.items(), key=lambda item: RUN_STAGES.index(item[0].value)):
            signed = signed_stages.get(stage.value)
            if signed is None:
                found.append(
                    StatementDifference(
                        STAGE_NOT_LISTED, f"the run statement lists no {stage.value} stage for this unit"
                    )
                )
                continue
            found += _stage_differences(car, kept, signed, against, not_compared)
        found += [StatementDifference(code, sentence) for code, sentence in deploy_acceptance_differences(car, unit)]
    found += [StatementDifference(*each) for each in scan_target_differences(car, settings)]
    found += [StatementDifference(*each) for each in runtime_differences(car, predicate)]
    return RecordComparison(record_digest, listed_as, replaced_by, found, notes, not_compared)
