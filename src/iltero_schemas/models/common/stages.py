"""How a record's stages hold together: with each other, with the plan, and with their events.

Two kinds of rule live here. The structure — which stages a record has, in
which order, and which events belong to which — must hold for a record to be
read at all. The integrity checks compare each value a reader can recompute
with what it recomputes to: the change digest and every digest bound to it,
each stage's counts from its events, its verdict from its counts, and the
record's top level from its stages. They are listed as problems, so that a
verifier can report an edited value as an integrity failure rather than as a record it
cannot read.
"""

from __future__ import annotations

from collections import Counter
from typing import TYPE_CHECKING, Final

from iltero_schemas.assertions.built_in import BUILT_INS
from iltero_schemas.canonical.common.assertion_set import required_assertion_digest
from iltero_schemas.canonical.common.encoding import digest
from iltero_schemas.canonical.common.record import record_uuid
from iltero_schemas.change_types.common.expected_status import expected_status_problems
from iltero_schemas.change_types.common.registry import ACTIVITIES
from iltero_schemas.models.common.advisory_mode_checks import ADVISORY_STAGES, check_checks_enforced_in_advisory_mode
from iltero_schemas.models.common.assertion import COMBINATIONS, Stage, TargetKind
from iltero_schemas.models.common.change_type import IAC_RUNTIME_CHECK_ACTIVITY, IMAGE_RELEASE_TYPE
from iltero_schemas.models.common.checks_only_a_server_decides import (
    check_values_only_a_server_supplies,
    miscounted_values_only_a_server_supplies,
)
from iltero_schemas.models.common.coverage import StageOutcome, stage_outcome, state_not_read_reason_problem
from iltero_schemas.models.common.coverage_gaps import (
    SELECTED_TYPE_GAP_KINDS,
    StateNotReadGap,
    UnitDocumentGap,
    count_of,
)
from iltero_schemas.models.common.event import OpaEvaluator
from iltero_schemas.models.common.event_order import check_event_order
from iltero_schemas.models.common.events_file import events_file_bytes
from iltero_schemas.models.common.evidence_status import STATE_REASON
from iltero_schemas.models.common.member_paths import check_cited_paths
from iltero_schemas.models.common.record_coverage import combine_in_order, record_evidence_status
from iltero_schemas.models.common.record_redaction import check_one_redaction_policy
from iltero_schemas.models.common.redaction import RedactedKind, check_value_changes
from iltero_schemas.models.common.register import check_register
from iltero_schemas.models.common.stage_counts import count_problems
from iltero_schemas.models.common.stage_scope import check_scope
from iltero_schemas.models.common.stage_server_held_parts import check_approvals, check_commit_review
from iltero_schemas.models.common.verdicts import stage_scanner_requirements
from iltero_schemas.models.iac.postponed_checks import check_postponed_checks, open_postponed_checks
from iltero_schemas.models.iac.runtime_record_rows import record_rows, row_count_problems
from iltero_schemas.models.iac.scanner_results import check_scanner_results
from iltero_schemas.models.iac.scanner_results_not_required import (
    check_scanner_results_not_required,
    miscounted_from_the_record,
)
from iltero_schemas.profiles import reads_part

if TYPE_CHECKING:
    from iltero_schemas.change_types.common.activity import Activity
    from iltero_schemas.models.common.car import CAR, StageRecord

__all__ = [
    "RECORD_LISTS_NO_EVENTS",
    "REDACTED_INPUT_KIND",
    "RUNTIME_READING",
    "RUNTIME_RECORD_LISTS_EVENTS",
    "SCOPE_COUNTED_FROM",
    "STAGES_THAT_REDACT_NOTHING",
    "change_digest_problems",
    "check_structure",
    "integrity_problems",
    "record_outcome",
    "scope_counted_from",
]

# How a stage counts its subjects, by their kind: resources by enumerating the plan, a change, a deployment or a
# built artifact as its one unit. Only the plan stage enumerates the plan's resources.
SCOPE_COUNTED_FROM: dict[TargetKind, str] = {
    TargetKind.RESOURCE: "plan_resource_enumeration",
    TargetKind.CHANGE: "change_unit",
    TargetKind.DEPLOYMENT: "deployment_unit",
    TargetKind.ARTIFACT: "artifact_unit",
}
# How the runtime stage counts its subjects, whatever their kind: each resource its reading of the environment names.
RUNTIME_READING: Final = "runtime_reading"
# Why a runtime check's record is refused when it lists events, or any other record is refused when it lists none.
RUNTIME_RECORD_LISTS_EVENTS: Final = (
    "a runtime check's record lists no events and its stages name no events file: its evaluations are in the files "
    "its body lists"
)
RECORD_LISTS_NO_EVENTS: Final = "a record lists its events and each of its stages names its events file"


def scope_counted_from(activity: Activity, stage: Stage, kinds: set[TargetKind]) -> str | None:
    """How a stage of ``activity`` whose evaluations are about subjects of ``kinds`` counts them; None when nothing
    fixes it.

    A stage's evaluations are about one kind of subject, one its change type's assertions can target. A stage with no
    evaluations counts by the one kind they can target, if there is one. Only the plan stage enumerates the plan's
    resources; how a later stage counts resources is not fixed, except the runtime stage, which counts the resources of
    its reading.
    """
    combinations = COMBINATIONS[activity.change_type]
    valid = {kind for _type, valid_stage, kind in combinations if valid_stage is stage}
    if stage is Stage.POST_VERIFY:
        # A postponed plan check settled here is about a resource; the stage still counts its own subject.
        kinds = kinds - {TargetKind.RESOURCE}
    if len(kinds) > 1:
        raise ValueError(f"the {stage.value} stage's evaluations are about one kind of subject")
    if not kinds <= valid:
        raise ValueError(f"the {stage.value} stage's evaluations are about subjects its assertions can target")
    if stage is Stage.RUNTIME:
        return RUNTIME_READING
    kind = next(iter(kinds or valid)) if len(kinds or valid) == 1 else None
    if kind is None or (kind is TargetKind.RESOURCE and stage is not Stage.PLAN):
        return None
    return SCOPE_COUNTED_FROM[kind]


# What each stage of a record redacts before its checks read it: what the plan stage observed, the parts the
# pre-deploy stage was given, the deployment the post-deploy stage read, the drift check the post-verify stage read, and
# the deployed resources the runtime stage read.
REDACTED_INPUT_KIND: dict[Stage, RedactedKind] = {
    Stage.PLAN: "observation",
    Stage.PRE_DEPLOY: "given_parts",
    Stage.POST_DEPLOY: "deployment",
    Stage.POST_VERIFY: "drift_check",
    Stage.RUNTIME: "deployed_resources",
}
# The stages whose part the record keeps as it is, unredacted, so the stage's redaction report is of that part and
# lists no path: none redacted, left unknown or allowed through.
STAGES_THAT_REDACT_NOTHING = (Stage.POST_DEPLOY, Stage.POST_VERIFY)
_ORDER = list(Stage)


def _settled_at_post_verify(car: CAR) -> set[str]:
    """The assertions a post-verify stage evaluates to settle checks the plan stage postponed."""
    return {
        f"{e.assertion.id}@{e.assertion.version}"
        for e in car.events_if_listed
        if e.evaluation.stage is Stage.POST_VERIFY and TargetKind(e.subject.kind) is TargetKind.RESOURCE
    }


def _assertions_of(car: CAR, stage: Stage) -> set[str]:
    """The assertions ``stage`` evaluates, each as ``<id>@<version>``: those of its events, or, at a runtime check's
    runtime stage, which lists none, of its rows."""
    rows = record_rows(car)
    if rows is not None:
        return {f"{row.assertion.id}@{row.assertion.version}" for row in rows} if stage is Stage.RUNTIME else set()
    return {f"{e.assertion.id}@{e.assertion.version}" for e in car.listed_events if e.evaluation.stage is stage}


def _evaluated_ids(car: CAR) -> set[str]:
    """The ids of the assertions the record evaluates: those of its events, or of its rows for a runtime check's."""
    rows = record_rows(car)
    return {row.assertion.id for row in rows} if rows is not None else {e.assertion.id for e in car.listed_events}


def _check_excluded_not_evaluated(stage: Stage, record: StageRecord, evaluated_ids: set[str]) -> None:
    """An assertion a stage lists as outside its activity has no event, of any version, at any stage of the record,
    and is not one of the stage's checks enforced in advisory mode."""
    excluded = {each.id for each in record.excluded_assertions}
    if excluded & evaluated_ids:
        raise ValueError(
            f"the {stage.value} stage lists an assertion as outside its activity that the record evaluates"
        )
    if excluded & set(record.checks_enforced_in_advisory_mode or []):
        raise ValueError(
            f"the {stage.value} stage lists an assertion as outside its activity that it enforces in advisory mode"
        )


def _check_order(car: CAR, activity: Activity) -> None:
    """The record starts at its activity's first stage, and runs its stages in order."""
    expected = list(car.expected_stages)
    if len(set(expected)) != len(expected) or expected != sorted(expected, key=_ORDER.index):
        raise ValueError("the expected stages are named once each, in the order they run")
    first = activity.stages[0]
    if not expected or expected[0] is not first or first not in car.stages:
        raise ValueError(f"a record starts at its {first.value} stage")
    if Stage.RUNTIME in expected and Stage.RUNTIME not in activity.stages:
        raise ValueError(
            f"a record of {activity.name} has no runtime stage: only a runtime check reads what is deployed"
        )
    if Stage.POST_VERIFY in car.stages and Stage.POST_DEPLOY not in car.stages:
        raise ValueError("a record verifies a deployment only after its post-deploy stage")


def _check_checked_content_of_events(car: CAR, activity: Activity) -> None:
    """Every event names the content the record's change checked, whichever stage it came from."""
    checked = activity.checked_content(car)
    if any(event.provenance.checked_content != checked for event in car.events_if_listed):
        raise ValueError("every event names the content the record's change checked")


def _check_run_of_events(car: CAR) -> None:
    """Every event belongs to the record's run, unit and activity, so no evaluation from another run can be added."""
    own = (car.run.id, car.unit)
    if any((e.provenance.run.id, e.provenance.run.unit) != own for e in car.events_if_listed):
        raise ValueError("every event names the record's run, how that run was opened, and the record's unit")
    if any(event.evaluation.activity != car.change.activity for event in car.events_if_listed):
        raise ValueError("every event names the record's activity")


def _check_always_evaluated(car: CAR, activity: Activity) -> None:
    """Each built-in assertion of the activity is evaluated once, at its own stage, once that stage has reported, and
    found to apply to the stage's one subject, unless the status the record gives it is not_applicable."""
    foreign = {
        assertion_id for assertion_id in _evaluated_ids(car) if assertion_id in BUILT_INS
    } - activity.built_in_ids
    if foreign:
        raise ValueError(f"{min(foreign)} is a built-in assertion of another activity, not of {activity.name}")
    expected = activity.expected_statuses(car)
    for stage, ids in activity.always_evaluated.items():
        for assertion_id in sorted(ids):
            found = [e for e in car.events_if_listed if e.assertion.id == assertion_id]
            if any(e.evaluation.stage is not stage for e in found) or len(found) != (stage in car.stages):
                raise ValueError(f"{assertion_id} is evaluated once, at the {stage.value} stage, once it has reported")
            not_applicable = bool(found) and found[0].evaluation.status == "not_applicable"
            if not_applicable and expected.get(assertion_id) != "not_applicable":
                raise ValueError(f"{assertion_id} always applies to the {stage.value} stage's one subject")


def _check_redacts_nothing(stage: Stage, record: StageRecord) -> None:
    """The stage's redaction report is of the part it counts, and lists no path: the record keeps that part as it is."""
    if record.redaction.input.digest != record.coverage.subjects_in_scope.source_digest:
        raise ValueError(f"the {stage.value} stage's redaction report is of the part it counts")
    if record.redaction.redacted or record.redaction.unknown or record.redaction.exempted:
        raise ValueError(f"the {stage.value} stage redacts nothing: the part it counts is kept as it is")


def _check_hides_no_given_part(record: StageRecord) -> None:
    """The pre-deploy stage's redaction report lists no path: every input holds the given parts as given."""
    if record.redaction.redacted or record.redaction.unknown or record.redaction.exempted:
        raise ValueError("the pre-deploy stage's redaction report hides no value in the given parts its inputs hold")


def _check_execution_and_events(car: CAR, activity: Activity, stage: Stage, record: StageRecord) -> None:
    """A stage that names the bundle it loaded although it ran no evaluator is a runtime check's runtime stage, whose
    checks scanners decide, and lists no evaluation an OPA evaluator decided."""
    execution = record.execution
    if execution.evaluator is not None or execution.bundle is None:
        return
    if not (stage is Stage.RUNTIME and activity.name == IAC_RUNTIME_CHECK_ACTIVITY):
        raise ValueError("only a runtime check's runtime stage may name the bundle it loaded although no evaluator ran")
    if any(
        isinstance(event.provenance.evaluator, OpaEvaluator)
        for event in car.events_if_listed
        if event.evaluation.stage is stage
    ):
        raise ValueError(
            f"the {stage.value} stage ran no evaluator, so it lists no evaluation a policy evaluator "
            "(OPA, Open Policy Agent) decided"
        )


def _check_events_listed_or_in_files(car: CAR) -> None:
    """A runtime check's record lists no event and its stage names no events file (both null), since its evaluations
    are in the files its body lists; every other record lists its events and each stage names its events file."""
    keeps_files = record_rows(car) is not None
    if keeps_files and (car.events is not None or any(record.events is not None for record in car.stages.values())):
        raise ValueError(RUNTIME_RECORD_LISTS_EVENTS)
    if not keeps_files and (car.events is None or any(record.events is None for record in car.stages.values())):
        raise ValueError(RECORD_LISTS_NO_EVENTS)


def check_structure(car: CAR) -> None:
    """Raise ``ValueError`` unless the stages hold together, whatever values they carry."""
    _check_events_listed_or_in_files(car)
    activity = ACTIVITIES[car.change.activity]
    _check_order(car, activity)
    check_scope(car, activity)
    _check_checked_content_of_events(car, activity)
    _check_run_of_events(car)
    # A stage the record does not expect is refused before the built-in checks it would hold are counted.
    for stage in car.stages:
        if stage not in car.expected_stages:
            raise ValueError(f"stage {stage.value!r} is not one this record expects")
    _check_always_evaluated(car, activity)
    check_one_redaction_policy(car)
    check_register(car)
    check_cited_paths(car)
    check_checks_enforced_in_advisory_mode(car, activity)
    for stage, record in car.stages.items():
        if record.stage is not stage:
            raise ValueError(f"the {stage.value} stage record names itself {record.stage.value}")
        if any(entry.stage is not None for entry in (*record.coverage.gaps, *record.coverage.substituted_inputs)):
            raise ValueError(
                f"the {stage.value} stage's gaps and substituted inputs name no stage: only the record's coverage, "
                "which combines its stages, names the stage of each"
            )
        counted_from = scope_counted_from(
            activity, stage, {TargetKind(e.subject.kind) for e in car.events_if_listed if e.evaluation.stage is stage}
        )
        scope = record.coverage.subjects_in_scope.counted_from
        enumerates = scope == SCOPE_COUNTED_FROM[TargetKind.RESOURCE]
        if stage is not Stage.RUNTIME and count_of(record.coverage.gaps, *SELECTED_TYPE_GAP_KINDS):
            raise ValueError("only a runtime stage counts the resources of a selected type its checks could not see")
        if stage is not Stage.RUNTIME and any(isinstance(gap, UnitDocumentGap) for gap in record.coverage.gaps):
            raise ValueError("only a runtime stage lists a gap in the applied identities document of its unit")
        if scope == RUNTIME_READING and stage is not Stage.RUNTIME:
            raise ValueError(f"only the runtime stage counts its scope as {RUNTIME_READING}")
        if (counted_from is not None and scope != counted_from) or (stage is not Stage.PLAN and enumerates):
            raise ValueError(f"the {stage.value} stage counts its scope as {counted_from or 'its own'}")
        _check_execution_and_events(car, activity, stage, record)
        read = REDACTED_INPUT_KIND[stage]
        if record.redaction.input.kind != read:
            raise ValueError(f"the {stage.value} stage's redaction report is of the {read.replace('_', ' ')} it read")
        if stage in STAGES_THAT_REDACT_NOTHING:
            _check_redacts_nothing(stage, record)
        if stage is Stage.PRE_DEPLOY:
            _check_hides_no_given_part(record)
        check_value_changes(record.redaction)
        if record.enforcement_mode == "advisory" and stage not in ADVISORY_STAGES:
            raise ValueError(f"the {stage.value} stage comes after the deployment, so its gate is enforcing")
        if (record.approvals is not None) != reads_part(activity.name, stage, "approvals"):
            raise ValueError(
                f"the {stage.value} stage keeps approvals, or the unknown marker, exactly where its input carries them"
            )
        server_carries_them = car.run.opened_by == "server" and reads_part(activity.name, stage, "apply_job_details")
        if (record.apply_job_details is not None) != server_carries_them:
            raise ValueError(
                f"the {stage.value} stage keeps the apply job's details, or the unknown marker, exactly where its "
                "input carries them: at the pre-deploy stage of an infrastructure change in a run the server opened"
            )
        check_approvals(car, stage, record)
        check_commit_review(car, activity, stage, record)
    stages_of_events = [event.evaluation.stage for event in car.events_if_listed]
    if not set(stages_of_events) <= set(car.stages):
        raise ValueError("every event belongs to a stage the record has")
    evaluated = Counter((e.evaluation.stage, e.assertion.id, e.subject.key, e.engine) for e in car.events_if_listed)
    if any(times > 1 for times in evaluated.values()):
        raise ValueError("a stage evaluates an assertion once per subject and evaluator")
    check_scanner_results(car)
    check_scanner_results_not_required(car)
    check_values_only_a_server_supplies(car)
    check_postponed_checks(car)
    if stages_of_events != sorted(stages_of_events, key=_ORDER.index):
        raise ValueError("the events are grouped by stage, in the order the stages run")
    check_event_order(car)
    seen: set[str] = set()
    evaluated_ids = _evaluated_ids(car)
    for stage, record in car.stages.items():
        assertions = _assertions_of(car, stage)
        if seen & assertions - _settled_at_post_verify(car):
            raise ValueError("an assertion is evaluated by one stage only")
        seen |= assertions
        _check_excluded_not_evaluated(stage, record, evaluated_ids)
        settling = _settled_at_post_verify(car) if stage is Stage.POST_VERIFY else set()
        if not set(record.coverage.subjects_per_assertion) <= assertions - settling:
            raise ValueError(
                f"the {stage.value} stage counts subjects only for the assertions it was required to evaluate"
            )
        if activity.change_type == IMAGE_RELEASE_TYPE and record.coverage.substituted_inputs:
            raise ValueError(
                f"the {stage.value} stage lists a substituted input, which a record of {activity.name} never has: "
                "no tool of an image reads another unit's state"
            )
        if not activity.reads_a_state_after_the_apply and any(
            isinstance(gap, StateNotReadGap) for gap in record.coverage.gaps
        ):
            raise ValueError(
                f"the {stage.value} stage lists the state not read, which a record of {activity.name} never has"
            )
    activity.check_record(car)


def _required_set_problems(car: CAR, stage: Stage, record: StageRecord) -> list[tuple[str, str]]:
    """The required count and digest describe the stage's assertion index and, unless it was cut short, its events.

    They show that the record agrees with itself; only the project's files at the source commit, or the set the server
    pinned, show what the stage was required to evaluate.
    """
    where = f"stages.{stage.value}.coverage.assertions_required"
    required_set = record.coverage.assertions_required
    problems = []
    if required_set.value != record.assertions.count:
        problems.append((where, "is not the count the stage gives its assertion index"))
    if not record.coverage.truncated.value:
        # A check the plan stage postponed is required of the plan stage, even where post-verify settles it.
        settling = _settled_at_post_verify(car) if stage is Stage.POST_VERIFY else set()
        rows = record_rows(car)
        required = (
            {(row.assertion.id, row.assertion.version, row.assertion.digest) for row in rows}
            if rows is not None
            else {
                (e.assertion.id, e.assertion.version, e.assertion.digest)
                for e in car.listed_events
                if e.evaluation.stage is stage and f"{e.assertion.id}@{e.assertion.version}" not in settling
            }
        )
        if required_set.value != len(required) or required_set.required_assertion_digest != required_assertion_digest(
            required
        ):
            problems.append((where, "does not describe the assertions of the stage's events"))
    return problems


def change_digest_problems(car: CAR) -> list[tuple[str, str]]:
    """The change digest is the change's, and every stage and part that binds to the change names it."""
    return ACTIVITIES[car.change.activity].change_digest_problems(car)


def integrity_problems(car: CAR) -> list[tuple[str, str]]:
    """Every value a reader can recompute that is not what it recomputes to, as (where, what) pairs.

    Call only on a record whose structure holds (``check_structure``). The exact count of the checks no scanner decided
    in a run that requires scanners also needs the kept scanner check mappings (``kept_file_problems``).
    """
    problems = change_digest_problems(car)
    for stage, record in car.stages.items():
        where = f"stages.{stage.value}"
        coverage = record.coverage
        rows = record_rows(car)
        if rows is not None:
            problems.extend(row_count_problems(where, coverage, rows))
        else:
            if record.events is None:
                raise ValueError("a record that lists events names the events file of each of its stages")
            events = [event for event in car.listed_events if event.evaluation.stage is stage]
            settling = _settled_at_post_verify(car) if stage is Stage.POST_VERIFY else set()
            required = _assertions_of(car, stage) - settling
            problems.extend(
                count_problems(
                    where,
                    record.events.count,
                    coverage,
                    events,
                    required=required,
                    scanner_requirements=stage_scanner_requirements(record),
                    excepted_failures=record.served_exceptions.excepted_failures if record.served_exceptions else [],
                )
            )
        problems.extend(_required_set_problems(car, stage, record))
        recomputed = stage_outcome(coverage)
        if record.verdict != recomputed.verdict:
            problems.append((f"{where}.verdict", "is not the verdict the stage's counts give"))
        if record.evidence_status != recomputed.evidence_status:
            problems.append((f"{where}.evidence_status", "is not the status the stage's counts give"))
    activity = ACTIVITIES[car.change.activity]
    if not activity.reads_a_state_after_the_apply:
        problems.extend(
            state_not_read_reason_problem(index)
            for index, event in enumerate(car.events_if_listed)
            if event.evaluation.status_reason == STATE_REASON
        )
    problems.extend(activity.integrity_problems(car))
    # Each built-in check found the status the record gives it, which every activity works out the same way.
    problems.extend(expected_status_problems(car, activity.expected_statuses(car)))
    problems.extend(miscounted_from_the_record(car))
    problems.extend(miscounted_values_only_a_server_supplies(car))
    combined = record_outcome(car)
    for key in ("coverage", "verdict", "evidence_status"):
        if getattr(combined, key) != getattr(car, key):
            problems.append((key, "is not the record's stages combined"))
    if car.metadata.uuid != record_uuid(car.run.id, car.unit):
        problems.append(("metadata.uuid", "is not the id of the record's run and unit"))
    problems.extend(_events_file_problems(car))
    return problems


def record_outcome(car: CAR) -> StageOutcome:
    """The record's own count, verdict and evidence status: its stages combined in the order it expects them, with
    the reasons only a record's evidence has gaps for (``record_evidence_status``)."""
    expected = [stage.value for stage in car.expected_stages]
    outcomes = {stage.value: record.outcome for stage, record in car.stages.items()}
    combined = combine_in_order(expected, outcomes)
    status = record_evidence_status(combined.evidence_status, expected, set(outcomes), open_postponed_checks(car))
    return combined.model_copy(update={"evidence_status": status})


def _events_file_problems(car: CAR) -> list[tuple[str, str]]:
    """Each stage's events file is the canonical JSON of its events: the digest and size the stage and its register
    entry give. Listed last, after the problems of the values the events give."""
    problems = []
    for stage, record in car.stages.items():
        if record.events is None:
            continue
        data = events_file_bytes([event for event in car.listed_events if event.evaluation.stage is stage])
        if record.events.digest != digest(data):
            problems.append((f"stages.{stage.value}.events.digest", "is not the digest of the stage's events"))
        elif any(ref.path == record.events.path and ref.size_bytes != len(data) for ref in car.evidence_refs):
            problems.append((f"stages.{stage.value}.events", "is kept in the register at another size than its events"))
    return problems
