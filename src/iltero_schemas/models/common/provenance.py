"""Who opened a record's run, and what a record of a run the tool opened may not claim.

A run is opened by the server or by the tool on its own
(``run.opened_by``: ``server`` or ``local``), and a stage counts its
assertions as ``server_pinned`` exactly for a run the server opened. A record of
a run the tool opened names no server bundle, and no reply and no time from the
server, and its review of the change's commits was never decided: only a server
that opened the run reviews them. These labels are the writer's claims, and
only the server can confirm a run it opened.
The server opens a change run for one environment, so a record of such a run
names it; a build run belongs to no environment.

Only a stage of a run the server opened applies the exceptions the server served it, and the stage its activity names
always says which it applied, even none, reading its time from the server. Each failed result it names as covered is
one of its own events.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, get_args

from iltero_schemas.assertions.paths import COMMITS_REVIEWED_ID
from iltero_schemas.change_types.common.activity import RUN_TYPES_IN_AN_ENVIRONMENT
from iltero_schemas.change_types.common.registry import ACTIVITIES
from iltero_schemas.models.common.event import AssuranceEvent, OpaEvaluator
from iltero_schemas.models.common.event_reasons import POLICY_STATUSES
from iltero_schemas.models.common.scanners import ILTERO_CLI, RequirementPlace
from iltero_schemas.models.common.unknown_markers import NotSuppliedByTheServer
from iltero_schemas.models.iac.resource_exceptions import ExceptedResourceFailure
from iltero_schemas.models.iac.runtime_record_rows import row_events
from iltero_schemas.models.iac.scanner_evaluator import ScannerEvaluator
from iltero_schemas.opa.limits import (
    ANSWER_BUDGET_BYTES,
    EVALUATIONS_PER_PROCESS,
    EVALUATOR_MEMORY_BYTES,
    EVALUATOR_MEMORY_MIN_BYTES,
    EVALUATOR_TIMEOUT_SECONDS,
    INPUT_BYTES_PER_PROCESS,
    NO_MEMORY_LIMIT_KIND,
)
from iltero_schemas.opa.output import FailureReason

if TYPE_CHECKING:
    from iltero_schemas.models.common.car import CAR

__all__ = [
    "NO_MEMORY_LIMIT_TO_RUN_OUT_OF",
    "OPA_ERROR_REASONS",
    "OPA_EVALUATION_NAMES_ITS_INPUT",
    "OPA_EVALUATION_STATES_WHAT_THE_ENGINE_GIVES",
    "SERVER_RUN_EVALUATION_LIMITS",
    "SERVER_RUN_MEMORY_LIMIT_BELOW_THE_MINIMUM",
    "SERVER_RUN_SOURCE_REPOSITORY",
    "SERVER_RUN_STAGE_OF_ANOTHER_BUNDLE",
    "check_provenance",
    "recorded_requirement_places",
]

# Why a record of a run the server opened is refused when a stage names a bundle other than the server's.
SERVER_RUN_STAGE_OF_ANOTHER_BUNDLE = "a stage of a run the server opened that names a bundle names the server's bundle"


# Why a record of a run the server opened is refused when it names no source repository.
SERVER_RUN_SOURCE_REPOSITORY = "a record of a run the server opened names the repository its source comes from"


# Why a record of a run the server opened is refused when an evaluation names other limits than the contract's.
SERVER_RUN_EVALUATION_LIMITS = "a record of a run the server opened evaluates under the contract's evaluation limits"
# Why a record of a run the server opened is refused when an evaluation names an enforced memory limit below the least a
# program may ask for.
SERVER_RUN_MEMORY_LIMIT_BELOW_THE_MINIMUM = (
    "a record of a run the server opened names an enforced memory limit of at least "
    f"{EVALUATOR_MEMORY_MIN_BYTES // (1024 * 1024)} MiB"
)


def _check_evaluation_limits(car: CAR) -> None:
    """Raise ``ValueError`` unless every OPA evaluation names the contract's limits (``opa.limits``): its timeout, its
    answer budget, and its inputs and input bytes for each process, exactly. Its memory limit is of kind ``none``
    exactly when it is not enforced, and then names ``EVALUATOR_MEMORY_BYTES``; an enforced one names a kind and at most
    that, since a host may cap memory lower, but never less than ``EVALUATOR_MEMORY_MIN_BYTES``, the least a program may
    ask for."""
    for event in car.events_if_listed:
        evaluator = event.provenance.evaluator
        if not isinstance(evaluator, OpaEvaluator):
            continue
        limits, memory = evaluator.limits, evaluator.limits.memory_limit
        named = (
            limits.timeout_seconds,
            limits.max_output_bytes,
            limits.evaluations_per_process,
            limits.input_bytes_per_process,
        )
        held = (EVALUATOR_TIMEOUT_SECONDS, ANSWER_BUDGET_BYTES, EVALUATIONS_PER_PROCESS, INPUT_BYTES_PER_PROCESS)
        bytes_named = memory.bytes
        if memory.enforced:
            memory_holds = memory.kind != NO_MEMORY_LIMIT_KIND and bytes_named is not None
            memory_holds = memory_holds and (bytes_named or 0) <= EVALUATOR_MEMORY_BYTES
        else:
            memory_holds = memory.kind == NO_MEMORY_LIMIT_KIND and bytes_named == EVALUATOR_MEMORY_BYTES
        if named != held or not memory_holds:
            raise ValueError(SERVER_RUN_EVALUATION_LIMITS)
        if memory.enforced and (bytes_named or 0) < EVALUATOR_MEMORY_MIN_BYTES:
            raise ValueError(SERVER_RUN_MEMORY_LIMIT_BELOW_THE_MINIMUM)


# Why a record of a run the server opened is refused when an evaluation the policy engine ran names no input, states a
# result the engine cannot give, or states running out of memory under no memory limit.
OPA_EVALUATION_NAMES_ITS_INPUT = "an evaluation the policy engine ran names its input, unless no subject was in scope"
OPA_EVALUATION_STATES_WHAT_THE_ENGINE_GIVES = (
    "an evaluation the policy engine ran over an input states a status a policy gives, or an error the engine's "
    "process or its output gives"
)
NO_MEMORY_LIMIT_TO_RUN_OUT_OF = "an evaluation run under no memory limit does not state that it ran out of memory"
# The errors the policy engine's process or its output give (``opa.output.EvaluatorFailure``).
OPA_ERROR_REASONS = frozenset(get_args(FailureReason))


def _check_opa_evaluations(car: CAR) -> None:
    """Raise ``ValueError`` unless every evaluation the policy engine (OPA) ran names its input (but one with no subject
    in scope), states only a status a policy gives or an error its process or output gives (so a server that decides it
    again can get the same), and, under a memory limit of kind ``none``, is not a stated lack of memory."""
    for event in car.events_if_listed:
        evaluator = event.provenance.evaluator
        if not isinstance(evaluator, OpaEvaluator):
            continue
        evaluation = event.evaluation
        if event.provenance.input_digest is None:
            if (evaluation.status, evaluation.status_reason) != ("not_applicable", "no_subject_in_scope"):
                raise ValueError(OPA_EVALUATION_NAMES_ITS_INPUT)
            continue
        gives = evaluation.status in POLICY_STATUSES or (
            evaluation.status == "error" and evaluation.status_reason in OPA_ERROR_REASONS
        )
        if not gives:
            raise ValueError(OPA_EVALUATION_STATES_WHAT_THE_ENGINE_GIVES)
        if (
            evaluator.limits.memory_limit.kind == NO_MEMORY_LIMIT_KIND
            and evaluation.status_reason == "evaluator_memory_limit"
        ):
            raise ValueError(NO_MEMORY_LIMIT_TO_RUN_OUT_OF)


def recorded_requirement_places(car: CAR) -> list[RequirementPlace]:
    """Every place of ``car`` that states scanner requirements: its stages' scanners, then the places its activity
    names."""
    stages = [
        RequirementPlace(
            f"stages.{stage.value}.scanners",
            record.scanners.scanner_requirements,
            record.scanners.scanner_requirements_declared_in,
        )
        for stage, record in car.stages.items()
        if record.scanners is not None
    ]
    return [*stages, *ACTIVITIES[car.change.activity].requirement_places(car)]


def _check_requirement_sources(car: CAR, issued: bool) -> None:
    """Raise ``ValueError`` unless every scanner requirement a record states came from where its run's opener can
    have read it: only the server in a run the server opened, never the server in a run the tool opened."""
    for where, groups, declared_in in recorded_requirement_places(car):
        if issued and (declared_in is not None or any(group.source != "server" for group in groups)):
            raise ValueError(
                f"{where}: a record of a run the server opened says its scanner requirements came from the server and "
                "names no project file for them"
            )
        if not issued and any(group.source == "server" for group in groups):
            raise ValueError(f"{where}: a record of a run the tool opened has no scanner requirement from the server")


def _events_and_rows(car: CAR) -> list[AssuranceEvent]:
    """The events the record lists, and each check row of a runtime check's record as an event that says what the row
    says (``runtime_record_rows.row_events``)."""
    return [*car.events_if_listed, *row_events(car)]


def check_provenance(car: CAR) -> None:
    """Raise ``ValueError`` unless the record's stages agree with who opened its run, and a local run claims no more."""
    issued = car.run.opened_by == "server"
    for stage, record in car.stages.items():
        if (record.coverage.assertions_required.origin == "server_pinned") != issued:
            raise ValueError(
                f"stages.{stage.value}: counts its assertions as server_pinned exactly when the server opened the run"
            )
    _check_served_exceptions(car, issued)
    _check_requirement_sources(car, issued)
    environment = car.subject.environment
    if environment is not None and isinstance(environment.production, NotSuppliedByTheServer) == issued:
        raise ValueError(
            "a record names whether its environment is production exactly when the server opened its run, and holds "
            "the unknown marker when the tool opened it"
        )
    if issued:
        if environment is None and ACTIVITIES[car.change.activity].run_type in RUN_TYPES_IN_AN_ENVIRONMENT:
            raise ValueError("a record of a run the server opened names the environment the run was opened for")
        if car.subject.source.repository is None:
            raise ValueError(SERVER_RUN_SOURCE_REPOSITORY)
        if any(
            event.assertion.id == COMMITS_REVIEWED_ID
            and event.evaluation.status in ("pass", "fail")
            and event.provenance.served_by != "server"
            for event in car.events_if_listed
        ):
            raise ValueError(f"{COMMITS_REVIEWED_ID} passes or fails only on values read from the server")
        if any(
            isinstance(e.provenance.evaluator, ScannerEvaluator) and e.provenance.evaluator.local_exception is not None
            for e in car.events_if_listed
        ):
            raise ValueError("a record of a run the server opened names no exception from a project's own files")
        if any(
            record.scanners is not None and record.scanners.local_exceptions is not None
            for record in car.stages.values()
        ):
            raise ValueError("a record of a run the server opened applies no exceptions file of the project's own")
        if car.redaction_policy.exempt_paths:
            raise ValueError("a record of a run the server opened exempts no path from its redaction policy")
        _check_who_ran_the_reports(car)
        _check_evaluation_limits(car)
        _check_opa_evaluations(car)
        if any(r.execution.bundle is not None and r.execution.bundle.kind != "server" for r in car.stages.values()):
            raise ValueError(SERVER_RUN_STAGE_OF_ANOTHER_BUNDLE)
        # A runtime check's record lists no event: each check's row names where its assertion came from.
        if any(event.provenance.assertion_source != "server_bundle" for event in _events_and_rows(car)):
            raise ValueError(
                "a record of a run the server opened evaluates only assertions from the server's bundle: no "
                "hand-written Rego, no project's own assertion and no copy of this package's"
            )
        if any(
            [used.origin for used in record.scanners.scanner_check_mappings] != ["served"]
            for record in car.stages.values()
            if record.scanners is not None
        ):
            raise ValueError("a record of a run the server opened applies only the scanner check mapping it served")
        if any(
            used.key_id != (record.execution.bundle.key_id if record.execution.bundle else None)
            for record in car.stages.values()
            if record.scanners is not None
            for used in record.scanners.scanner_check_mappings
        ):
            raise ValueError("a served scanner check mapping is signed by the key that signed its stage's bundle")
        server_times = ACTIVITIES[car.change.activity].server_reference_times
        unbound = [
            s for s, record in car.stages.items() if record.reference_time.source == "server" and s not in server_times
        ]
        if unbound:
            raise ValueError(
                f"the {unbound[0].value} stage of an {car.change.activity} record never takes its reference time "
                "from the server: only a stage its activity binds a signed server time to does"
            )
        if any(record.values_known_after_deployment == "postpone" for record in car.stages.values()):
            raise ValueError(
                "a record of a run the server opened postpones no check until after the deployment: its plan stage "
                "blocks on a value known only after the deployment"
            )
        return
    bundles = [e.provenance.bundle.kind for e in car.events_if_listed if e.provenance.bundle]
    bundles += [r.execution.bundle.kind for r in car.stages.values() if r.execution.bundle]
    if "server" in bundles:
        raise ValueError("a record of a run the tool opened names no server bundle")
    if any(
        used.origin == "served"
        for record in car.stages.values()
        if record.scanners is not None
        for used in record.scanners.scanner_check_mappings
    ):
        raise ValueError("a record of a run the tool opened applies no scanner check mapping the server served")
    provenance = [event.provenance for event in _events_and_rows(car)]
    if any(p.assertion_source == "server_bundle" for p in provenance):
        raise ValueError("a record of a run the tool opened has no evaluations from a server bundle")
    if any(p.served_by == "server" for p in provenance):
        raise ValueError("a record of a run the tool opened has no values from the server")
    if any(record.reference_time.source == "server" for record in car.stages.values()):
        raise ValueError("a record of a run the tool opened has no time from the server")
    reviewed = [event.evaluation for event in car.events_if_listed if event.assertion.id == COMMITS_REVIEWED_ID]
    if any(
        evaluation.status in ("pass", "fail", "not_applicable")
        or (evaluation.status == "unknown" and evaluation.status_reason != "not_supplied_by_the_server")
        for evaluation in reviewed
    ):
        raise ValueError(
            f"{COMMITS_REVIEWED_ID} is unknown with reason not_supplied_by_the_server, never pass, fail or "
            "not_applicable, on a run the tool opened: only a server that opened the run reviews its commits"
        )


def _check_who_ran_the_reports(car: CAR) -> None:
    """Raise ``ValueError`` unless a record of a run the server opened keeps, at each stage, only scanner reports the
    Iltero CLI ran, except at the stages its activity names
    (``Activity.stages_whose_reports_only_the_pipeline_runs``), where it keeps only those the pipeline
    ran."""
    pipeline_stages = ACTIVITIES[car.change.activity].stages_whose_reports_only_the_pipeline_runs
    for stage, record in car.stages.items():
        if record.scanners is None:
            continue
        for report in record.scanners.reports:
            if (report.ran_by != ILTERO_CLI) != (stage in pipeline_stages):
                if stage in pipeline_stages:
                    raise ValueError(
                        f"a record of a run the server opened keeps, at the {stage.value} stage, only scanner "
                        "reports the pipeline ran"
                    )
                raise ValueError("a record of a run the server opened keeps only scanner reports the Iltero CLI ran")


def _check_served_exceptions(car: CAR, issued: bool) -> None:
    """Raise ``ValueError`` unless the stage of a run the server opened that its activity names, and no other stage,
    says which served exceptions it applied, with a time from the server, and each failed result it names is one of its
    own events."""
    applying = ACTIVITIES[car.change.activity].stage_that_applies_served_exceptions if issued else None
    for stage, record in car.stages.items():
        if (record.served_exceptions is not None) != (stage is applying):
            if not issued:
                raise ValueError("a record of a run the tool opened applies no exceptions the server served")
            raise ValueError(
                "the served exceptions a run the server opened applies are named at the stage its activity applies "
                "them at, and only there"
            )
        if record.served_exceptions is None:
            if record.coverage.failed_checks_excepted:
                raise ValueError("a stage that applies no served exceptions counts no failure as excepted")
            continue
        if record.reference_time.source != "server":
            raise ValueError("a stage that applies served exceptions reads its time from the server")
        failed = [
            event
            for event in car.events_if_listed
            if event.evaluation.stage is stage and event.evaluation.status == "fail"
        ]
        for failure in record.served_exceptions.excepted_failures:
            if any(failure.names_event(event) for event in failed):
                continue
            if isinstance(failure, ExceptedResourceFailure):
                raise ValueError(
                    "each failed result a served exception covers is a failed result of the stage, by its assertion, "
                    "resource and engine"
                )
            raise ValueError(
                "each failed check of findings a served exception covers is a failed result of the stage, by its "
                "assertion and engine"
            )
