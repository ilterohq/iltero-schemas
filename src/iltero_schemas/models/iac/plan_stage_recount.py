"""What a reader works out again of a plan stage from the plan it kept and its reading of that plan.

The plan stage gives every assertion it evaluates one evaluation for each resource of the plan the assertion's target
selects, whatever its status, and whether or not a scanner ran. A resource the plan deletes or forgets, and one the
stage leaves out of scope (``plan_exclusions.exclusion_reason``), is no subject and needs none. So a reader that holds
the redacted plan and the assertion documents lists each assertion that lacks an evaluation of a resource it is about,
and holds what the stage says it left out to the plan (``plan_coverage.plan_coverage_problems``).

The stage also counts the settings its reading of the plan paired with a resource by inference
(``coverage_gaps.SETTINGS_MATCHED_BY_INFERENCE``). A reader that holds the reading (the file
``change.plan.context_digest`` names) counts them again.

A plan or a reading that is not among the files given is a problem of its own, never a silent pass. So is a plan whose
redaction hides what it does to a resource: a reader cannot tell which resources need an evaluation.

What this does not show:

* that every required assertion was evaluated: one with no evaluation at the stage at all is not listed here. In a run
  the server opened, the digest of the assertions the server required shows it;
* that an evaluation's status is right, or that every resource an evaluation names is in the plan;
* in a run the server opened, that the kept plan is the one evaluated: no reader recomputes a keyed plan digest;
* that the reading, or an evaluation's input, is what the plan gives: no reader makes either again. That includes the
  arguments an input lists as left out of the code (``tool_data.arguments_left_out``) and those it lists with the
  resource they refer to (``tool_data.arguments_that_refer_to_a_resource``).

A stage that says it checked a sample (``coverage.sampled``) is still listed for each evaluation it lacks.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

from iltero_schemas.canonical.common.encoding import digest
from iltero_schemas.models.common.assertion import Stage, Target
from iltero_schemas.models.common.coverage_gaps import SETTINGS_MATCHED_BY_INFERENCE, count_of
from iltero_schemas.models.common.kept_assertions import kept_target
from iltero_schemas.models.common.redaction import is_redaction_marker
from iltero_schemas.models.common.strict_json import strict_json
from iltero_schemas.models.iac.plan_coverage import plan_coverage_problems
from iltero_schemas.models.iac.plan_exclusions import (
    NamedTypes,
    exclusion_reason,
    hides_actions,
    leaves_scope,
    named_resource_types_of_targets,
)
from iltero_schemas.models.iac.replan_recount import content_name
from iltero_schemas.models.iac.scanner_evidence_reading import subject_of
from iltero_schemas.models.iac.scanner_report_evidence import UNREADABLE, digest_or_none, redacted_plan_digest_or_none
from iltero_schemas.models.iac.stage_assertions import stage_targets
from iltero_schemas.models.iac.stage_files import redacted_plan_entry
from iltero_schemas.models.iac.tool_names import PLAN_COLLECTORS, IacTool
from iltero_schemas.models.iac.tools.variants import DEPOSED_KEY_PATTERNS, INFERRED_SETTING_COUNTERS, PLAN_NAMING

if TYPE_CHECKING:
    from iltero_schemas.change_types.iac.change import IacChange
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.kept_files import KeptFiles

__all__ = [
    "MORE_THAN_ONE_PLAN",
    "PLAN_HIDES_WHAT_IT_DOES",
    "PLAN_NOT_GIVEN",
    "PLAN_NOT_READABLE",
    "READING_NOT_GIVEN",
    "READING_NOT_READABLE",
    "WHERE",
    "missing_evaluation_problems",
    "plan_stage_recount_problems",
    "settings_count_problems",
]

WHERE = "stages.plan"
PLAN_NOT_GIVEN = (
    "kept a redacted plan that is not among the files given, so whether each resource has its evaluations was not "
    "checked"
)
MORE_THAN_ONE_PLAN = "names more than one kept file as the redacted plan it evaluated"
PLAN_NOT_READABLE = "kept a redacted plan whose resources a reader cannot read"
PLAN_HIDES_WHAT_IT_DOES = (
    "kept a plan whose redaction hides what it does to a resource, or whether the configuration manages it, so whether "
    "each resource has its evaluations was not checked"
)
READING_NOT_GIVEN = (
    "names the plan stage's reading of the plan, which is not among the files given, so the settings the stage matched "
    "by inference were not recounted"
)
READING_NOT_READABLE = "names a reading of the plan that a reader cannot read"


def _kept_plan(car: CAR, change: IacChange, files: KeptFiles) -> dict[str, Any] | str:
    """The redacted plan the plan stage kept, or what is wrong with it. In a run the tool opened it is the one whose
    redacted plan digest is the evaluated plan's; in a run the server opened, whose keyed plan digest no reader
    recomputes, it is the one entry the plan's collector wrote under the name of its digest (``content_name``). A stage
    that reads scanner reports names its plan, which is then the one read. A copy that is not its entry's file is taken
    as not given."""
    tool = change.plan.tool
    collected = {ref.digest: ref for ref in car.evidence_refs if ref.collector.tool == PLAN_COLLECTORS[tool]}
    given = {
        name: plan
        for name in collected
        if isinstance(plan := files.plans.get(name), dict) and digest_or_none(plan) == name
    }
    if car.run.opened_by == "server":
        own = {
            ref.digest
            for ref in car.evidence_refs
            if ref.digest in collected and ref.ref_id == content_name(ref.digest)
        }
    else:
        own = {name for name, plan in given.items() if redacted_plan_digest_or_none(tool, plan) == change.plan.digest}
    if len(own) > 1 and car.run.opened_by == "server":
        return MORE_THAN_ONE_PLAN
    scanned = redacted_plan_entry(car, Stage.PLAN)
    if scanned is not None and scanned.digest in own:
        own = {scanned.digest}
    # Two files with one redacted plan digest list the same resources, so any of them is read.
    return next((given[name] for name in sorted(own) if name in given), PLAN_NOT_GIVEN)


def _resource_changes(tool: IacTool, plan: Mapping[str, Any]) -> tuple[list[dict[str, Any]], bool]:
    """The resources ``plan`` lists, none when it lists none, and whether it hides, of any of them, whether the
    configuration manages it or its deposed key, which decide whether the resource is a subject. ``ValueError`` when one
    of these, or what the plan does to a resource, is neither what the tool writes nor a marker that hides it."""
    changes = plan.get("resource_changes")
    if changes is None:
        # Terraform leaves the list out of a plan that changes nothing.
        return [], False
    if not isinstance(changes, list):
        raise ValueError("the plan's resource list is not a list")
    hidden = False
    for change in changes:
        actions, mode, deposed = change["change"]["actions"], change["mode"], change.get("deposed")
        plain = (
            isinstance(actions, list) and bool(actions) and all(isinstance(action, str) for action in actions),
            isinstance(mode, str) and bool(mode),
            deposed is None or (isinstance(deposed, str) and DEPOSED_KEY_PATTERNS[tool].fullmatch(deposed) is not None),
        )
        for value, is_plain in zip((actions, mode, deposed), plain, strict=True):
            markers = value if isinstance(value, list) else [value]
            if not is_plain and not any(is_redaction_marker(marker) for marker in markers):
                raise ValueError("a resource of the plan does not say what the plan does to it")
        hidden = hidden or not (plain[1] and plain[2])
    return changes, hidden


def _types_in_scope(
    tool: IacTool, plan: Mapping[str, Any], changes: list[dict[str, Any]], named_types: NamedTypes
) -> dict[str, tuple[str, str]] | None:
    """The short name of the provider and the type of each of ``changes`` that is a subject, by its address, or None
    when the plan hides what it does to one that could be a subject.
    ``ValueError`` when one of them has no address or type as text, or two of them have one address."""
    naming = PLAN_NAMING[tool]
    provisioners = naming.configured_provisioners(plan)
    found: dict[str, tuple[str, str]] = {}
    for change in changes:
        if leaves_scope(change) or exclusion_reason(tool, change, provisioners, named_types) is not None:
            continue
        if hides_actions(change):
            return None
        address, resource_type = change[naming.fields["address"]], change[naming.fields["type"]]
        provider = naming.provider_short_name(change[naming.fields["provider"]])
        if not isinstance(address, str) or not isinstance(resource_type, str) or provider is None or address in found:
            raise ValueError("the plan does not name each resource once, by its address, type and provider")
        found[address] = (provider, resource_type)
    return found


def _missing(car: CAR, files: KeptFiles, tool: IacTool, types: Mapping[str, tuple[str, str]]) -> list[tuple[str, str]]:
    """Each assertion the plan stage evaluated that lacks the evaluation of a resource its target selects among
    ``types``, the resources in scope by address."""
    resources = Counter(types.values())
    targets: dict[tuple[str, ...], Target | None] = {}
    subjects: dict[tuple[str, ...], set[str]] = {}
    for event in car.listed_events:
        if event.evaluation.stage is not Stage.PLAN:
            continue
        # The document an evaluation is of is read by its source too, as ``stage_assertions.stage_targets`` reads it.
        named = event.assertion
        cite: tuple[str, ...] = (named.id, named.version, named.digest, event.provenance.assertion_source)
        if cite not in targets:
            targets[cite], subjects[cite] = kept_target(event, files), set()
        if (subject := subject_of(event)) is not None:
            subjects[cite].add(subject)
    problems = []
    for evaluated, target in targets.items():
        if target is None:
            continue
        selected = named_resource_types_of_targets(tool, [target])
        needed = sum(resources[each] for each in selected)
        missing = needed - sum(types.get(subject) in selected for subject in subjects[evaluated])
        if missing:
            problems.append(
                (
                    WHERE,
                    f"has no evaluation of {evaluated[0]} for {missing} of the {needed} resources the assertion is "
                    "about in the plan the stage kept",
                )
            )
    return problems


def missing_evaluation_problems(car: CAR, change: IacChange, files: KeptFiles) -> list[tuple[str, str]]:
    """Each assertion the plan stage evaluated that lacks the evaluation of a resource its target selects, and how the
    resources the stage counts and leaves out, and its provider source gaps, differ from those the plan gives. It reads
    ``files.plans`` and ``files.assertions`` alone, for a caller that was sent no other file. An assertion whose
    document is not given is not checked, and neither is what the stage left out, which every document decides: the
    check of the kept assertions lists that document. A stage that says its list of evaluations was cut short is not
    checked for missing ones. Call only on a record with a plan stage."""
    plan, tool = _kept_plan(car, change, files), change.plan.tool
    if isinstance(plan, str):
        return [(WHERE, plan)]
    evaluated, not_given = stage_targets(car, Stage.PLAN, files)
    named_types = named_resource_types_of_targets(tool, evaluated)
    try:
        changes, hidden = _resource_changes(tool, plan)
        types = None if hidden else _types_in_scope(tool, plan, changes, named_types)
        if types is None:
            return [(WHERE, PLAN_HIDES_WHAT_IT_DOES)]
        left_out = [] if not_given else plan_coverage_problems(car, Stage.PLAN, tool, plan, named_types)
    except UNREADABLE:
        return [(WHERE, PLAN_NOT_READABLE)]
    if car.stages[Stage.PLAN].coverage.truncated.value:
        return left_out
    return [*_missing(car, files, tool, types), *left_out]


def settings_count_problems(car: CAR, change: IacChange, files: KeptFiles) -> list[tuple[str, str]]:
    """The count of settings matched by inference, when it is not the one the stage's kept reading gives. It reads
    ``files.plan_readings`` alone. Call only on a record with a plan stage."""
    where, named = "change.plan.context_digest", change.plan.context_digest
    data = files.plan_readings.get(named)
    if data is None or digest(data) != named:
        return [(where, READING_NOT_GIVEN)]
    try:
        reading = strict_json(data, "a reading of the plan")
        held = INFERRED_SETTING_COUNTERS[change.plan.tool](reading["resources"])
    except UNREADABLE:
        return [(where, READING_NOT_READABLE)]
    stated = count_of(car.stages[Stage.PLAN].coverage.gaps, SETTINGS_MATCHED_BY_INFERENCE)
    if held != stated:
        return [
            (
                f"{WHERE}.coverage.gaps",
                f"counts {stated} settings matched to a resource by inference, and the stage's reading of the plan "
                f"holds {held}",
            )
        ]
    return []


def plan_stage_recount_problems(car: CAR, change: IacChange, files: KeptFiles) -> list[tuple[str, str]]:
    """What ``missing_evaluation_problems`` and ``settings_count_problems`` list for the plan stage, as (where, what)
    pairs. Empty for a record without a plan stage. Call only on a record whose structure holds
    (``check_structure``)."""
    if Stage.PLAN not in car.stages:
        return []
    return [*missing_evaluation_problems(car, change, files), *settings_count_problems(car, change, files)]
