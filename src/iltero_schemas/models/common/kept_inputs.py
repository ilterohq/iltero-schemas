"""The evaluation inputs a record's stages kept, checked against the record.

An evaluation input is the AssuranceContext the policy evaluator read for one evaluation. A stage keeps each input
it evaluated, as canonical JSON, and every evaluation names its input by digest. For every evaluation the policy
evaluator decided, ``kept_input_problems`` works out that the input it names was kept, is canonical JSON with that
digest and is an evaluation input. It then compares these parts of the input:

- The environment is the record's (``subject.environment``): the same name, production value and allowed pipeline
  definitions.
- The change digest, where the input carries a change, is the record's.
- The resource categories the input's plan was written with, where it carries a plan, are the ones the record names.
- The source, where the input carries one, is the record's (``subject.source``): the same commit, repository, branch or
  tag, and pull request.
- The reference time is the one of the input's stage: the same moment, taken from the same place.
- The apply job's details, where the input carries them, are the ones its stage kept, with the same approvals.
- The commit review, where the input carries one, is the one its stage kept.
- The digests of files the record keeps redacted, or never keeps, have the form used in a run opened by
  whoever opened this one, the server or the tool (``given_file_digests``). So has a state digest
  (``models.iac.state_digests``).
- The deployment, where the input carries one, is the record's.
- The drift check, where the input carries one, is the one the post-verify stage counts.
- The re-plan check a pre-deploy input of an infrastructure change carries is the record's.
- The test reports, where the input carries them, are reports the record's build names, by the digest of the file as
  the pipeline gave it.
- The given parts that the pre-deploy stage's inputs hold have the digest its redaction report names
  (``change_types.common.pre_deploy_given_parts``).

It does not compare the other parts. Whether an input is about the assertion and the subject of the evaluation that
names it is ``input_event_ties.input_event_problem``'s to say. Whether a resource's values are those of the kept plan is
not checked here. A reader that skips this module takes each input's environment as the record states it.
"""

from __future__ import annotations

from collections.abc import Collection, Mapping
from typing import TYPE_CHECKING, Any

from iltero_schemas.change_types.common.pre_deploy_given_parts import (
    pre_deploy_given_parts_digest,
    pre_deploy_given_parts_of,
)
from iltero_schemas.change_types.common.registry import ACTIVITIES
from iltero_schemas.change_types.image.build import ImageBuild, reports_of_the_build
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.context import AssuranceContext
from iltero_schemas.models.common.fields import nanoseconds_between
from iltero_schemas.models.common.given_file_digests import form_problem
from iltero_schemas.models.common.kept_input_reader import read_kept_input_document
from iltero_schemas.models.common.reference_time import ReferenceTime
from iltero_schemas.models.iac.given_file_digests import context_given_file_digests
from iltero_schemas.models.iac.state_digests import context_states, state_form_problem
from iltero_schemas.profiles.stage import pre_deploy_given_parts

if TYPE_CHECKING:
    from iltero_schemas.models.common.car import CAR

__all__ = [
    "ANOTHER_APPLY_JOB",
    "ANOTHER_CHANGE",
    "ANOTHER_COMMIT_REVIEW",
    "ANOTHER_DEPLOYMENT",
    "ANOTHER_DRIFT_CHECK",
    "ANOTHER_ENVIRONMENT",
    "ANOTHER_REFERENCE_TIME",
    "ANOTHER_REPLAN_CHECK",
    "ANOTHER_SOURCE",
    "GIVEN_FILE_DIGESTS_OF_ANOTHER_RUN",
    "OTHER_RESOURCE_CATEGORIES",
    "PRE_DEPLOY_GIVEN_PARTS_DIGEST_NOT_OF_THE_INPUTS",
    "PRE_DEPLOY_INPUTS_HOLD_DIFFERENT_GIVEN_PARTS",
    "PRE_DEPLOY_INPUT_LACKS_A_GIVEN_PART",
    "REPORT_NOT_KEPT",
    "STATE_DIGEST_OF_ANOTHER_RUN",
    "kept_input_problem",
    "kept_input_problems",
    "pre_deploy_given_parts_problems",
    "pre_deploy_input_given_parts_digest",
]

ANOTHER_ENVIRONMENT = "names an evaluation input about another environment than the record's"
ANOTHER_CHANGE = "names an evaluation input about another change than the record's"
OTHER_RESOURCE_CATEGORIES = (
    "names an evaluation input written with other resource categories than the ones the record names"
)
ANOTHER_SOURCE = (
    "names an evaluation input whose commit, repository, branch or tag, or pull request is not the one the record names"
)
ANOTHER_REFERENCE_TIME = (
    "names an evaluation input whose reference time, or where that time came from, is not the one its stage kept"
)
ANOTHER_APPLY_JOB = "names an evaluation input whose apply job's details or approvals are not the ones its stage kept"
GIVEN_FILE_DIGESTS_OF_ANOTHER_RUN = (
    "names an evaluation input whose digests of files the record keeps redacted, or never keeps, do not have the form "
    "of who opened the run"
)
STATE_DIGEST_OF_ANOTHER_RUN = (
    "names an evaluation input whose state digest does not have the form of who opened the run"
)
ANOTHER_DEPLOYMENT = "names an evaluation input about another deployment than the record's"
ANOTHER_DRIFT_CHECK = "names an evaluation input whose drift check is not the one the post-verify stage counts"
ANOTHER_REPLAN_CHECK = "names an evaluation input whose re-plan check is not the record's"
ANOTHER_COMMIT_REVIEW = "names an evaluation input whose commit review is not the one its stage kept"
PRE_DEPLOY_INPUTS_HOLD_DIFFERENT_GIVEN_PARTS = (
    "the pre-deploy stage's evaluation inputs do not all hold the same given parts"
)
PRE_DEPLOY_GIVEN_PARTS_DIGEST_NOT_OF_THE_INPUTS = (
    "the pre-deploy stage's redaction report names a digest that is not the digest of the given parts its evaluation "
    "inputs hold"
)
PRE_DEPLOY_INPUT_LACKS_A_GIVEN_PART = (
    "names an evaluation input that does not hold every part a pre-deploy stage is given"
)
REPORT_NOT_KEPT = (
    "names an evaluation input whose test reports are not the ones the record's build names, in the order it names them"
)


def _same_reference_time(one: ReferenceTime, other: ReferenceTime) -> bool:
    """Whether two reference times are the same moment, however each is written, and came from the same place."""
    return one.source == other.source and nanoseconds_between(one.value, other.value) == 0


def _difference(car: CAR, stage: Stage, context: AssuranceContext) -> str | None:
    """The first way ``context`` differs from ``car``, or from what ``stage`` of ``car`` kept, or None. The module says
    which parts are compared."""
    if context.organization_scope.environment != car.subject.environment:
        return ANOTHER_ENVIRONMENT
    # An image build has no change digest, so an input that carries a change is about another change than a build's.
    if context.change is not None and context.change.digest != getattr(car.change, "digest", None):
        return ANOTHER_CHANGE
    recorded_plan = getattr(car.change, "plan", None)
    if context.plan is not None and context.plan.resource_categories_digest != getattr(
        recorded_plan, "resource_categories_digest", None
    ):
        return OTHER_RESOURCE_CATEGORIES
    if context.source is not None and context.source != car.subject.source:
        return ANOTHER_SOURCE
    kept = car.stages.get(stage)
    if kept is None or not _same_reference_time(context.reference_time, kept.reference_time):
        return ANOTHER_REFERENCE_TIME
    if context.apply_job_details is not None and (
        (context.apply_job_details, context.approvals) != (kept.apply_job_details, kept.approvals)
    ):
        return ANOTHER_APPLY_JOB
    if context.commit_review is not None and context.commit_review != kept.commit_review:
        return ANOTHER_COMMIT_REVIEW
    if form_problem(context_given_file_digests(context), car.run.opened_by) is not None:
        return GIVEN_FILE_DIGESTS_OF_ANOTHER_RUN
    if state_form_problem(context_states(context), car.run.opened_by) is not None:
        return STATE_DIGEST_OF_ANOTHER_RUN
    if context.deployment is not None and context.deployment != getattr(car.change, "deployment", None):
        return ANOTHER_DEPLOYMENT
    post_verify = car.stages.get(Stage.POST_VERIFY)
    if context.drift_check is not None and (
        post_verify is None or not post_verify.coverage.subjects_in_scope.counts_one(context.drift_check)
    ):
        return ANOTHER_DRIFT_CHECK
    # The parts the record holds an input to: only an infrastructure change's re-plan check, at its pre-deploy stage.
    held = ACTIVITIES[car.change.activity].input_parts_of_the_record(car, stage)
    if any(getattr(context, part) != value for part, value in held.items()):
        return ANOTHER_REPLAN_CHECK
    if context.tests is not None and not (
        isinstance(car.change, ImageBuild) and list(context.tests) == reports_of_the_build(car, car.change)
    ):
        return REPORT_NOT_KEPT
    return None


def kept_input_problem(car: CAR, stage: Stage, read: tuple[AssuranceContext, dict[str, Any]] | str) -> str | None:
    """The problem with one input an evaluation of ``stage`` names, or None. ``read`` is what
    ``kept_input_reader.read_kept_input_document`` gave for it, so a reader that makes other checks of the same input
    reads it once. A value that names no stage raises ``ValueError``. A pre-deploy input that holds no other
    problem but lacks a part the stage is given is a problem too.

    A reader that calls this for each input also compares what the pre-deploy inputs hold together
    (``pre_deploy_input_given_parts_digest`` and ``pre_deploy_given_parts_problems``)."""
    stage = Stage(stage)
    if isinstance(read, str):
        return read
    context, document = read
    problem = _difference(car, stage, context)
    if problem is None and stage is Stage.PRE_DEPLOY and not _given_parts(car).issubset(document):
        return PRE_DEPLOY_INPUT_LACKS_A_GIVEN_PART
    return problem


def _given_parts(car: CAR) -> frozenset[str]:
    return pre_deploy_given_parts(car.change.activity)


def pre_deploy_input_given_parts_digest(car: CAR, document: Mapping[str, Any]) -> str:
    """The digest of the given parts a pre-deploy input ``document`` holds. Call only for an input of ``car`` that
    ``kept_input_problem`` found no problem with."""
    return pre_deploy_given_parts_digest(pre_deploy_given_parts_of(document, _given_parts(car)))


def pre_deploy_given_parts_problems(car: CAR, digests: Collection[str]) -> list[tuple[str, str]]:
    """What makes the pre-deploy stage's redaction report name a digest other than that of the given parts its
    kept inputs hold, as (where, what) pairs. ``digests`` holds what ``pre_deploy_input_given_parts_digest`` gave for
    each input; none is listed when it is empty."""
    stage = car.stages.get(Stage.PRE_DEPLOY)
    distinct = set(digests)
    if stage is None or not distinct:
        return []
    where = "stages.pre_deploy.redaction.input.digest"
    # Inputs that disagree have no one digest to compare, and no single event is the one at fault, so the problem is
    # placed at the digest the stage's report names for them.
    if len(distinct) > 1:
        return [(where, PRE_DEPLOY_INPUTS_HOLD_DIFFERENT_GIVEN_PARTS)]
    if stage.redaction.input.digest not in distinct:
        return [(where, PRE_DEPLOY_GIVEN_PARTS_DIGEST_NOT_OF_THE_INPUTS)]
    return []


def kept_input_problems(car: CAR, inputs: Mapping[str, bytes], *, stage: Stage | None = None) -> list[tuple[str, str]]:
    """Every evaluation of ``car`` the policy evaluator decided whose input, as ``inputs`` holds it by digest (the
    bytes of each stage's kept copy), is missing or differs from the record in a part the module names, as (where, what)
    pairs, each at the event that names the input. A pre-deploy input that holds no other problem but lacks a part
    the stage is given is listed there too. It also lists, at ``stages.pre_deploy.redaction.input.digest``, a
    pre-deploy stage whose compared inputs do not all hold the same given parts, or whose report names another digest
    than that of the given parts they hold. Each distinct input is read once.

    ``stage`` checks the evaluations of that stage alone, for a caller that holds only its inputs. The given parts are
    then compared only when it is the pre-deploy stage. None, the default, checks every stage. A value that names no
    stage raises ``ValueError``.

    Evaluations a scanner decided have no input and are passed over. A runtime check's record lists no evaluations, so
    the list is empty for it: its evaluations read a kept scanner report, which ``runtime_file_problems`` checks."""
    checked = None if stage is None else Stage(stage)
    found: dict[tuple[str, Stage], str | None] = {}
    given_parts_digests: set[str] = set()
    problems: list[tuple[str, str]] = []
    for index, event in enumerate(car.events_if_listed):
        if checked is not None and event.evaluation.stage is not checked:
            continue
        named = event.provenance.input_digest
        if named is None or event.provenance.scanner_checks is not None:
            continue
        key = (named, event.evaluation.stage)
        if key not in found:
            read = read_kept_input_document(inputs.get(named), named)
            found[key] = kept_input_problem(car, key[1], read)
            if found[key] is None and key[1] is Stage.PRE_DEPLOY and not isinstance(read, str):
                given_parts_digests.add(pre_deploy_input_given_parts_digest(car, read[1]))
        if found[key] is not None:
            problems.append((f"events.{index}.provenance.input_digest", str(found[key])))
    return problems + pre_deploy_given_parts_problems(car, given_parts_digests)
