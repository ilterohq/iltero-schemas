"""The evaluation inputs a record's stages kept, checked against the record.

An evaluation input is the AssuranceContext the policy evaluator read for one evaluation. A stage keeps each input
it evaluated, as canonical JSON, and every evaluation names its input by digest. ``kept_input_problems`` works out,
for every evaluation the policy evaluator decided, that the input it names was kept, is canonical JSON with that
digest, is an evaluation input, and is about the record's environment and change: the same environment name,
production value and allowed pipeline definitions as ``subject.environment``, and, where the input carries a change,
the record's change digest; where
it carries the apply job's details, the same details and approvals its stage kept; where it names files the record keeps
redacted, or never keeps, digests of the form of who opened the run (``given_file_digests``), and a state digest of
that form too (``models.iac.state_digests``); where it carries a deployment, the record's deployment; where it carries
a drift check, the one the post-verify stage counts; and where it carries test reports, reports the record's build
names, by the digest of the file as the pipeline gave it; and where it carries a commit review, the one its stage
kept. The pre-deploy stage's redaction report names the digest of the given parts its inputs hold
(``change_types.common.pre_deploy_given_parts``). A reader that skips it
takes each input's environment as the record states it.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

from iltero_schemas.change_types.common.pre_deploy_given_parts import (
    pre_deploy_given_parts_digest,
    pre_deploy_given_parts_of,
)
from iltero_schemas.change_types.common.registry import ACTIVITIES
from iltero_schemas.change_types.image.build import ImageBuild, reports_named_by_the_build
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.context import AssuranceContext
from iltero_schemas.models.common.given_file_digests import form_problem
from iltero_schemas.models.common.kept_input_reader import read_kept_input_document
from iltero_schemas.models.iac.given_file_digests import context_given_file_digests
from iltero_schemas.models.iac.state_digests import context_states, state_form_problem
from iltero_schemas.profiles.stage import pre_deploy_given_parts

if TYPE_CHECKING:
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.image.build_reports import TestReport

__all__ = [
    "ANOTHER_APPLY_JOB",
    "ANOTHER_CHANGE",
    "ANOTHER_COMMIT_REVIEW",
    "ANOTHER_DEPLOYMENT",
    "ANOTHER_DRIFT_CHECK",
    "ANOTHER_ENVIRONMENT",
    "ANOTHER_REPLAN_CHECK",
    "GIVEN_FILE_DIGESTS_OF_ANOTHER_RUN",
    "PRE_DEPLOY_GIVEN_PARTS_DIGEST_NOT_OF_THE_INPUTS",
    "PRE_DEPLOY_INPUTS_HOLD_DIFFERENT_GIVEN_PARTS",
    "PRE_DEPLOY_INPUT_LACKS_A_GIVEN_PART",
    "REPORT_NOT_KEPT",
    "STATE_DIGEST_OF_ANOTHER_RUN",
    "kept_input_problems",
]

ANOTHER_ENVIRONMENT = "names an evaluation input about another environment than the record's"
ANOTHER_CHANGE = "names an evaluation input about another change than the record's"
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
REPORT_NOT_KEPT = "names an evaluation input that names a test report the record's build does not name"


def _problem(car: CAR, stage: Stage, context: AssuranceContext) -> str | None:
    """What makes ``context`` about something other than ``car``'s environment and change, or what ``stage`` kept of
    the apply job's details and the record's re-plan check, or None."""
    if context.organization_scope.environment != car.subject.environment:
        return ANOTHER_ENVIRONMENT
    # An image build has no change digest, so an input that carries a change is about another change than a build's.
    if context.change is not None and context.change.digest != getattr(car.change, "digest", None):
        return ANOTHER_CHANGE
    kept = car.stages.get(stage)
    if context.apply_job_details is not None and (
        kept is None or (context.apply_job_details, context.approvals) != (kept.apply_job_details, kept.approvals)
    ):
        return ANOTHER_APPLY_JOB
    if context.commit_review is not None and (kept is None or context.commit_review != kept.commit_review):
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
    reports: list[TestReport] = list(context.tests or [])
    if reports and not (isinstance(car.change, ImageBuild) and reports_named_by_the_build(car, car.change, reports)):
        return REPORT_NOT_KEPT
    return None


def _pre_deploy_given_parts_problems(car: CAR, given_parts_of_inputs: list[dict[str, Any]]) -> list[tuple[str, str]]:
    """What makes the pre-deploy stage's redaction report name a digest other than that of the given parts its
    kept inputs hold, as (where, what) pairs; none when the stage kept no readable input."""
    stage = car.stages.get(Stage.PRE_DEPLOY)
    if stage is None or not given_parts_of_inputs:
        return []
    where = "stages.pre_deploy.redaction.input.digest"
    # Inputs that disagree have no one digest to compare, and no single event is the one at fault, so the problem is
    # placed at the digest the stage's report names for them.
    if any(given_parts != given_parts_of_inputs[0] for given_parts in given_parts_of_inputs):
        return [(where, PRE_DEPLOY_INPUTS_HOLD_DIFFERENT_GIVEN_PARTS)]
    if stage.redaction.input.digest != pre_deploy_given_parts_digest(given_parts_of_inputs[0]):
        return [(where, PRE_DEPLOY_GIVEN_PARTS_DIGEST_NOT_OF_THE_INPUTS)]
    return []


def kept_input_problems(car: CAR, inputs: Mapping[str, bytes]) -> list[tuple[str, str]]:
    """Every evaluation of ``car`` the policy evaluator decided whose input, as ``inputs`` holds it by digest (the
    bytes of each stage's kept copy), is missing or not about the record's environment and change, as (where, what)
    pairs, each at the event that names the input. A pre-deploy input that holds no other problem but lacks a part
    the stage is given is listed there too. It also lists, at ``stages.pre_deploy.redaction.input.digest``, a
    pre-deploy stage whose compared inputs do not all hold the same given parts, or whose report names another digest
    than that of the given parts they hold. Each distinct input is read once."""
    read: dict[tuple[str, Stage], str | None] = {}
    inputs_given_parts: list[dict[str, Any]] = []
    problems: list[tuple[str, str]] = []
    for index, event in enumerate(car.events_if_listed):
        named = event.provenance.input_digest
        if named is None or event.provenance.scanner_checks is not None:
            continue
        key = (named, event.evaluation.stage)
        if key not in read:
            context = read_kept_input_document(inputs.get(named), named)
            read[key] = context if isinstance(context, str) else _problem(car, event.evaluation.stage, context[0])
            if read[key] is None and key[1] is Stage.PRE_DEPLOY and not isinstance(context, str):
                parts = pre_deploy_given_parts(car.change.activity)
                if parts.issubset(context[1]):
                    inputs_given_parts.append(pre_deploy_given_parts_of(context[1], parts))
                else:
                    read[key] = PRE_DEPLOY_INPUT_LACKS_A_GIVEN_PART
        if read[key] is not None:
            problems.append((f"events.{index}.provenance.input_digest", str(read[key])))
    return problems + _pre_deploy_given_parts_problems(car, inputs_given_parts)
