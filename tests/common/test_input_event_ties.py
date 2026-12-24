"""An evaluation input is the one its evaluation was decided over: its assertion, activity, stage and subject."""

from __future__ import annotations

import json
from typing import Any

from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.context import AssuranceContext
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.common.fields import Identity
from iltero_schemas.models.common.input_event_ties import (
    ANOTHER_ACTIVITY,
    ANOTHER_ASSERTION,
    ANOTHER_ASSERTION_VERSION,
    ANOTHER_STAGE,
    ANOTHER_SUBJECT,
    input_event_problem,
)
from iltero_schemas.models.common.kept_input_reader import read_kept_input
from iltero_schemas.vectors.kept_files import kept_files_by_digest
from tests.conftest import VECTORS

NAME = "iac/tracked_run_post_verify.json"
RECORD = CAR.model_validate(json.loads((VECTORS / "records" / NAME).read_bytes()))
FILES = kept_files_by_digest(NAME)


def _pair() -> tuple[AssuranceContext, AssuranceEvent]:
    """The input an evaluation of the record names, and that evaluation."""
    event = next(each for each in RECORD.events_if_listed if each.provenance.input_digest is not None)
    named = event.provenance.input_digest
    assert named is not None
    context = read_kept_input(FILES[named], named)
    assert isinstance(context, AssuranceContext)
    return context, event


def _run_with(context: AssuranceContext, **changes: Any) -> AssuranceContext:
    """``context`` with the fields of its ``evaluation`` part changed, with no check that the result is an input."""
    return context.model_copy(update={"evaluation": context.evaluation.model_copy(update=changes)})


def _subject_with(context: AssuranceContext, **changes: Any) -> AssuranceContext:
    assert context.subject is not None
    return context.model_copy(update={"subject": context.subject.model_copy(update=changes)})


def test_an_input_of_the_evaluation_holds() -> None:
    context, event = _pair()
    assert input_event_problem(context, event) is None


def test_an_input_for_another_assertion_is_refused() -> None:
    context, event = _pair()
    other = context.evaluation.assertion.model_copy(update={"id": "ILT.IAC.CHANGE.TIMING.OTHER"})
    assert input_event_problem(_run_with(context, assertion=other), event) == ANOTHER_ASSERTION


def test_an_input_for_another_version_of_the_assertion_is_refused() -> None:
    context, event = _pair()
    other = context.evaluation.assertion.model_copy(update={"version": "9.9.9"})
    assert input_event_problem(_run_with(context, assertion=other), event) == ANOTHER_ASSERTION_VERSION


def test_an_input_for_another_activity_is_refused() -> None:
    context, event = _pair()
    assert input_event_problem(_run_with(context, activity="image_build"), event) == ANOTHER_ACTIVITY


def test_an_input_for_another_stage_is_refused() -> None:
    context, event = _pair()
    assert input_event_problem(_run_with(context, stage="plan"), event) == ANOTHER_STAGE


def test_an_input_about_another_subject_is_refused() -> None:
    context, event = _pair()
    assert input_event_problem(_subject_with(context, key="sha256:" + "e" * 64), event) == ANOTHER_SUBJECT
    assert input_event_problem(_subject_with(context, kind="resource"), event) == ANOTHER_SUBJECT


def test_an_input_naming_other_identities_of_its_subject_is_refused() -> None:
    context, event = _pair()
    assert context.subject is not None
    other = [*context.subject.identities, Identity(scheme="iltero_unit", scope=None, value="elsewhere")]
    assert input_event_problem(_subject_with(context, identities=other), event) == ANOTHER_SUBJECT
