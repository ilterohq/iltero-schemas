"""The record and kept files of a ``kept_assertion_applicability`` case: a record of the conformance vectors read with
the files it kept, after one of its assertion documents is edited or some of its events are made evaluations of a rule
written by hand in Rego, or evaluations that say no scanner decided their check, or are left out."""

from __future__ import annotations

import copy
import dataclasses
import json
from collections.abc import Mapping
from typing import Any

from iltero_schemas.canonical.common.encoding import digest_of
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.models.iac.scanner_evaluator import NO_SCANNER_REPORT
from iltero_schemas.vectors.kept_files import kept_files_of
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.plans import set_pointer
from iltero_schemas.vectors.reader_files import reader_kept_files

__all__ = ["edited_assertion_case"]


def edited_assertion_case(case: Mapping[str, Any]) -> tuple[CAR, KeptFiles]:
    """The record ``case`` names and the files a reader is given for it, with the case's values set (by JSON Pointer)
    in the kept document of the assertion ``case["assertion_id"]``. The edited document is kept under its new digest and
    the record names that digest wherever it named the old one, so only what the document says changes. When
    ``case["document_kept"]`` is false the edited document is not given at all.

    ``case["hand_written"]``, when it is not null, makes the events at its ``events`` positions evaluations of the rule
    its policy ``entry`` declares, at its ``event_stage`` when that is not null, and keeps the entry, unless
    ``case["document_kept"]`` is false (then neither document is kept). The events at the positions
    ``case["events_no_scanner_decided"]`` lists become ones no evaluator ran for, because no scanner report was given.
    The events at the positions ``case["events_left_out"]`` lists are taken out of the record last, so every position
    is one of the record as ``case["vector"]`` holds it. The record is not read again, since its integrity checks are
    the subject of other cases."""
    record = json.loads((VECTORS / "records" / case["vector"]).read_text(encoding="utf-8"))
    files = reader_kept_files(record, kept_files_of(case["vector"]))
    old, document = next(
        (key, value)
        for key, value in files.assertions.items()
        if isinstance(value, dict) and value.get("metadata", {}).get("id") == case["assertion_id"]
    )
    edited = copy.deepcopy(document)
    for pointer, value in case["set"].items():
        set_pointer(edited, pointer, copy.deepcopy(value))
    renamed = json.loads(json.dumps(record).replace(old, digest_of(edited)))
    car = CAR.model_validate(renamed, context={SKIP_INTEGRITY_CHECKS: True})
    kept = {key: value for key, value in files.assertions.items() if key != old}
    if case["document_kept"]:
        kept[digest_of(edited)] = edited
    hand_written = case["hand_written"]
    if hand_written is not None:
        entry = hand_written["entry"]
        car = car.model_copy(
            update={"events": [_hand_written(event, i, hand_written) for i, event in enumerate(car.events_if_listed)]}
        )
        if case["document_kept"]:
            kept[digest_of(entry)] = entry
    left = case["events_no_scanner_decided"]
    if left:
        events = [_no_scanner_decided(each) if i in left else each for i, each in enumerate(car.events_if_listed)]
        car = car.model_copy(update={"events": events})
    if case["events_left_out"]:
        remaining = [each for i, each in enumerate(car.events_if_listed) if i not in case["events_left_out"]]
        car = car.model_copy(update={"events": remaining})
    return car, dataclasses.replace(files, assertions=kept)


def _no_scanner_decided(event: AssuranceEvent) -> AssuranceEvent:
    """``event`` as one no evaluator ran for, because the stage was given no scanner report."""
    evaluation = event.evaluation.model_copy(
        update={
            "status": "not_evaluated",
            "status_reason": NO_SCANNER_REPORT,
            "observations": None,
            "policy_reason": None,
        }
    )
    provenance = event.provenance.model_copy(update={"evaluator": None, "bundle": None})
    return event.model_copy(update={"evaluation": evaluation, "provenance": provenance})


def _hand_written(event: AssuranceEvent, index: int, hand_written: Mapping[str, Any]) -> AssuranceEvent:
    """``event`` as an evaluation of the rule ``hand_written`` names, when it is one of its events; else as it is."""
    if index not in hand_written["events"]:
        return event
    entry = hand_written["entry"]
    assertion = event.assertion.model_copy(
        update={"id": entry["assertion"]["id"], "version": entry["assertion"]["version"], "digest": digest_of(entry)}
    )
    provenance = event.provenance.model_copy(update={"assertion_source": "custom_rego"})
    evaluation = event.evaluation
    if hand_written["event_stage"] is not None:
        evaluation = evaluation.model_copy(update={"stage": Stage(hand_written["event_stage"])})
    return event.model_copy(update={"assertion": assertion, "provenance": provenance, "evaluation": evaluation})
