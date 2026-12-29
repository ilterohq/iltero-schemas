"""The record and kept files of a ``plan_stage_recounts`` case: a record of the conformance vectors read with the files
it kept, after some of its events are left out, or its values, its kept plan or its reading of the plan are edited."""

from __future__ import annotations

import copy
import dataclasses
import json
from collections.abc import Mapping
from typing import Any

from iltero_schemas.canonical.common.encoding import canonical_bytes, digest
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.vectors.kept_files import kept_files_of
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.plans import remove_pointer, set_pointer
from iltero_schemas.vectors.reader_files import reader_kept_files

__all__ = ["plan_stage_recount_case"]


def _edited(document: Any, edits: Mapping[str, Any]) -> bytes:
    edited = copy.deepcopy(document)
    for pointer, value in edits["set"].items():
        set_pointer(edited, pointer, copy.deepcopy(value))
    for pointer in edits["remove"]:
        remove_pointer(edited, pointer)
    return canonical_bytes(edited)


def plan_stage_recount_case(case: Mapping[str, Any]) -> tuple[CAR, KeptFiles]:
    """The record ``case`` names and the files a reader is given for it. ``case["plan"]`` and ``case["reading"]`` say
    how the plan stage's redacted plan and its reading of it are given: null when the file is not given, or an object
    whose ``set`` holds the values set in it (by JSON Pointer) and whose ``remove`` lists the ones taken out. An
    edited file is kept under its new digest, and the record names that digest wherever it named the old one.
    ``case["set_record"]`` is then set in the record, and the events at the positions ``case["events_left_out"]``
    lists are taken out last. The record is not read again, since its integrity checks are the subject of other
    cases."""
    record = json.loads((VECTORS / "records" / case["vector"]).read_text(encoding="utf-8"))
    files = reader_kept_files(record, kept_files_of(case["vector"]))
    reading_digest = record["change"]["plan"]["context_digest"]
    plan_digest = next(
        ref["digest"]
        for ref in record["evidence_refs"]
        if ref["collector"]["tool"] == "terraform_plan" and ref["digest"] in files.plans
    )
    plans, readings = dict(files.plans), dict(files.plan_readings)
    plan, reading = plans.pop(plan_digest), readings.pop(reading_digest)
    text = json.dumps(record)
    if case["plan"] is not None:
        data = _edited(plan, case["plan"])
        plans[digest(data)] = json.loads(data)
        text = text.replace(plan_digest.removeprefix("sha256:"), digest(data).removeprefix("sha256:"))
    if case["reading"] is not None:
        data = _edited(json.loads(reading), case["reading"])
        readings[digest(data)] = data
        text = text.replace(reading_digest.removeprefix("sha256:"), digest(data).removeprefix("sha256:"))
    renamed = json.loads(text)
    for pointer, value in case["set_record"].items():
        set_pointer(renamed, pointer, copy.deepcopy(value))
    car = CAR.model_validate(renamed, context={SKIP_INTEGRITY_CHECKS: True})
    remaining = [each for i, each in enumerate(car.events_if_listed) if i not in case["events_left_out"]]
    car = car.model_copy(update={"events": remaining})
    return car, dataclasses.replace(files, plans=plans, plan_readings=readings)
