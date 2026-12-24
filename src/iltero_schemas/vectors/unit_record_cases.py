"""The records of the unit records vectors: each a sample record cut after a stage and edited."""

from __future__ import annotations

import copy
import json
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.plans import remove_pointer, set_pointer
from iltero_schemas.verifier.unit_records import (
    CHANGE_PARTS_BY_OWNER_STAGE,
    UnitRecordsDisagreement,
    record_digest_of,
    unit_records_problems,
)

__all__ = ["STAGE_ORDER", "case_problems", "earlier_record_variant", "problems_of_case", "written_record"]

_START_OF_2027 = datetime(2027, 1, 1, tzinfo=UTC)
STAGE_ORDER = ["plan", "pre_deploy", "post_deploy", "post_verify"]


def earlier_record_variant(number: int) -> dict[str, Any]:
    """The spec of the record of the image deploy sample written after its pre-deploy stage, observed ``number`` hours
    after the start of 2027: a record of the same unit that differs from the others in nothing else."""
    return {
        "vector": "image/tracked_run_deploy_rolled_out.json",
        "last_stage": "pre_deploy",
        "set": {
            "/stages/pre_deploy/observed_at": (_START_OF_2027 + timedelta(hours=number)).strftime(
                "%Y-%m-%dT%H:00:00.000Z"
            )
        },
    }


def written_record(spec: Mapping[str, Any]) -> CAR:
    """The record ``spec`` names: its sample record (``vector``), cut after the stage ``last_stage`` (the stages after
    it, their evaluations and the change parts they own are left out), with the places ``remove`` names taken out, if it
    has any, and ``set`` applied (JSON Pointer to value; ``-`` as the last token of a list adds an item)."""
    document = json.loads((VECTORS / "records" / str(spec["vector"])).read_bytes())
    last = str(spec["last_stage"])
    dropped = [
        stage
        for stage in STAGE_ORDER
        if stage in document["stages"] and STAGE_ORDER.index(stage) > STAGE_ORDER.index(last)
    ]
    for stage in dropped:
        document["stages"].pop(stage)
        for part in CHANGE_PARTS_BY_OWNER_STAGE[document["change"]["activity"]].get(Stage(stage), ()):
            document["change"][part] = None
    if dropped:
        document["events"] = [e for e in document["events"] if e["evaluation"]["stage"] not in dropped]
        document["all_expected_stages_reported"] = False
    for pointer in spec.get("remove", []):
        remove_pointer(document, pointer)
    for pointer, value in spec["set"].items():
        set_pointer(document, pointer, copy.deepcopy(value))
    return CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})


def case_problems(cars: Sequence[CAR], counting: Mapping[Stage, str] | None = None) -> list[UnitRecordsDisagreement]:
    """What ``unit_records_problems`` lists for ``cars``, each listed by its own digest, with the counting records
    ``counting`` names, none by default."""
    return unit_records_problems(cars, {} if counting is None else counting, [record_digest_of(car) for car in cars])


def problems_of_case(case: Mapping[str, Any]) -> list[UnitRecordsDisagreement]:
    """What ``unit_records_problems`` lists for the records of ``case`` (each a ``written_record`` spec). The case's
    ``counting`` names, by stage, the position of the record the run statement lists as counting at that stage."""
    cars = [written_record(spec) for spec in case["records"]]
    counting = {Stage(stage): record_digest_of(cars[number]) for stage, number in case.get("counting", {}).items()}
    return case_problems(cars, counting)
