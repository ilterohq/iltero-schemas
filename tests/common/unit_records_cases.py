"""Runs a case of ``vectors/unit_records``: the records of one unit, each a sample record cut after a stage and edited,
and the disagreements ``unit_records_problems`` lists."""

from __future__ import annotations

from typing import Any

from iltero_schemas.vectors.unit_record_cases import STAGE_ORDER, problems_of_case
from iltero_schemas.verifier.unit_records import UnitRecordsDisagreement
from tests.conftest import VECTORS

CASES_FILE = VECTORS / "unit_records" / "image" / "cases.json"
ORDER = STAGE_ORDER


def disagreements(case: dict[str, Any]) -> list[UnitRecordsDisagreement]:
    """What ``unit_records_problems`` lists for the records of ``case``."""

    return problems_of_case(case)
