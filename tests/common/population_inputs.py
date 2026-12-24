"""The population cases of the vectors, read once, for the tests of the population table and the period report."""

from __future__ import annotations

import json
from functools import cache
from typing import Any

from iltero_schemas.vectors.audit_package_population_inputs import (
    POPULATION_TABLE_VECTORS,
    PopulationInputs,
    case_inputs,
)
from tests.server_runs import verify_es256

CASES: list[dict[str, Any]] = json.loads((POPULATION_TABLE_VECTORS / "cases.json").read_text(encoding="utf-8"))


@cache
def inputs(name: str) -> PopulationInputs:
    """What a reader finds for the population case ``name``."""
    return case_inputs(next(case for case in CASES if case["name"] == name), verify_es256)
