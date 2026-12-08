"""The commit review's writers and the approvals decide the starter about a change an app, a machine user or an account
the git host does not name wrote, as the evaluation vectors say."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from iltero_schemas.compiler import package_of
from iltero_schemas.models.common.context import AssuranceContext
from tests.conftest import VECTORS, evaluate_with_opa

WRITTEN_BY = json.loads((VECTORS / "evaluation" / "written_by.json").read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = WRITTEN_BY["cases"]


@pytest.mark.parametrize("case", CASES, ids=[case["name"] for case in CASES])
def test_the_writers_and_approvals_give_the_result_the_vector_names(
    opa: Path, capabilities: Path, case: dict[str, Any]
) -> None:
    context = json.loads((VECTORS / "contexts" / WRITTEN_BY["context"]).read_text(encoding="utf-8"))
    context["evaluation"]["assertion"]["id"] = case["assertion"]
    context.update(case["set"])
    AssuranceContext.model_validate(context)
    result = evaluate_with_opa(
        opa, capabilities, VECTORS / "compiler" / f"{case['assertion']}.rego", package_of(case["assertion"]), context
    )
    expected = case["expected"]
    assert (result["status"], result["reason"]) == (expected["status"], expected["reason"])
    assert result["observations"]["unknown"] == expected["unknown"]
    assert result["observations"]["when"] == expected["when"]
