"""The cases of ``vectors/assertion_applicability/cases.json``: for each assertion this package ships, and each
``VEC.`` assertion of ``vectors/assertions``, and each activity, whether the activity evaluates the assertion
(``iltero_schemas.change_types.evaluates_assertion``), and at each stage of the lifecycle
(``evaluates_assertion_at``)."""

from __future__ import annotations

from typing import Any

from iltero_schemas.assertions.built_in import SHIPPED_ASSERTIONS
from iltero_schemas.assertions.paths import ASSERTIONS
from iltero_schemas.ast import parse
from iltero_schemas.change_types import ACTIVITIES, evaluates_assertion, evaluates_assertion_at
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.vectors.paths import VECTORS

DESCRIPTION = (
    "Each entry of cases says whether the activity evaluates the assertion of that id: the starter this package "
    "ships under it (assertions/), or the vector assertion of that id (vectors/assertions/). An activity does so at a "
    "stage only when the assertion is about the activity's change type or about any change, the assertion names the "
    "stage, the activity evaluates the assertion's target kind at that stage (a runtime check evaluates assertions "
    "about resources alone), its input there carries every part the assertion reads, and the assertion is not a "
    "built-in of another activity. applies_at gives the answer at "
    "each stage of the lifecycle; applies is true when it is true at some stage. Cases are in assertion id order, then "
    "in the order of the contract's activities."
)


def _documents() -> list[str]:
    """The text of every assertion the cases cover: each shipped starter, and each ``VEC.`` vector assertion."""
    starters = [
        (ASSERTIONS / f"{assertion_id}.yaml").read_text(encoding="utf-8") for assertion_id in SHIPPED_ASSERTIONS
    ]
    vectors = [
        path.read_text(encoding="utf-8")
        for path in (VECTORS / "assertions").iterdir()
        if path.name.startswith("VEC.") and path.name.endswith(".yaml")
    ]
    return starters + vectors


def cases() -> dict[str, Any]:
    covered = sorted((parse(text) for text in _documents()), key=lambda assertion: assertion.id)
    return {
        "description": DESCRIPTION,
        "cases": [
            {
                "activity": activity,
                "assertion": assertion.id,
                "applies": evaluates_assertion(activity, assertion),
                "applies_at": {stage.value: evaluates_assertion_at(activity, assertion, stage) for stage in Stage},
            }
            for assertion in covered
            for activity in ACTIVITIES
        ],
    }
