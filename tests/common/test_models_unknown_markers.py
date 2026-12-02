"""The unknown marker: written under its marker name, with the one reason the server gives, and nothing else."""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import ValidationError

from iltero_schemas.models.common.unknown_markers import NotSuppliedByTheServer

MARKER = {"__unknown": True, "reason": "not_supplied_by_the_server"}


def test_a_marker_is_written_back_under_its_marker_name() -> None:
    assert NotSuppliedByTheServer.model_validate(MARKER).model_dump() == MARKER


@pytest.mark.parametrize(
    "value",
    [
        [],
        {"__unknown": True, "reason": "known_after_deploy"},
        {"__unknown": False, "reason": "not_supplied_by_the_server"},
        {"unknown": True, "reason": "not_supplied_by_the_server"},
        {**MARKER, "present": True},
    ],
    ids=["empty list", "another reason", "not unknown", "field name not marker name", "extra key"],
)
def test_only_the_marker_is_a_marker(value: Any) -> None:
    with pytest.raises(ValidationError):
        NotSuppliedByTheServer.model_validate(value)
