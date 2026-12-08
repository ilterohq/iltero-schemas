"""The acceptances a unit of a run statement carries, and the rules the units follow together."""

from __future__ import annotations

import copy

import pytest
from pydantic import ValidationError

from iltero_schemas.models.common.run_statement import UnitStatement
from tests.statements import IMAGE_DEPLOY, statement_parts


def test_a_unit_names_a_build_or_an_external_image_never_both() -> None:
    _, predicate = statement_parts(IMAGE_DEPLOY)
    unit = copy.deepcopy(predicate["units"][0])
    external: dict[str, object] = {"accepted_build": None, "accepted_external_image": {}}
    both = {**unit, "accepted_build": unit["accepted_build"] or {}, "accepted_external_image": {}}
    assert UnitStatement.model_validate(unit)
    with pytest.raises(ValidationError):
        UnitStatement.model_validate({**unit, **external})
    with pytest.raises(ValidationError):
        UnitStatement.model_validate(both)
