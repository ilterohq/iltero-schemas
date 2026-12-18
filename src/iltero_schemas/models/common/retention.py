"""How long a run's records are kept, as a run statement states it."""

from __future__ import annotations

from typing import Annotated

from pydantic import Field, model_validator

from iltero_schemas.canonical.common.encoding import INT_MAX
from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.fields import Timestamp
from iltero_schemas.models.common.server_held_parts import Text

__all__ = ["Retention"]


class Retention(StrictModel):
    """How long the run's records are kept: the shortest time in days, fixed when the run opened, and the rule that
    sets it; the days the environment's policy adds when the run ends (0 when it adds none) and the rule that adds them
    (null exactly when it adds none); and the time it ends, ``floor_days`` and ``extension_days`` whole days after the
    run ended."""

    floor_days: Annotated[int, Field(ge=1, le=INT_MAX)]
    citation: Text
    extension_days: Annotated[int, Field(ge=0, le=INT_MAX)]
    extension_citation: Text | None
    ends_at: Timestamp

    @model_validator(mode="after")
    def _extension_cited(self) -> Retention:
        if (self.extension_citation is None) != (self.extension_days == 0):
            raise ValueError("a retention names the rule that extends it exactly when extension_days is not 0")
        return self
