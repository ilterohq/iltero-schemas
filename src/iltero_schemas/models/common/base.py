"""The base of every document model: unknown keys refused, nothing coerced, values frozen.

A document is validated as the bytes it will be digested as, so a value
that only *converts* to the right type is refused rather than quietly
rewritten.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field

from iltero_schemas.models.common.assertion import Stage, TargetKind

__all__ = ["API_VERSION", "StageValue", "StrictModel", "TargetKindValue", "sorted_unique"]

# The apiVersion of every document of the contract; its top-level ``kind`` names which document it is.
API_VERSION = "iltero.com/v1"


class StrictModel(BaseModel):
    """The base of every document model: unknown fields are refused, values are immutable and read without coercion."""

    # A refusal names the field and the rule, never the value it refused.
    model_config = ConfigDict(
        extra="forbid", frozen=True, strict=True, hide_input_in_errors=True, use_attribute_docstrings=True
    )


# The one coercion: an enum is read from its string value.
StageValue = Annotated[Stage, Field(strict=False)]
TargetKindValue = Annotated[TargetKind, Field(strict=False)]


def sorted_unique(values: Sequence[str]) -> bool:
    """Whether ``values`` is in code-point order with no value twice: the one order every list of names keeps."""
    return all(earlier < later for earlier, later in zip(values, values[1:], strict=False))
