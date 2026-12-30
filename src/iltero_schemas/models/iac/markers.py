"""The unknown markers of infrastructure-as-code (IaC) documents: a value a deployment's sources lost and nothing can
give back, and a reference whose resource a plan does not show."""

from __future__ import annotations

from typing import Literal

from pydantic import ConfigDict, Field

from iltero_schemas.models.common.base import StrictModel

__all__ = ["ApplyLogIncomplete", "OutcomeUnknown", "ReferencedResourceNotShown", "StateNotRead"]


class ApplyLogIncomplete(StrictModel):
    """A value the apply log lost that the state cannot give back either.

    It is the evaluator's own unknown marker, so an evaluation that reads it is
    ``unknown``, never passed on a guess; one that does not read it is
    evaluated as usual. It is always written under its marker name.
    """

    model_config = ConfigDict(serialize_by_alias=True)

    unknown: Literal[True] = Field(alias="__unknown")
    """Always true, written under the key ``__unknown``, which tells this marker apart from a value: it stands for
    a value the apply log lost and the state cannot give back."""
    reason: Literal["deployment_log_incomplete"]
    """Always ``deployment_log_incomplete``: the apply log lost the value and the state cannot give it back."""


class StateNotRead(StrictModel):
    """The state after the apply, which was not read, and each value only it would have settled.

    The pipeline said the infrastructure-as-code (IaC) tool could not read the
    state after the apply; nothing corroborates that. It is the evaluator's own
    unknown marker, so an evaluation that reads it is ``unknown``. It is always
    written under its marker name.
    """

    model_config = ConfigDict(serialize_by_alias=True)

    unknown: Literal[True] = Field(alias="__unknown")
    """Always true, written under the key ``__unknown``, which tells this marker apart from a value: it stands for
    a value only the state after the apply would have settled, which was not read."""
    reason: Literal["state_not_read"]
    """Always ``state_not_read``: only the state after the apply would have settled the value, and the pipeline says
    the state was not read."""


class ReferencedResourceNotShown(StrictModel):
    """What stands where a plan does not show which resource a reference names: it can name this one or another.

    It is the evaluator's own unknown marker, so an evaluation that reads it is ``unknown``. Its key is always written
    as ``__unknown``.
    """

    model_config = ConfigDict(serialize_by_alias=True)

    unknown: Literal[True] = Field(alias="__unknown")
    """Always true, written under the key ``__unknown``, which tells this marker apart from a value: it stands for a
    link the plan does not show."""
    reason: Literal["referenced_resource_not_shown"]
    """Always ``referenced_resource_not_shown``: the plan does not show whether the reference names this resource or
    another."""


# A deployment value that is not known: the log lost it, or only the state would have settled it and was not read.
OutcomeUnknown = ApplyLogIncomplete | StateNotRead
