"""The markers a deployment writes where its sources lost a value that nothing can give back."""

from __future__ import annotations

from typing import Literal

from pydantic import ConfigDict, Field

from iltero_schemas.models.common.base import StrictModel

__all__ = ["ApplyLogIncomplete", "OutcomeUnknown", "StateNotRead"]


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


# A deployment value that is not known: the log lost it, or only the state would have settled it and was not read.
OutcomeUnknown = ApplyLogIncomplete | StateNotRead
