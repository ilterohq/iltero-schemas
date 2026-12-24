"""The unknown marker: what stands where a value could not be supplied by the server.

Some assertions need parts only the server holds: who approved the change,
earlier evaluations. Until the server can supply such a part, the evaluation
input holds an unknown marker in its place rather than an empty list. The
difference decides the verdict: an assertion that looks for an approval in an
empty list fails, as if the change had been refused; the same assertion over a
marker yields ``unknown`` with the marker's reason, which says what is true —
the answer was not available.

A value a tool did not report, such as whether an older IaC tool's plan is
complete, or the registry digest of an image a container runs when the
container's status names none, holds a marker of its own (``NotReported``): a
null there would read as a known value.
"""

from __future__ import annotations

from typing import Literal

from pydantic import ConfigDict, Field

from iltero_schemas.models.common.base import StrictModel

__all__ = ["NotReadByTheStage", "NotReported", "NotSuppliedByTheServer", "UnknownReason"]

# Why a value is missing; the evaluator's runtime copies it into the result.
UnknownReason = Literal["not_supplied_by_the_server"]


class NotSuppliedByTheServer(StrictModel):
    """What stands where a value could not be supplied by the server: the evaluator reads it as
    ``unknown``, with this reason.

    It is always written under its marker name, ``__unknown``, which is the name the evaluator looks for.
    """

    model_config = ConfigDict(serialize_by_alias=True)

    unknown: Literal[True] = Field(alias="__unknown")
    """Always true, written under the key ``__unknown``, which tells this marker apart from a value: it stands for
    a value the server did not supply."""
    reason: UnknownReason
    """Always ``not_supplied_by_the_server``: the server did not supply the value."""


class NotReadByTheStage(StrictModel):
    """What a stage keeps in place of a part of the server's reply that none of its evaluations read.

    The server may have supplied the part; no result of the stage depended on it, so the stage keeps no copy. It is
    a stage record's marker, never an evaluation input's. It is always written under its marker name, ``__unknown``.
    """

    model_config = ConfigDict(serialize_by_alias=True)

    unknown: Literal[True] = Field(alias="__unknown")
    """Always true, written under the key ``__unknown``, which tells this marker apart from a value: it stands for
    a part of the server's reply that no evaluation of the stage read."""
    reason: Literal["not_read_by_the_stage"]
    """Always ``not_read_by_the_stage``: no result of the stage read the part, so the stage keeps no copy of it."""


class NotReported(StrictModel):
    """What stands where a tool did not report a value: the evaluator reads it as ``unknown``, with this reason."""

    model_config = ConfigDict(serialize_by_alias=True)

    unknown: Literal[True] = Field(alias="__unknown")
    """Always true, written under the key ``__unknown``, which tells this marker apart from a value: it stands for
    a value the tool did not report."""
    reason: Literal["not_reported_by_tool"]
    """Always ``not_reported_by_tool``: the tool did not report the value."""
