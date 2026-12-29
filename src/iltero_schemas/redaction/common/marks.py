"""Marks: what a tool itself says about a value, that it is sensitive or not known yet.

A reader of a tool's output turns the tool's own annotations, such as a plan's flags for sensitive and unknown values,
into marks on paths of the tree it produces. Redaction honours every mark. Readers never redact.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, NamedTuple

from iltero_schemas.models.common.redaction import SensitiveMarkReason
from iltero_schemas.redaction.common.paths import TreePath

__all__ = ["Mark", "MarkReason", "Reading"]

# A tool's word about a value: it is sensitive (or sits where sensitive values live), or not known yet.
MarkReason = SensitiveMarkReason | Literal["known_after_deploy"]


@dataclass(frozen=True)
class Mark:
    """Why the value at one path is treated specially.

    ``reason`` says why. ``declared_sensitive`` is true when the tool itself declared the value sensitive. Redaction
    then also hides copies of that value elsewhere in the tree.
    """

    path: TreePath
    reason: MarkReason
    declared_sensitive: bool

    def __post_init__(self) -> None:
        """A value the tool does not know yet holds nothing, so the tool cannot have declared it sensitive."""
        if self.declared_sensitive and self.reason == "known_after_deploy":
            raise ValueError("a value not known until the deployment cannot be declared sensitive")


class Reading(NamedTuple):
    """What a reader of a tool's output gives: the ``marks`` the tool put on paths, the ``anchors`` where a resource's
    values (or a value the tool declared sensitive whole) start, the ``names`` an author chose (a module's, a
    variable's, an output's, an argument's), which are never tested as a credential's key, and the
    ``shown_settings``, whose value is shown although their name reads like a credential's, each with its resource's
    type (``shown_settings_in``)."""

    marks: list[Mark]
    anchors: list[TreePath]
    names: list[TreePath]
    shown_settings: dict[TreePath, str]
