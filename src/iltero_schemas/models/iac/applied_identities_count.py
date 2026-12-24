"""What each applied identities document adds to the three limits a runtime check is resolved against.

A reader (``models.iac.runtime_resolutions``) and any program that stores a count of a document when it receives the
document decide with the same code, so both refuse the same selection of documents at the same document.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from iltero_schemas.models.iac.applied_identities import (
    applied_identities_character_count_problem,
    applied_identities_resource_count_problem,
)
from iltero_schemas.models.iac.identity_resolution import unresolved_types_of
from iltero_schemas.models.iac.resource_identities import ResourceIdentities
from iltero_schemas.models.iac.tool_names import IacTool

__all__ = [
    "AppliedIdentitiesCount",
    "AppliedIdentitiesTally",
    "applied_identities_count",
    "applied_identities_count_problem",
]


@dataclass(frozen=True)
class AppliedIdentitiesCount:
    """What one applied identities document contributes: the ``resources`` it names (resolved, removed or unresolved),
    the ``characters`` of the address and cloud identifier of each resolved resource and of the cloud identifier of each
    resource removed as deleted, and the distinct (tool, resource type) pairs of its unresolved entries
    (``unresolved_types``; a type is None for an address that names none and has no characters). Characters are Unicode
    code points, not bytes, as an index holds a string of one-byte characters in one byte each, and any other in more,
    and addresses and identifiers are ASCII in practice."""

    resources: int
    characters: int
    unresolved_types: frozenset[tuple[IacTool, str | None]]


def applied_identities_count(identities: ResourceIdentities) -> AppliedIdentitiesCount:
    """What ``identities`` contributes to the limits on the documents a runtime check is resolved against."""
    resolved = sum(len(each.iac.address) + len(each.cloud.identifier.value) for each in identities.resolved)
    deleted = sum(len(each.cloud.identifier.value) for each in identities.removed or [] if each.removal == "deleted")
    return AppliedIdentitiesCount(
        resources=len(identities.resolved) + len(identities.removed or []) + len(identities.unresolved),
        characters=resolved + deleted,
        unresolved_types=frozenset(unresolved_types_of(identities)),
    )


class AppliedIdentitiesTally:
    """The resources and characters of the documents added so far. An index keeps the type of an unresolved entry once
    however many documents name it, so a document adds the characters of the types no earlier document named."""

    def __init__(self) -> None:
        self.resources = 0
        self.characters = 0
        self._types: set[tuple[IacTool, str | None]] = set()

    def add(self, count: AppliedIdentitiesCount) -> str | None:
        """Why the document that ``count`` describes brings the documents together past a limit, or None when it does
        not. A document that passes no limit is taken into the tally; one that passes a limit is not."""
        new_types = count.unresolved_types - self._types
        characters = count.characters + sum(len(kind) for _, kind in new_types if kind is not None)
        problem = applied_identities_resource_count_problem(
            self.resources, count.resources
        ) or applied_identities_character_count_problem(self.characters, characters)
        if problem is None:
            self.resources += count.resources
            self.characters += characters
            self._types |= new_types
        return problem


def applied_identities_count_problem(counts: Iterable[AppliedIdentitiesCount]) -> tuple[int, str] | None:
    """The position in ``counts``, the documents of a selection in the record's order, of the first document that
    brings the resources or the characters the documents name together past the most a runtime check is resolved
    against, and why (the reader's message), or None when no document does. ``counts`` may be streamed: it is read no
    further than the first document refused. The limit on the bytes of the documents is a separate check a caller also
    makes (``applied_identities_size_problem``, over the sizes the record's evidence register gives)."""
    tally = AppliedIdentitiesTally()
    for position, count in enumerate(counts):
        problem = tally.add(count)
        if problem is not None:
            return position, problem
    return None
