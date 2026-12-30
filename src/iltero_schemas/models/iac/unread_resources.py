"""What a runtime check's reading left unread of its unit's applied identities document, and which resources of the
document a check selects.

A **selected type** is a resource type the target of an assertion the stage evaluated names in a tool selector. A
resource of a selected type that the stage's checks could not see makes the stage incomplete. Every address of an
applied identities document names a managed resource type (``ResourceIdentities``), so each is of a selected type
or not.

The document's entries the stage's checks could not see are of four kinds (``WhyUnseen``): the server withheld them, the
reading did not name them, the reading was made before the document was recorded so it could not be compared with
them, and they have no cloud identifier. ``unread_entries`` lists them; ``unread_resources`` counts them for the gaps
a stage lists.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Final, Literal

from iltero_schemas.categories.iac.addresses import RESOURCE_TYPE_OF_ADDRESS
from iltero_schemas.models.common.assertion import Target, ToolSelector
from iltero_schemas.models.common.coverage_gaps import (
    NOT_IN_THE_READING,
    NOT_IN_THE_READING_OF_A_SELECTED_TYPE,
    READ_BEFORE_THE_APPLIED_IDENTITIES,
    READ_BEFORE_THE_APPLIED_IDENTITIES_OF_A_SELECTED_TYPE,
    WITHHELD_BY_THE_SERVER_OF_A_SELECTED_TYPE,
    WITHOUT_A_CLOUD_IDENTIFIER_OF_A_SELECTED_TYPE,
)
from iltero_schemas.models.common.fields import nanoseconds_between, parse_timestamp
from iltero_schemas.models.iac.identity_resolution import (
    AppliedDocument,
    AppliedIndex,
    MatchedByIdentifier,
    cloud_key,
    read_identity_of,
    resolve_in_index,
)
from iltero_schemas.models.iac.tool_names import IacTool

__all__ = [
    "NOTHING_UNREAD",
    "NOT_NAMED",
    "READ_BEFORE",
    "UnreadEntry",
    "UnreadResources",
    "WITHHELD",
    "WITHOUT_A_CLOUD_IDENTIFIER",
    "WhyUnseen",
    "selected_by",
    "selects_type",
    "unread_entries",
    "unread_resources",
]

WhyUnseen = Literal["withheld", "not_named", "read_before", "without_a_cloud_identifier"]
WITHHELD: Final[WhyUnseen] = "withheld"
NOT_NAMED: Final[WhyUnseen] = "not_named"
READ_BEFORE: Final[WhyUnseen] = "read_before"
WITHOUT_A_CLOUD_IDENTIFIER: Final[WhyUnseen] = "without_a_cloud_identifier"


def selects_type(target: Target, tool: IacTool, provider: str | None, resource_type: str | None) -> bool:
    """Whether ``target`` selects resources of ``resource_type`` written by ``tool``: one of its tool selectors names
    the tool and the type, and the cloud ``provider`` when it is given. An entry listed without a cloud identifier has
    no provider, so its provider is not compared."""
    return resource_type is not None and any(
        isinstance(selector, ToolSelector)
        and selector.tool == tool
        and (provider is None or selector.provider == provider)
        and resource_type in selector.resource_types
        for selector in target.resources or []
    )


@dataclass(frozen=True)
class UnreadEntry:
    """An entry of the unit's applied identities document the stage's checks could not see, and why: ``provider`` is the
    cloud provider of its identifier, None for an entry without one."""

    tool: IacTool
    provider: str | None
    address: str
    resource_type: str | None
    why: WhyUnseen


@dataclass(frozen=True)
class UnreadResources:
    """What a reading left unread of a unit's applied identities document: the resources it did not name, the ones it
    could not be compared with, each split by whether an assertion of the stage selects the resource's type, and the
    entries of a selected type listed without a cloud identifier or withheld by the server."""

    not_named: int
    not_named_selected: int
    read_before: int
    read_before_selected: int
    without_a_cloud_identifier_selected: int
    withheld_selected: int

    def listed_kinds(self) -> tuple[tuple[str, int], ...]:
        """Each count gap kind with the count the stage lists under it."""
        return (
            (NOT_IN_THE_READING, self.not_named),
            (NOT_IN_THE_READING_OF_A_SELECTED_TYPE, self.not_named_selected),
            (READ_BEFORE_THE_APPLIED_IDENTITIES, self.read_before),
            (READ_BEFORE_THE_APPLIED_IDENTITIES_OF_A_SELECTED_TYPE, self.read_before_selected),
            (WITHOUT_A_CLOUD_IDENTIFIER_OF_A_SELECTED_TYPE, self.without_a_cloud_identifier_selected),
            (WITHHELD_BY_THE_SERVER_OF_A_SELECTED_TYPE, self.withheld_selected),
        )


NOTHING_UNREAD = UnreadResources(
    not_named=0,
    not_named_selected=0,
    read_before=0,
    read_before_selected=0,
    without_a_cloud_identifier_selected=0,
    withheld_selected=0,
)


def _unread(tool: IacTool, provider: str | None, address: str, why: WhyUnseen) -> UnreadEntry:
    """The entry of ``address``, its resource type read once."""
    return UnreadEntry(tool, provider, address, RESOURCE_TYPE_OF_ADDRESS[tool](address), why)


def unread_entries(
    unit_document: AppliedDocument, index: AppliedIndex, named: set[tuple[str, str, str]], read_at: str | None
) -> list[UnreadEntry]:
    """The entries of a unit's applied identities document the stage's checks could not see.

    An entry the server withheld is one the document lists in its withheld addresses. Of the others, a resource the
    reading did not name is one the document binds, that resolves to the document's unit at that address (so not one a
    later document deleted, or one another unit's later document binds), and whose cloud identity is not among
    ``named``, the identities of every resource the reading named. A reading made before the document was recorded
    could not have named what the document later bound, so it compares none of them: they are read before the document
    was recorded. An empty reading (``read_at`` None) names nothing, so every such resource is not named, resolved at
    the latest time a served document was recorded. An entry listed without a cloud identifier that the server did not
    withhold is listed as such."""
    unit = unit_document.entry.unit
    withheld = index.withheld[unit]
    tool = unit_document.identities.sources.state.tool
    found = [
        _unread(tool, None, entry.address, WITHOUT_A_CLOUD_IDENTIFIER)
        for entry in unit_document.identities.unresolved
        if entry.address not in withheld
    ]
    resolved_at = (
        read_at if read_at is not None else max((entry.bound_at for entry in index.entries), key=parse_timestamp)
    )
    before = read_at is not None and nanoseconds_between(read_at, unit_document.entry.bound_at) > 0
    for entry in unit_document.identities.resolved:
        where = (entry.iac.tool, entry.cloud.provider, entry.iac.address)
        if entry.iac.address in withheld:
            found.append(_unread(*where, WITHHELD))
        elif before:
            found.append(_unread(*where, READ_BEFORE))
        else:
            matched = resolve_in_index(read_identity_of(entry), index, resolved_at)
            if (
                isinstance(matched, MatchedByIdentifier)
                and (matched.unit, matched.address) == (unit, entry.iac.address)
                and cloud_key(entry) not in named
            ):
                found.append(_unread(*where, NOT_NAMED))
    return found


def selected_by(entry: UnreadEntry, targets: Sequence[Target]) -> bool:
    """Whether a target of ``targets`` selects the resource ``entry`` names (``selects_type``)."""
    return any(selects_type(target, entry.tool, entry.provider, entry.resource_type) for target in targets)


def unread_resources(
    unit_document: AppliedDocument,
    index: AppliedIndex,
    named: set[tuple[str, str, str]],
    read_at: str | None,
    targets: Sequence[Target],
) -> UnreadResources:
    """What the reading left unread of a unit's applied identities document (``UnreadResources``): the entries
    ``unread_entries`` gives, each split by whether a target of ``targets`` selects the resource's type. Only the
    resources of a selected type are counted for an entry listed without a cloud identifier and for one the server
    withheld."""
    counts: Mapping[WhyUnseen, list[int]] = {
        WITHHELD: [0, 0],
        NOT_NAMED: [0, 0],
        READ_BEFORE: [0, 0],
        WITHOUT_A_CLOUD_IDENTIFIER: [0, 0],
    }
    selected: dict[tuple[IacTool, str | None, str | None], bool] = {}
    for entry in unread_entries(unit_document, index, named, read_at):
        # Each distinct type is compared with the targets once.
        kind = (entry.tool, entry.provider, entry.resource_type)
        if kind not in selected:
            selected[kind] = selected_by(entry, targets)
        counts[entry.why][selected[kind]] += 1
    return UnreadResources(
        not_named=counts[NOT_NAMED][0],
        not_named_selected=counts[NOT_NAMED][1],
        read_before=counts[READ_BEFORE][0],
        read_before_selected=counts[READ_BEFORE][1],
        without_a_cloud_identifier_selected=counts[WITHOUT_A_CLOUD_IDENTIFIER][1],
        withheld_selected=counts[WITHHELD][1],
    )
