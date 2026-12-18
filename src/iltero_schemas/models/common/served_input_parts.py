"""Whether the parts of an evaluation input that only the server holds are the ones the server served the stage.

An evaluation input carries parts only the server holds (``profiles.stage.SERVER_HELD_PARTS``): earlier
evaluations, approvals, the commit review, the verified source, the attestation outcome and the apply job's details.
A pipeline builds the input, so it could write another value for one of them than the server gave it.
``served_input_part_problems`` compares each part the input carries with the part the server served the stage, by
canonical JSON (RFC 8785), or with the marker for a part the server could not supply where it served none. In a run
the tool opened no server served anything, so nothing is compared.
"""

from __future__ import annotations

from collections.abc import Mapping

from iltero_schemas.canonical.common.encoding import canonical_bytes
from iltero_schemas.models.common.context import AssuranceContext
from iltero_schemas.models.common.unknown_markers import NotSuppliedByTheServer
from iltero_schemas.profiles.stage import SERVER_HELD_PARTS

__all__ = ["served_input_part_problems"]


def served_input_part_problems(context: AssuranceContext, served: Mapping[str, object] | None) -> list[str]:
    """For each part of ``SERVER_HELD_PARTS`` that ``context`` carries and that is not the part ``served`` holds, a
    sentence, in the order of the part names. ``served`` gives the JSON value of each part the server served the stage,
    by the part's name (a part it served none of is left out), or is None for a run the tool opened."""
    if served is None:
        return []
    problems = []
    document = context.model_dump(mode="json", by_alias=True)
    for part in sorted(SERVER_HELD_PARTS):
        carried = getattr(context, part, None)
        if carried is None:
            continue
        if part in served:
            holds = canonical_bytes(document[part]) == canonical_bytes(served[part])
        else:
            holds = isinstance(carried, NotSuppliedByTheServer)
        if not holds:
            problems.append(f"names an evaluation input whose {part} is not the one the server served the stage")
    return problems
