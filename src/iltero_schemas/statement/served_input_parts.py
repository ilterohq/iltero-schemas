"""How the parts of a stage's evaluation inputs that only the server serves, and that no stage record keeps a copy of
(the earlier evaluations and the answer about the build's attestation), differ from the digests its run statement signs
for that stage, for ``differences.compare_record``.

Every evaluation input of the stage that carries one of them carries the one the server served, so each is compared
with the digest the statement signs. An input that holds the marker that the server could not supply a part, while the
statement signs one, differs from it. A part no kept input carries, because none is given or readable or because the
stage's evaluations carry none, is compared with nothing here, and an input that is not given or cannot be read is never
dropped without a word: the comparison says so, as a part not compared, when the statement signs one.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING

from iltero_schemas.models.common.context import AssuranceContext
from iltero_schemas.models.common.json_of import json_of
from iltero_schemas.models.common.kept_input_reader import read_kept_input
from iltero_schemas.models.common.unknown_markers import NotSuppliedByTheServer
from iltero_schemas.statement.payload import served_part_digest

if TYPE_CHECKING:
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.run_statement import StageStatement

__all__ = ["INPUT_SERVED_PARTS", "ServedInputParts", "served_input_part_digests"]

# The parts of a stage's served reply that its evaluation inputs carry and no stage record keeps, by their names in
# ``ServedPartDigests``, which are also the names of the input's parts.
INPUT_SERVED_PARTS = ("evaluations", "attestation_outcome")


@dataclass(frozen=True)
class ServedInputParts:
    """What the evaluation inputs of one stage say about each of ``INPUT_SERVED_PARTS``: each distinct digest of a value
    they carry (``digests``), whether any input holds the marker that the server could not supply it (``marked``), and
    whether an input the stage's evaluations name is not given or cannot be read (``unread``), so the others may not
    show everything."""

    digests: dict[str, set[str]]
    marked: dict[str, bool]
    unread: bool


def served_input_part_digests(car: CAR, signed: StageStatement, inputs: Mapping[str, bytes]) -> ServedInputParts:
    """What the evaluation inputs of the stage ``signed`` is about say of each of ``INPUT_SERVED_PARTS``. ``inputs`` are
    the record's kept evaluation inputs, by the digest each evaluation names its input by."""
    named = {
        event.provenance.input_digest
        for event in car.events_if_listed
        if event.evaluation.stage.value == signed.stage
        and event.provenance.input_digest is not None
        and event.provenance.scanner_checks is None
    }
    digests: dict[str, set[str]] = {part: set() for part in INPUT_SERVED_PARTS}
    marked = dict.fromkeys(INPUT_SERVED_PARTS, False)
    unread = False
    for digest in sorted(named):
        context = read_kept_input(inputs.get(digest), digest)
        if not isinstance(context, AssuranceContext):
            unread = True
            continue
        for part in INPUT_SERVED_PARTS:
            value = getattr(context, part)
            if isinstance(value, NotSuppliedByTheServer):
                marked[part] = True
            elif value is not None:
                digests[part].add(served_part_digest(json_of(value)))
    return ServedInputParts(digests, marked, unread)
