"""How what a record of an image deploy says the server accepted for its image differs from what the run statement
signs, for ``differences.compare_record``.

The server accepts one thing for the deployed image: a build Iltero recorded, or, for an image whose build Iltero did
not record, the environment's acceptance of it by its digest (``AcceptedExternalImage``). The statement signs what it
accepted in the unit. A record that names another build, or another external image, than the statement's differs.

The run's settings hold an acceptance of an external image to the setting for an exception approved by the run's
starter (``RunSettings.exceptions_approved_by_the_run_starter``): the model refuses a statement that signs such an
acceptance under ``refused``, so the comparison has nothing to list for it.

A record that names an external image the statement signs too also has a note: the image was accepted in place of an
accepted build, and either no scan of it can be read (``EXTERNAL_IMAGE_ACCEPTED_BY_ITS_DIGEST``) or its vulnerability
checks read the scan run the server named (``EXTERNAL_IMAGE_SCANNED``). The sentence of
the second says what a scan shows and never that Iltero scanned the image or vouches for its report. (A statement that
signs such an acceptance with the settings refusing it is refused by the model; the comparison still lists it, for a
statement read without that rule.)
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from iltero_schemas.change_types.image.deploy import ImageDeploy
from iltero_schemas.statement.reasons import (
    ANOTHER_BUILD,
    ANOTHER_EXTERNAL_IMAGE,
    EXTERNAL_IMAGE_ACCEPTED_BY_ITS_DIGEST,
    EXTERNAL_IMAGE_SCANNED,
)

if TYPE_CHECKING:
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.run_statement import UnitStatement

__all__ = ["Finding", "NOT_SCANNED_NOTE", "SCANNED_NOTE", "deploy_acceptance_differences", "external_image_notes"]

# A difference or a note: its code and its sentence.
Finding = tuple[str, str]
NOT_SCANNED_NOTE = (
    "The deployed image was accepted by its digest in place of an accepted build, and no scan of it can be read."
)
SCANNED_NOTE = (
    "The deployed image was accepted by its digest in place of an accepted build. Its vulnerability checks read the "
    "most recent scan run of this digest that read every platform image without an undecided result, or the most "
    "recent one when none did, run by the organization's pipeline with the Iltero CLI. "
    "A scan shows what the scanners found in that digest on that day, not who built it or from what."
)


def deploy_acceptance_differences(car: CAR, unit: UnitStatement) -> list[Finding]:
    """The differences, in this order, of the build the record names from the unit's, and of the external image the
    record names from the unit's. Nothing for a record that is not of an image deploy."""
    deploy = car.change
    if not isinstance(deploy, ImageDeploy):
        return []
    found: list[Finding] = []
    if deploy.build != unit.accepted_build:
        found.append((ANOTHER_BUILD, "the record's build is not the one the server accepted"))
    if deploy.accepted_external_image != unit.accepted_external_image:
        found.append(
            (ANOTHER_EXTERNAL_IMAGE, "the record's accepted external image is not the one the server accepted")
        )
    return found


def external_image_notes(car: CAR, unit: UnitStatement | None) -> list[Finding]:
    """The note of a record of an image deploy whose accepted external image is the one the unit of the run statement
    signs: that no scan of it can be read, or what its scan shows."""
    accepted = car.change.accepted_external_image if isinstance(car.change, ImageDeploy) else None
    if accepted is None or unit is None or accepted != unit.accepted_external_image:
        return []
    if accepted.scan is None:
        return [(EXTERNAL_IMAGE_ACCEPTED_BY_ITS_DIGEST, NOT_SCANNED_NOTE)]
    return [(EXTERNAL_IMAGE_SCANNED, SCANNED_NOTE)]
