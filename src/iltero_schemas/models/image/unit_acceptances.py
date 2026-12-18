"""What the server accepted for a unit of a run, beyond its stages: the image build an image deploy was accepted
against, or the external image the environment accepted by its digest when Iltero recorded no build of it.

``UnitAcceptances`` holds the two fields a unit of a run statement (``run_statement.UnitStatement``) carries for them;
``check_unit_acceptances`` holds the rules a statement's units follow together.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING

from pydantic import model_validator

from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.change_type import ActivityName
from iltero_schemas.models.common.run_settings_checks import check_accepted_external_images
from iltero_schemas.models.image.deploy import AcceptedBuild
from iltero_schemas.models.image.external_images import AcceptedExternalImage

if TYPE_CHECKING:
    from iltero_schemas.models.common.run_statement import RunSettings

__all__ = ["UnitAcceptances", "check_unit_acceptances"]


class UnitAcceptances(StrictModel):
    """The build the server accepted for an image deploy's unit, or the external image the environment accepted by its
    digest, which a record of the deploy names too. Each is null when the server accepted none for the unit, and for
    every other activity; a unit never names both."""

    accepted_build: AcceptedBuild | None
    """The build the server accepted for an image deploy's unit; null when none was accepted and for every other
    activity."""
    accepted_external_image: AcceptedExternalImage | None
    """The external image the environment accepted by its digest, when Iltero recorded no build of it; null when none
    was accepted for the unit, and for every activity other than an image deploy."""

    @model_validator(mode="after")
    def _never_both(self) -> UnitAcceptances:
        if self.accepted_build is not None and self.accepted_external_image is not None:
            raise ValueError("a unit names an accepted build or an accepted external image, never both")
        return self


def check_unit_acceptances(
    activity: ActivityName, opened_at: str, settings: RunSettings, units: Sequence[UnitAcceptances]
) -> None:
    """Raise ``ValueError`` unless the acceptances of ``units`` are those of a run of ``activity`` opened at
    ``opened_at``: a build only in an image deploy, and the external images as
    ``run_settings_checks.check_accepted_external_images`` says."""
    if activity != "image_deploy" and any(unit.accepted_build is not None for unit in units):
        raise ValueError("a unit names an accepted build only when the run is an image deploy")
    check_accepted_external_images(activity, opened_at, settings, [unit.accepted_external_image for unit in units])
