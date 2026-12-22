"""The rules an image build, an external image scan and an image deploy share about their stages: an image stage always
has its one subject, the image or the deployment, so no evaluation of it says no subject was in scope; and in a run the
server opened, a stage its activity binds a signed server time to takes its reference time from the server."""

from __future__ import annotations

from typing import TYPE_CHECKING

from iltero_schemas.models.common.event_reasons import NO_SUBJECT_IN_SCOPE_REASON

if TYPE_CHECKING:
    from collections.abc import Iterable

    from iltero_schemas.models.common.assertion import Stage
    from iltero_schemas.models.common.car import CAR

__all__ = ["check_image_stage"]


def _check_has_its_subject(car: CAR) -> None:
    """Raise ``ValueError`` when an evaluation of ``car``, a record of an image activity, says no subject was in scope:
    an image stage always has one, so such an evaluation would hide a check that was never run."""
    if any(event.evaluation.status_reason == NO_SUBJECT_IN_SCOPE_REASON for event in car.listed_events):
        raise ValueError("an image stage has its one subject, so none of its evaluations says no subject was in scope")


def _check_takes_the_server_time(car: CAR, bound_stages: Iterable[Stage]) -> None:
    """Raise ``ValueError`` when ``car``, a record of an image activity of a run the server opened, has a stage its
    activity binds a signed server time to (``bound_stages``) that takes its reference time from the runner's clock."""
    if car.run.opened_by != "server":
        return
    runner_timed = [
        stage for stage in bound_stages if stage in car.stages and car.stages[stage].reference_time.source != "server"
    ]
    if runner_timed:
        raise ValueError(
            f"the {runner_timed[0].value} stage of an {car.change.activity} record takes its reference time from "
            "the server: its activity binds a signed server time to it"
        )


def check_image_stage(car: CAR, bound_stages: Iterable[Stage]) -> None:
    """Raise ``ValueError`` when ``car``, a record of an image activity, has an evaluation that says no subject was in
    scope, or a stage of a run the server opened that its activity binds a signed server time to (``bound_stages``)
    and that takes its reference time from the runner's clock."""
    _check_has_its_subject(car)
    _check_takes_the_server_time(car, bound_stages)
