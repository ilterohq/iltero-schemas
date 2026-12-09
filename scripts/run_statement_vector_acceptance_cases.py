"""The run statement vector cases of an external image, an image whose build Iltero did not record that the environment
accepted by its digest (``AcceptedExternalImage``), for ``run_statement_vector_cases.py``: the statements the model
refuses, and what comparing a record with each statement gives."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from run_statement_vector_builders import DEPLOYED, IMAGE, Case, Edit, differs, refused, sets

from iltero_schemas.models.common.fields import parse_timestamp
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.vector_run_statements import days_after

EXTERNAL_IMAGE = "image/tracked_run_deploy_accepted_by_its_digest.json"
UNIT = "/units/0"
ACCEPTED = f"{UNIT}/accepted_external_image"
SETTING = "/settings/exceptions_approved_by_the_run_starter"
APPROVER = "approver_and_run_starter"
# The note a comparison makes of a record that names an external image.
NOTE = "external_image_accepted_by_its_digest"
OTHER_DIGEST = "sha256:" + "8" * 64


RECORD_ACCEPTED = "/change/accepted_external_image"


def opened_at(name: str) -> str:
    """When the vector statement of the record ``name`` says its run opened: the earliest time its stages name."""
    record = _record(name)
    stages = record["stages"].values()
    times: list[str] = [*(s["observed_at"] for s in stages), *(s["reference_time"]["value"] for s in stages)]
    return min(times, key=parse_timestamp)


def _record(name: str) -> dict[str, Any]:
    record: dict[str, Any] = json.loads((VECTORS / "records" / name).read_text(encoding="utf-8"))
    return record


def external_image_cases(signed: Callable[..., dict[str, Any]]) -> tuple[list[Case], list[Case]]:
    """The invalid and the valid cases for an image deploy; ``signed`` signs an edit of a record's statement."""
    base = {"record": EXTERNAL_IMAGE}
    acceptance = _record(EXTERNAL_IMAGE)["change"]["accepted_external_image"]
    build = _record(IMAGE)["change"]["build"]

    def approver(finding: str) -> dict[str, Any]:
        """The record, with an acceptance whose approver is the run's starter or not found to be."""
        return {"record": EXTERNAL_IMAGE, "record_set": {f"/change/accepted_external_image/{APPROVER}": finding}}

    def not_a_statement(name: str, edit: dict[str, Any], rule: str, record: dict[str, Any] = base) -> Case:
        return (
            name,
            record,
            signed(sets(edit), record, checked=False),
            "development",
            refused("payload_not_a_run_statement", rule),
        )

    def read(
        name: str, record: dict[str, Any], edit: dict[str, Any] | Edit, *reasons: str, notes: bool = False
    ) -> Case:
        return (
            name,
            record,
            signed(sets(edit) if isinstance(edit, dict) else edit, record),
            "development",
            differs(*reasons, notes=(NOTE,) if notes else ()),
        )

    refusal = (
        "the settings of a run statement refuse an approval by the run's starter, so a unit's accepted external image "
        "is approved by neither the run's starter nor someone the server could not tell from them"
    )
    opened = opened_at(EXTERNAL_IMAGE)

    def holding(approved_at: str, expires_at: str) -> dict[str, Any]:
        """The record, and the edit of its statement, for an acceptance held between two times."""
        return {
            "record": EXTERNAL_IMAGE,
            "record_set": {f"{RECORD_ACCEPTED}/approved_at": approved_at, f"{RECORD_ACCEPTED}/expires_at": expires_at},
        }

    in_force = "a unit's accepted external image was approved no later than the run opened, and expires after it"
    invalid: list[Case] = [
        not_a_statement(
            "statement_of_an_iac_change_naming_an_accepted_external_image",
            {ACCEPTED: acceptance},
            "a unit names an accepted external image only when the run is an image deploy",
            {"record": DEPLOYED},
        ),
        not_a_statement(
            "statement_naming_an_accepted_build_and_an_accepted_external_image",
            {f"{UNIT}/accepted_build": build},
            "a unit names an accepted build or an accepted external image, never both",
        ),
        not_a_statement(
            "statement_naming_an_accepted_external_image_approved_after_the_run_opened",
            {f"{ACCEPTED}/approved_at": "2026-12-01T09:00:00Z", f"{ACCEPTED}/expires_at": "2027-06-01T09:00:00Z"},
            in_force,
        ),
        not_a_statement(
            "statement_naming_an_accepted_external_image_that_expired_before_the_run_opened",
            {f"{ACCEPTED}/approved_at": "2026-01-01T09:00:00Z", f"{ACCEPTED}/expires_at": "2026-02-01T09:00:00Z"},
            in_force,
        ),
        not_a_statement(
            "statement_naming_an_accepted_external_image_that_lasts_more_than_365_days",
            {f"{ACCEPTED}/expires_at": "2027-10-02T09:00:00Z"},
            "an accepted external image holds at most 365 days from its approval",
        ),
        not_a_statement(
            "statement_naming_an_accepted_external_image_that_expires_before_its_approval",
            {f"{ACCEPTED}/expires_at": "2026-09-30T09:00:00Z"},
            "an accepted external image expires after it is approved",
        ),
        not_a_statement(
            "statement_naming_an_accepted_external_image_that_expires_when_it_is_approved",
            {f"{ACCEPTED}/expires_at": acceptance["approved_at"]},
            "an accepted external image expires after it is approved",
        ),
        not_a_statement(
            "statement_naming_an_accepted_external_image_that_expires_when_the_run_opened",
            {f"{ACCEPTED}/expires_at": opened},
            in_force,
        ),
        not_a_statement(
            "statement_naming_an_accepted_external_image_approved_by_who_asked_for_it",
            {f"{ACCEPTED}/approved_by": acceptance["requested_by"]},
            "an external image is accepted by an Iltero user other than the one who asked for it",
        ),
        not_a_statement(
            "statement_refusing_an_approval_by_the_run_starter_beside_an_acceptance_the_run_starter_approved",
            {SETTING: "refused", f"{ACCEPTED}/{APPROVER}": "same_user"},
            refusal,
            approver("same_user"),
        ),
        not_a_statement(
            "statement_refusing_an_approval_by_the_run_starter_beside_an_acceptance_whose_approver_is_not_linked",
            {SETTING: "refused", f"{ACCEPTED}/{APPROVER}": "could_not_tell"},
            refusal,
            approver("could_not_tell"),
        ),
        read(
            "statement_naming_no_accepted_external_image_for_a_deploy_naming_one",
            base,
            {ACCEPTED: None},
            "another_external_image",
        ),
        read(
            "statement_naming_another_external_image",
            base,
            {f"{ACCEPTED}/digest": OTHER_DIGEST},
            "another_external_image",
        ),
        read(
            "statement_naming_an_accepted_build_for_a_deploy_naming_an_external_image",
            base,
            {ACCEPTED: None, f"{UNIT}/accepted_build": build},
            "another_build",
            "another_external_image",
        ),
        read(
            "statement_naming_an_accepted_external_image_for_a_deploy_naming_a_build",
            {"record": IMAGE},
            {f"{UNIT}/accepted_build": None, ACCEPTED: acceptance},
            "another_build",
            "another_external_image",
        ),
    ]
    valid: list[Case] = [
        read("statement_of_a_deploy_of_an_external_image", base, {}, notes=True),
        read(
            "statement_naming_an_accepted_external_image_approved_when_the_run_opened",
            holding(opened, days_after(opened, 365)),
            {f"{ACCEPTED}/approved_at": opened, f"{ACCEPTED}/expires_at": days_after(opened, 365)},
            notes=True,
        ),
        read(
            "statement_naming_an_accepted_external_image_held_for_exactly_365_days",
            holding(acceptance["approved_at"], "2027-10-01T09:00:00Z"),
            {f"{ACCEPTED}/expires_at": "2027-10-01T09:00:00Z"},
            notes=True,
        ),
        read(
            "statement_refusing_run_starter_approvals_beside_an_acceptance_approved_by_someone_else",
            base,
            {SETTING: "refused"},
            notes=True,
        ),
        read(
            "statement_recording_an_acceptance_approved_by_the_run_starter",
            approver("same_user"),
            {SETTING: "recorded", f"{ACCEPTED}/{APPROVER}": "same_user"},
            notes=True,
        ),
        read(
            "statement_recording_an_acceptance_whose_approver_is_not_linked_to_the_run_starter",
            approver("could_not_tell"),
            {SETTING: "recorded", f"{ACCEPTED}/{APPROVER}": "could_not_tell"},
            notes=True,
        ),
    ]
    return invalid, valid
