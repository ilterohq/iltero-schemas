"""The run statement vector cases of a deploy whose acceptance of an external image names the scan run of its digest
(``AcceptedExternalImage.scan``), for ``run_statement_vector_cases.py``: the statements the model refuses, and what
comparing a record with each statement gives, including a statement that names another scan run than the record's or
other databases than the scan's."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from run_statement_vector_acceptance_cases import OTHER_DIGEST, opened_at
from run_statement_vector_builders import Case, differs, refused, sets

from iltero_schemas.models.image.external_images import scan_run_ids_digest
from iltero_schemas.vectors.vector_run_statements import days_after

SCANNED = "image/tracked_run_deploy_accepted_by_its_digest_with_a_scan.json"
ACCEPTED = "/units/0/accepted_external_image"
SCAN = f"{ACCEPTED}/scan"
RECORD_SCAN = "/change/accepted_external_image/scan"
# The note a comparison makes of a record whose acceptance names a scan run.
NOTE = "external_image_scanned"
FIRST_SCAN = "/vulnerability_scans/0/scans/0"


def cited_scan_cases(signed: Callable[..., dict[str, Any]]) -> tuple[list[Case], list[Case]]:
    """The invalid and the valid cases for a deploy that cites a scan; ``signed`` signs an edit of a record's
    statement."""
    base = {"record": SCANNED}
    opened = opened_at(SCANNED)

    def not_a_statement(name: str, edit: dict[str, Any], rule: str, case: dict[str, Any] = base) -> Case:
        return (
            name,
            case,
            signed(sets(edit), case, checked=False),
            "development",
            refused("payload_not_a_run_statement", rule),
        )

    def read(name: str, case: dict[str, Any], edit: dict[str, Any], *reasons: str) -> Case:
        # The note is of a record whose acceptance the statement signs as it is.
        return name, case, signed(sets(edit), case), "development", differs(*reasons, notes=() if reasons else (NOTE,))

    invalid: list[Case] = [
        not_a_statement(
            "statement_naming_a_scan_run_scanned_after_the_run_opened",
            {f"{SCAN}/scanned_at": days_after(opened, 1)},
            "a unit's accepted external image names a scan run scanned no later than the run opened",
        ),
        not_a_statement(
            "statement_naming_a_scan_run_of_another_digest",
            {f"{SCAN}/digest": OTHER_DIGEST},
            "the scan run an accepted external image names is of its repository and digest",
        ),
        not_a_statement(
            "statement_naming_a_scan_run_when_the_organization_ran_none",
            {f"{ACCEPTED}/scan_runs": {"count": 0, "run_ids_digest": scan_run_ids_digest([])}},
            "an accepted external image names a scan run only when the organization ran one",
        ),
        not_a_statement(
            "statement_naming_a_scan_run_that_names_other_platform_images_than_the_acceptance",
            {
                f"{ACCEPTED}/platform_digests": [OTHER_DIGEST, "sha256:" + "9" * 64],
                f"{ACCEPTED}/platforms": [
                    {"digest": OTHER_DIGEST, "platform": "linux/amd64"},
                    {"digest": "sha256:" + "9" * 64, "platform": "linux/arm64"},
                ],
            },
            "vulnerability_scans names each platform image once, sorted by digest: those platform_digests lists, or "
            "the image itself for an image pushed as a single manifest",
        ),
        read(
            "statement_naming_another_scan_run_than_the_records",
            base,
            {f"{SCAN}/run_id": "0b6f3c2e-8d4a-4e1f-9a7b-2c5d8e1f4a3b"},
            "another_external_image",
        ),
        read(
            "statement_naming_no_scan_run_for_a_deploy_citing_one",
            base,
            {SCAN: None},
            "vulnerability_database_differs",
            "vulnerability_database_differs",
            "scanner_pin_differs",
            "another_external_image",
        ),
        read(
            "statement_naming_a_database_other_than_the_scans",
            base,
            {f"{SCAN}{FIRST_SCAN}/databases/0/digest": "sha256:" + "5" * 64},
            "vulnerability_database_differs",
            "another_external_image",
        ),
        read(
            "statement_naming_another_scanner_pin_than_the_scans",
            base,
            {f"{SCAN}/scanner_pin_digest": OTHER_DIGEST},
            "scanner_pin_differs",
            "another_external_image",
        ),
    ]
    valid: list[Case] = [
        read("statement_of_a_deploy_of_an_external_image_citing_a_scan", base, {}),
        read(
            "statement_naming_a_scan_run_scanned_when_the_run_opened",
            {"record": SCANNED, "record_set": {f"{RECORD_SCAN}/scanned_at": opened}},
            {f"{SCAN}/scanned_at": opened},
        ),
        (
            "statement_naming_scan_runs_of_the_image_and_citing_none_of_them",
            {"record": SCANNED, "record_set": {RECORD_SCAN: None}},
            signed(sets({SCAN: None}), {"record": SCANNED, "record_set": {RECORD_SCAN: None}}),
            "development",
            differs(notes=("external_image_accepted_by_its_digest",)),
        ),
    ]
    return invalid, valid
