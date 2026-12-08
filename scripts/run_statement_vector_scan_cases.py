"""The run statement vector cases of a scan of an external image, an image another party built, for
``run_statement_vector_cases.py``: the statements the model refuses, and what comparing a record with each statement
gives, including the scan of another image than the one the run was opened for."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from run_statement_vector_builders import Case, differs, refused, sets

SCAN = "image/tracked_run_external_scan.json"
BUILD = "image/tracked_run_build.json"
SCANNED_IMAGE = "/settings/scanned_image"
OTHER_DIGEST = "sha256:" + "9" * 64


def scan_cases(signed: Callable[..., dict[str, Any]]) -> tuple[list[Case], list[Case]]:
    """The invalid and the valid cases for an image scan; ``signed`` signs an edit of a record's statement."""
    scan, build = {"record": SCAN}, {"record": BUILD}
    other_image = {"repository": "127.0.0.1:5000/acme/another-image", "digest": OTHER_DIGEST}

    def not_a_statement(name: str, edit: dict[str, Any], rule: str, record: dict[str, Any] = scan) -> Case:
        return (
            name,
            record,
            signed(sets(edit), record, checked=False),
            "development",
            refused("payload_not_a_run_statement", rule),
        )

    invalid: list[Case] = [
        not_a_statement(
            "statement_of_a_scan_naming_no_scanned_image",
            {SCANNED_IMAGE: None},
            "the settings of a run statement of an external_image_scan run name the image the run was opened to scan",
        ),
        not_a_statement(
            "statement_of_a_build_naming_a_scanned_image",
            {SCANNED_IMAGE: other_image},
            "the settings of a run statement of an image_build run name no scanned image: the run scans no image",
            build,
        ),
        not_a_statement(
            "statement_of_a_scan_naming_an_environment",
            {"/run/environment": "production", "/run/production": True},
            "a run names an environment exactly when its activity changes or reads one",
        ),
        (
            "statement_of_a_scan_of_another_image_than_the_record_names",
            scan,
            signed(sets({SCANNED_IMAGE: other_image}), scan),
            "development",
            differs("another_scanned_image"),
        ),
    ]
    valid: list[Case] = [
        ("statement_of_a_scan_of_an_external_image", scan, signed(sets({}), scan), "development", differs()),
    ]
    return invalid, valid
