"""Comparing the image a record of an external image scan names with the image its run statement's settings name
(``statement.scan_target_differences``): a statement never holds for a scan of a substituted image."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from tests.statements import IMAGE_DEPLOY, compare_with_statement, differences_of, sets_in_predicate

SCAN = "image/tracked_run_external_scan.json"
IMAGE: list[str | int] = ["settings", "scanned_image"]
SUBSTITUTE = "sha256:" + "9" * 64


def test_a_scan_of_the_image_the_settings_name_matches_the_statement_that_signs_it() -> None:
    found = compare_with_statement(lambda _s, _p: None, SCAN)
    assert found.differences == [] and found.listed_as == "subject"


def test_a_scan_of_another_digest_than_the_settings_name_differs() -> None:
    assert differences_of(sets_in_predicate([*IMAGE, "digest"], SUBSTITUTE), SCAN) == ["another_scanned_image"]


def test_a_scan_of_another_repository_than_the_settings_name_differs() -> None:
    assert differences_of(sets_in_predicate([*IMAGE, "repository"], "ghcr.io/acme/other"), SCAN) == [
        "another_scanned_image"
    ]


def test_a_statement_of_a_scan_whose_settings_name_no_scanned_image_is_refused() -> None:
    with pytest.raises(ValidationError, match="name the image the run was opened to scan"):
        differences_of(sets_in_predicate(IMAGE, None), SCAN)


def test_a_statement_of_a_deploy_whose_settings_name_a_scanned_image_is_refused() -> None:
    other = {"repository": "ghcr.io/acme/other", "digest": SUBSTITUTE}
    with pytest.raises(ValidationError, match="name no scanned image: the run scans no image"):
        differences_of(sets_in_predicate(IMAGE, other), IMAGE_DEPLOY)


def test_a_record_that_is_not_a_scan_never_differs_by_its_scanned_image() -> None:
    assert "another_scanned_image" not in differences_of(lambda _s, _p: None, IMAGE_DEPLOY)
