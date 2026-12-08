"""Comparing what a record of an image deploy says the server accepted for its image with its run statement
(``statement.deploy_acceptance_differences``): the build, the external image the environment accepted by its digest, and
an acceptance the run's settings refuse."""

from __future__ import annotations

from typing import Any

from iltero_schemas.display import DISPLAY_WORDS
from tests.statements import (
    IMAGE_DEPLOY,
    Edit,
    compare_with_statement,
    differences_of,
    sets_in_predicate,
    statement_parts,
)

EXTERNAL_IMAGE = "image/tracked_run_deploy_accepted_by_its_digest.json"
SCANNED = "image/tracked_run_deploy_accepted_by_its_digest_with_a_scan.json"
NOTE = "external_image_accepted_by_its_digest"
SCANNED_NOTE = "external_image_scanned"
SETTING: list[str | int] = ["settings", "exceptions_approved_by_the_run_starter"]


def _many(*edits: Edit) -> Edit:
    def edit(subjects: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        for each in edits:
            each(subjects, predicate)

    return edit


def _acceptance(field: str, value: Any) -> Edit:
    return sets_in_predicate(["units", 0, "accepted_external_image", field], value)


def test_a_record_naming_an_external_image_matches_the_statement_that_signs_it() -> None:
    found = compare_with_statement(lambda _s, _p: None, EXTERNAL_IMAGE)
    assert found.differences == [] and found.listed_as == "subject"


def test_a_record_naming_an_external_image_with_no_scan_has_a_note_that_no_scan_of_it_can_be_read() -> None:
    notes = compare_with_statement(lambda _s, _p: None, EXTERNAL_IMAGE).notes
    assert [(note.reason, note.problem) for note in notes] == [
        (
            NOTE,
            "The deployed image was accepted by its digest in place of an accepted build, and no scan of it can be "
            "read.",
        )
    ]


def test_a_record_naming_an_external_image_with_a_scan_has_the_note_of_what_a_scan_shows() -> None:
    notes = compare_with_statement(lambda _s, _p: None, SCANNED).notes
    assert [note.reason for note in notes] == [SCANNED_NOTE]
    for text in (notes[0].problem, DISPLAY_WORDS.notes.external_image_scanned.text):
        assert (
            "a scan shows what the scanners found in that digest on that day, not who built it or from what"
            in text.lower()
        )
        assert (
            "the most recent scan run of this digest that read every platform image without an undecided result" in text
        )
        assert "or the most recent one when none did" in text
        assert "Iltero scanned" not in text and "vouches" not in text


def test_a_record_naming_a_build_has_no_note_of_an_external_image() -> None:
    assert compare_with_statement(lambda _s, _p: None, IMAGE_DEPLOY).notes == []


def test_a_statement_naming_no_external_image_differs_from_a_deploy_naming_one() -> None:
    edit = sets_in_predicate(["units", 0, "accepted_external_image"], None)
    assert differences_of(edit, EXTERNAL_IMAGE) == ["another_external_image"]


def test_a_statement_naming_another_external_image_differs_from_the_deploy() -> None:
    assert differences_of(_acceptance("digest", "sha256:" + "8" * 64), EXTERNAL_IMAGE) == ["another_external_image"]
    assert differences_of(_acceptance("expires_at", "2027-09-29T09:00:00Z"), EXTERNAL_IMAGE) == [
        "another_external_image"
    ]


def test_a_statement_naming_an_external_image_differs_from_a_deploy_naming_a_build() -> None:
    acceptance = statement_parts(EXTERNAL_IMAGE)[1]["units"][0]["accepted_external_image"]
    edit = _many(
        sets_in_predicate(["units", 0, "accepted_build"], None),
        sets_in_predicate(["units", 0, "accepted_external_image"], acceptance),
    )
    assert differences_of(edit, IMAGE_DEPLOY) == ["another_build", "another_external_image"]


def test_a_statement_naming_a_build_differs_from_a_deploy_naming_an_external_image() -> None:
    build = statement_parts(IMAGE_DEPLOY)[1]["units"][0]["accepted_build"]
    edit = _many(
        sets_in_predicate(["units", 0, "accepted_build"], build),
        sets_in_predicate(["units", 0, "accepted_external_image"], None),
    )
    assert differences_of(edit, EXTERNAL_IMAGE) == ["another_build", "another_external_image"]


def test_settings_that_refuse_an_approval_by_the_run_starter_hold_with_an_acceptance_of_another_approver() -> None:
    assert differences_of(sets_in_predicate(SETTING, "refused"), EXTERNAL_IMAGE) == []


def test_a_record_has_the_note_only_when_the_statement_signs_the_same_acceptance() -> None:
    edit = _acceptance("digest", "sha256:" + "8" * 64)
    assert compare_with_statement(edit, EXTERNAL_IMAGE).notes == []
