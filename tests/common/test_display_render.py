"""``render`` fills a sentence's placeholders and refuses a value it cannot show, and the display words vectors are
reproduced: values in, exact text out."""

from __future__ import annotations

import json
from typing import Any

import pytest

from iltero_schemas.display import DISPLAY_WORDS, Text, render, render_with_code_values
from iltero_schemas.vectors.vector_display_words import rendered_case
from tests.conftest import VECTORS

ENTRY = Text.model_validate({"text": "Approved by {approver}, until {until}.", "placeholders": ["approver", "until"]})
CASES: list[dict[str, Any]] = json.loads((VECTORS / "display_words" / "cases.json").read_text(encoding="utf-8"))[
    "cases"
]
INPUTS: list[dict[str, Any]] = json.loads((VECTORS / "display_words" / "inputs.json").read_text(encoding="utf-8"))[
    "cases"
]


def test_render_fills_every_placeholder() -> None:
    assert render(ENTRY, {"approver": "A. Lee", "until": "2027-01-31"}) == "Approved by A. Lee, until 2027-01-31."


def test_render_fills_a_sentence_without_placeholders_as_it_is() -> None:
    entry = Text.model_validate({"text": "Nothing to fill.", "placeholders": []})
    assert render(entry, {}) == "Nothing to fill."


def test_render_shows_a_value_as_it_is_and_never_fills_it_again() -> None:
    assert render(ENTRY, {"approver": "{until}", "until": "{approver}"}) == "Approved by {until}, until {approver}."


@pytest.mark.parametrize(
    ("values", "message"),
    [
        ({"approver": "A. Lee", "until": "2027", "reviewer": "B"}, "the sentence has no placeholder named reviewer"),
        ({"approver": "A. Lee"}, "the sentence needs a value for its placeholder until"),
        ({"approver": "A. Lee", "until": ""}, "the value for until is empty"),
        ({"approver": "A. Lee", "until": 2027}, "the value for until is not text"),
        ({"approver": "A. Lee\nMet", "until": "2027"}, "the value for approver holds a control character"),
        ({"approver": "A.‮Lee", "until": "2027"}, "the value for approver holds a control character"),
    ],
    ids=[
        "an_unknown_placeholder",
        "a_missing_placeholder",
        "an_empty_value",
        "a_value_that_is_not_text",
        "a_new_line",
        "a_direction_override",
    ],
)
def test_render_refuses_values_that_do_not_fit_the_sentence(values: dict[str, Any], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        render(ENTRY, values)


def test_an_unknown_placeholder_is_named_before_a_missing_one() -> None:
    with pytest.raises(ValueError, match="no placeholder named reviewer"):
        render(ENTRY, {"reviewer": "B"})


def test_the_vectors_are_the_inputs_with_what_render_gives_each() -> None:
    assert [{key: value for key, value in case.items() if key not in {"text", "refused"}} for case in CASES] == INPUTS


@pytest.mark.parametrize("case", CASES, ids=lambda case: case["name"])
def test_each_display_words_vector_is_reproduced(case: dict[str, Any]) -> None:
    inputs = {key: value for key, value in case.items() if key not in {"text", "refused"}}
    assert rendered_case(inputs) == case
    assert ("text" in case) != ("refused" in case)


def test_the_vectors_cover_every_note_and_both_signers() -> None:
    entries = {case.get("entry") for case in CASES}
    for note in (
        "served_exception",
        "project_exception",
        "suppressed_in_source_excepted",
        "suppressed_in_source_not_excepted",
        "every_failure_excepted",
        "advisory_let_through",
        "incomplete_stopped",
        "vulnerability_finding_not_excepted",
        "vulnerability_finding_excepted",
        "vulnerability_findings_not_all_listed/findings_not_read",
        "vulnerability_findings_not_all_listed/too_many_to_list",
        "vulnerability_database_age/age",
        "vulnerability_database_age/downloaded_from_a_mirror",
        "scan_names_another_image/manifest",
        "scan_names_another_image/configuration",
        "scanner_settings_not_checked",
    ):
        assert f"/notes/{note}" in entries
    assert {"/signed_by/iltero", "/signed_by/operator", "/always_shown/compliance"} <= entries
    assert any("refused" in case for case in CASES)

    limit = "/notes/vulnerability_database_age/limit/"
    assert {limit + key for key in DISPLAY_WORDS.notes.vulnerability_database_age.limit} <= entries


def test_the_vector_of_a_finding_with_no_version_or_platform_uses_the_placeholder_words() -> None:
    case = next(case for case in CASES if case["name"] == "finding_with_no_version_on_an_image_with_no_platform_named")
    words = DISPLAY_WORDS.placeholder_words
    assert (case["values"]["installed_version"], case["values"]["platform"]) == (
        words.version_not_stated,
        words.platform_not_named,
    )


FINDING = DISPLAY_WORDS.notes.vulnerability_finding_not_excepted
FINDING_VALUES = {
    "vulnerability_id": "CVE-2026-1001",
    "package_name": "openssl",
    "installed_version": "3.3.2-r1",
    "platform": "linux/arm64",
}


def test_a_finding_line_shows_each_value_as_a_markdown_code_span() -> None:
    assert render_with_code_values(FINDING, FINDING_VALUES, "markdown") == (
        "Vulnerability `CVE-2026-1001` in `openssl` `3.3.2-r1` (`linux/arm64`): not met, no exception covers it."
    )


def test_a_finding_line_shows_each_value_as_an_html_code_element() -> None:
    assert render_with_code_values(FINDING, FINDING_VALUES, "html") == (
        "Vulnerability <code>CVE-2026-1001</code> in <code>openssl</code> <code>3.3.2-r1</code> "
        "(<code>linux/arm64</code>): not met, no exception covers it."
    )


@pytest.mark.parametrize(
    ("value", "span"),
    [
        ("a", "`a`"),
        ("a`b", "``a`b``"),
        ("a``b`c", "```a``b`c```"),
        ("`a", "`` `a ``"),
        (" a", "`  a `"),
        ("a b", "`a b`"),
    ],
    ids=["plain", "one backtick", "longer runs", "starts with a backtick", "starts with a space", "inner space"],
)
def test_a_markdown_value_is_fenced_by_more_backticks_than_it_holds_and_set_off_where_a_span_would_swallow_it(
    value: str, span: str
) -> None:
    entry = Text.model_validate({"text": "Value {value}.", "placeholders": ["value"]})
    assert render_with_code_values(entry, {"value": value}, "markdown") == f"Value {span}."


def test_an_html_value_and_the_sentences_own_text_are_escaped_and_a_value_is_never_filled_again() -> None:
    entry = Text.model_validate({"text": "A & B: {value}.", "placeholders": ["value"]})
    assert render_with_code_values(entry, {"value": '<b>"x" & {value}</b>'}, "html") == (
        "A &amp; B: <code>&lt;b&gt;&quot;x&quot; &amp; {value}&lt;/b&gt;</code>."
    )


def test_delimited_values_are_refused_as_a_sentence_refuses_them() -> None:
    for values, message in (
        ({**FINDING_VALUES, "platform": ""}, "the value for platform is empty"),
        ({**FINDING_VALUES, "platform": "a\nb"}, "the value for platform holds a control character"),
        ({"vulnerability_id": "CVE"}, "the sentence needs a value for its placeholder installed_version"),
        ({**FINDING_VALUES, "reviewer": "B"}, "the sentence has no placeholder named reviewer"),
    ):
        for markup in ("markdown", "html"):
            with pytest.raises(ValueError, match=message):
                render_with_code_values(FINDING, values, markup)
