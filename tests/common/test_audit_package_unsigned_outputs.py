"""What a reader finds in an unsigned audit package, and what the population table, the period report and the display
words say of it: which months were not checked and why, whether anything in the package is signed, and that an
unsigned package says it is unsigned."""

from __future__ import annotations

import json
from typing import Any

from iltero_schemas.audit_package import (
    PERIOD_REPORT_DISCLAIMERS,
    POPULATION_COLUMNS,
    UNSIGNED_NOTHING_SIGNED_PERIOD_REPORT_DISCLAIMERS,
    UNSIGNED_PERIOD_REPORT_DISCLAIMERS,
    population_rows,
)
from iltero_schemas.display import DISPLAY_WORDS
from iltero_schemas.run_list import MONTH_NOT_CHECKED_REASONS
from iltero_schemas.vectors.audit_package_population_inputs import case_period_report
from tests.common.population_inputs import CASES as POPULATION_CASES
from tests.common.population_inputs import inputs
from tests.server_runs import verify_es256

CURRENT = "an_unsigned_package_of_the_current_month"
PAST = "an_unsigned_package_of_a_past_period_with_every_month_checked"
LATER_LIST = "an_unsigned_package_of_the_current_month_with_the_later_run_list_given"
LEFT_OUT = "an_unsigned_package_with_a_run_left_out_and_the_later_run_list_given"
NOTHING = "an_unsigned_package_with_nothing_signed"
EVERY_REASON = "an_unsigned_package_whose_months_give_every_reason"
LIST_AFTER = "an_unsigned_package_holding_a_run_list_issued_after_it"
OTHER_RECORD = "an_unsigned_package_holding_an_other_record"
SIGNED_SAMPLE = "the_sample_package_with_its_cited_files_given"
# Signed packages whose runs have no verified run statement, so that nothing in them but the package is signed.
SIGNED_WITHOUT_A_RUN_STATEMENT = ("a_run_statement_the_reader_refuses", "two_runs_with_no_run_statement")
OCTOBER = "2026-10-01T00:00:00Z"


def _reasons(name: str) -> list[tuple[str, str]]:
    return [(each.month[:7], each.reason) for each in inputs(name).population.months_not_checked]


def _report(name: str) -> dict[str, Any]:
    case = next(each for each in POPULATION_CASES if each["name"] == name)
    report: dict[str, Any] = json.loads(case_period_report(case, verify_es256))
    return report


def _rows(name: str) -> list[dict[str, Any]]:
    found = inputs(name)
    rows = population_rows(found.package, found.runs, found.population)
    return [dict(zip(POPULATION_COLUMNS, row.cells(), strict=True)) for row in rows]


def test_a_month_with_no_run_list_that_had_not_ended_when_issued_is_month_not_ended_when_issued() -> None:
    assert _reasons(CURRENT) == [("2026-10", "month_not_ended_when_issued")]
    assert "month_not_ended_when_issued" in MONTH_NOT_CHECKED_REASONS


def test_the_month_reasons_come_in_the_order_too_many_runs_then_not_ended_then_no_run_list() -> None:
    found = inputs(EVERY_REASON).population
    assert _reasons(EVERY_REASON) == [
        ("2026-09", "no_run_list_held"),
        ("2026-11", "too_many_runs_to_list"),
        ("2026-12", "month_not_ended_when_issued"),
    ]
    assert found.months_checked == [OCTOBER] and found.problems == []


def test_no_month_reason_is_given_for_a_month_whose_run_list_is_held() -> None:
    held = inputs(LATER_LIST).population
    assert held.months_not_checked == [] and held.months_checked == [OCTOBER]
    assert inputs(PAST).population.months_not_checked == []


def test_a_run_list_given_later_is_used_and_is_no_problem() -> None:
    for name in (LATER_LIST, LEFT_OUT):
        found = inputs(name).population
        assert found.months_checked == [OCTOBER]
        assert "run_list_issued_after_the_package" not in [problem.reason for problem in found.problems]


def test_a_run_list_in_an_unsigned_package_issued_after_it_is_a_problem_and_is_still_used() -> None:
    found = inputs(LIST_AFTER).population
    assert [problem.reason for problem in found.problems] == ["run_list_issued_after_the_package"]
    assert found.months_checked == [OCTOBER]


def test_a_run_list_issued_before_the_package_is_no_such_problem() -> None:
    assert inputs(PAST).population.problems == []


def test_a_run_removed_from_an_unsigned_package_shows_when_its_later_run_list_is_given() -> None:
    found = inputs(LEFT_OUT).population
    assert [problem.reason for problem in found.problems] == ["listed_run_not_packaged"]
    assert found.listed_runs_not_packaged == ("0b9f3c52-6c1e-4d3a-9f0e-2a7d5b1c8e43",)


def test_an_unsigned_package_with_no_verified_run_statement_and_no_run_list_says_nothing_is_signed() -> None:
    assert _report(NOTHING)["nothing_signed"] is True
    for name in (CURRENT, PAST, LATER_LIST, LEFT_OUT, EVERY_REASON, LIST_AFTER, OTHER_RECORD):
        assert _report(name)["nothing_signed"] is False


def test_a_signed_package_never_says_nothing_is_signed() -> None:
    for name in (SIGNED_SAMPLE, *SIGNED_WITHOUT_A_RUN_STATEMENT):
        assert _report(name)["nothing_signed"] is False


def test_an_unsigned_record_reaches_policy_enforced_through_its_own_run_statement() -> None:
    report = _report(OTHER_RECORD)
    assert report["package"]["signed"] is False
    assert [(each["trust_level"], each["trust_level_reason"]) for each in report["counts"]] == [
        ("policy_enforced", "run_statement")
    ]


def test_the_population_table_names_the_kind_the_period_and_the_months_not_checked_on_every_row() -> None:
    assert POPULATION_COLUMNS[:6] == (
        "package_id",
        "package_statement_digest",
        "package_signed",
        "period_start",
        "period_end",
        "months_not_checked",
    )
    unsigned = _rows(EVERY_REASON)
    assert {row["package_signed"] for row in unsigned} == {False}
    assert {row["months_not_checked"] for row in unsigned} == {
        ("2026-09:no_run_list_held", "2026-11:too_many_runs_to_list", "2026-12:month_not_ended_when_issued")
    }
    assert {(row["period_start"], row["period_end"]) for row in unsigned} == {
        ("2026-09-01T00:00:00Z", "2026-12-10T00:00:00Z")
    }


def test_a_package_that_holds_and_lists_no_run_gives_one_row_of_its_package_columns_only() -> None:
    rows = _rows(NOTHING)
    assert len(rows) == 1
    empty = {name for name, value in rows[0].items() if value in (None, "")}
    assert rows[0]["package_signed"] is False and rows[0]["months_not_checked"] != ()
    assert rows[0]["run_id"] == "" and rows[0]["unit"] == ""
    assert {"held_in_package", "run_list_listing", "run_statement", "activity", "trust_level"} <= empty
    assert {name for name in POPULATION_COLUMNS if name not in empty} == set(POPULATION_COLUMNS[:6])


def test_the_population_table_of_a_signed_package_says_signed_and_every_month_checked() -> None:
    signed = _rows(SIGNED_SAMPLE)
    assert {row["package_signed"] for row in signed} == {True}
    assert {row["months_not_checked"] for row in signed} == {("2026-10:no_run_list_held",)}
    assert {row["months_not_checked"] for row in _rows(PAST)} == {()}


def test_a_period_report_says_whether_the_package_is_signed() -> None:
    assert _report(SIGNED_SAMPLE)["package"]["signed"] is True
    assert _report(CURRENT)["package"]["signed"] is False


def test_an_unsigned_period_report_lists_the_unsigned_disclaimers_first_and_never_the_signature_words() -> None:
    assert UNSIGNED_PERIOD_REPORT_DISCLAIMERS == (
        "always_shown.compliance",
        "unsigned_audit_package.does_not_show",
        "audit_package.does_not_show",
        "period_report.does_not_show",
    )
    assert _report(CURRENT)["disclaimers"] == list(UNSIGNED_PERIOD_REPORT_DISCLAIMERS)
    assert _report(SIGNED_SAMPLE)["disclaimers"] == list(PERIOD_REPORT_DISCLAIMERS)
    for shown in (*UNSIGNED_PERIOD_REPORT_DISCLAIMERS, *UNSIGNED_NOTHING_SIGNED_PERIOD_REPORT_DISCLAIMERS):
        assert shown not in ("audit_package.checks", "audit_package.signed_by")


def test_the_sentence_that_nothing_is_signed_follows_what_an_unsigned_package_leaves_out() -> None:
    assert UNSIGNED_NOTHING_SIGNED_PERIOD_REPORT_DISCLAIMERS == (
        "always_shown.compliance",
        "unsigned_audit_package.does_not_show",
        "period_report.nothing_signed",
        "audit_package.does_not_show",
        "period_report.does_not_show",
    )
    assert _report(NOTHING)["disclaimers"] == list(UNSIGNED_NOTHING_SIGNED_PERIOD_REPORT_DISCLAIMERS)
    assert "period_report.nothing_signed" not in _report(CURRENT)["disclaimers"]
    assert DISPLAY_WORDS.period_report.nothing_signed.text


def test_the_unsigned_words_say_what_runs_and_nothing_a_signature_would() -> None:
    words = DISPLAY_WORDS.unsigned_audit_package
    assert words.not_signed.placeholders == ["issued_at", "package_id"]
    assert "its server" in words.not_signed.text and "its server" not in words.checks.text
    assert "checked against the server's signature" in words.not_signed.text
    assert "a key trusted for run lists" in words.checks.text and "signed by a key" not in words.checks.text
    assert any("same limits" in each.text for each in words.does_not_show)
    assert any("package id, server, organization" in each.text for each in words.does_not_show)
    month = DISPLAY_WORDS.audit_package.population_not_checked["month_not_ended_when_issued"]
    assert month.placeholders == ["issued_at", "month"]
    assert DISPLAY_WORDS.period_report.unsigned_heading.placeholders == ["period_end", "period_start", "server"]


def test_the_words_shown_for_both_kinds_of_package_hold_for_both() -> None:
    shown = DISPLAY_WORDS.audit_package.does_not_show
    assert "as the server signed them" not in DISPLAY_WORDS.period_report.does_not_show[0].text
    assert shown[0].text.startswith("Reading an audit package")
    assert "files the server added" not in " ".join(each.text for each in shown)
