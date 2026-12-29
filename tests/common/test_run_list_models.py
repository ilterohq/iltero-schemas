"""The run list is read strictly, and each rule of its shape refuses a run list that breaks it."""

from __future__ import annotations

from typing import Any, get_args

import pytest
from pydantic import ValidationError

from iltero_schemas.display import DISPLAY_WORDS
from iltero_schemas.models.common.run_list import (
    MAX_LISTED_RUNS,
    STATEMENT_DECISION_WAIT_SECONDS,
    NoStatementReason,
    month_before,
    month_label,
    month_of,
    next_month_start,
)
from tests.run_lists import (
    EDGE_ID,
    OPEN,
    SAMPLE,
    SPANNING,
    UNDECIDED,
    changed,
    document,
    end,
    head,
    predicate,
    run,
    statement,
)

OCTOBER = "2026-10"
READ_AFTER = "a run list reads its runs' statements after its period ends, and is issued no earlier than it read them"


def _refused(value: dict[str, Any], message: str) -> None:
    with pytest.raises(ValidationError) as error:
        statement(value)
    assert message in str(error.value)


def test_every_run_list_of_the_sample_chain_is_read() -> None:
    for month in ("2026-08", "2026-09", "2026-10", "2026-11", "2026-12", "2027-01"):
        assert statement(document(month)).predicate.period_start.startswith(month)


def test_period_start_with_fraction_refused() -> None:
    with pytest.raises(ValidationError):
        statement(changed(OCTOBER, predicate(period_start="2026-10-01T00:00:00.5Z")))


def test_period_end_not_next_month_refused() -> None:
    _refused(changed(OCTOBER, predicate(period_end="2026-12-01T00:00:00Z")), "ends at the start of the month after")


def test_december_ends_in_january() -> None:
    assert next_month_start("2026-12-01T00:00:00Z") == "2027-01-01T00:00:00Z"
    assert month_before("2027-01-01T00:00:00Z") == "2026-12-01T00:00:00Z"
    assert statement(document("2026-12")).predicate.period_end == "2027-01-01T00:00:00Z"


def test_first_list_has_no_previous() -> None:
    assert statement(document("2026-08")).predicate.previous is None
    _refused(
        changed(OCTOBER, predicate(first_period_start="2026-10-01T00:00:00Z")), "names the previous month's run list"
    )


def test_later_list_without_previous_refused() -> None:
    _refused(changed(OCTOBER, predicate(previous=None)), "names the previous month's run list")


def test_previous_not_the_month_before_refused() -> None:
    value = changed(OCTOBER)
    value["predicate"]["previous"]["period_start"] = "2026-08-01T00:00:00Z"
    _refused(value, "previous run list is the one for the month before")


def test_first_period_after_period_refused() -> None:
    _refused(changed(OCTOBER, predicate(first_period_start="2026-11-01T00:00:00Z")), "first period starts no later")


def test_statements_read_before_period_end_refused() -> None:
    _refused(changed(OCTOBER, predicate(statements_read_at="2026-10-31T00:00:00Z")), READ_AFTER)


def test_issued_before_statements_read_refused() -> None:
    _refused(changed("2026-09", predicate(issued_at="2026-10-01T00:30:00Z")), READ_AFTER)


def test_undecided_statement_read_before_wait_refused() -> None:
    hours = STATEMENT_DECISION_WAIT_SECONDS // 3600
    _refused(
        changed(OCTOBER, predicate(statements_read_at="2026-11-02T00:00:00Z")),
        f"read the statements at least {hours} hours after its period ended",
    )


def test_too_many_runs_lists_none() -> None:
    assert statement(document("2026-11")).predicate.listing == "too_many_runs_to_list"
    message = "names more than"
    _refused(changed(OCTOBER, predicate(listing="too_many_runs_to_list", run_count=MAX_LISTED_RUNS + 1)), message)
    _refused(changed("2026-11", predicate(run_count=MAX_LISTED_RUNS)), message)


def test_listed_count_must_match() -> None:
    _refused(changed(OCTOBER, predicate(run_count=5)), "names as many as its run count")


def test_empty_month_lists_no_runs() -> None:
    empty = statement(document("2027-01"))
    assert (empty.predicate.listing, empty.predicate.run_count, empty.predicate.runs, empty.subject) == (
        "runs_listed",
        0,
        [],
        [],
    )


def test_runs_unsorted_refused() -> None:
    def swap(value: dict[str, Any]) -> None:
        runs = value["predicate"]["runs"]
        runs[0], runs[1] = runs[1], runs[0]

    _refused(changed(OCTOBER, swap), "sorted by run id, each once")


def test_run_listed_twice_refused() -> None:
    def twice(value: dict[str, Any]) -> None:
        runs = value["predicate"]["runs"]
        runs.append(dict(runs[0]))
        value["predicate"]["run_count"] = len(runs)

    _refused(changed(OCTOBER, twice), "sorted by run id, each once")


def test_run_opened_at_period_end_refused() -> None:
    _refused(changed(OCTOBER, run(OPEN, opened_at="2026-11-01T00:00:00Z")), "opened before the run list's period ends")


def test_run_ended_before_period_start_refused() -> None:
    _refused(
        changed(OCTOBER, end(SAMPLE, ended_at="2026-09-30T23:59:59Z")),
        "did not end before the run list's period started",
    )


def test_run_ended_at_period_start_listed() -> None:
    runs = {each.run_id: each for each in statement(document("2026-09")).predicate.runs}
    edge = runs[EDGE_ID].end
    assert edge is not None and edge.ended_at == "2026-09-01T00:00:00Z"


def test_run_ended_at_period_end_refused() -> None:
    _refused(
        changed(OCTOBER, end(SAMPLE, ended_at="2026-11-01T00:00:00Z")),
        "a run still open then is listed with no end",
    )


def test_end_before_open_refused() -> None:
    _refused(changed(OCTOBER, end(UNDECIDED, ended_at="2026-10-19T00:00:00Z")), "ends no earlier than it opened")


def test_environment_per_activity() -> None:
    message = "names an environment exactly when its activity changes or reads one"
    _refused(changed(OCTOBER, run(SAMPLE, activity="image_build")), message)
    _refused(changed(OCTOBER, run(SAMPLE, environment=None, production=None)), message)


def test_production_exactly_with_environment() -> None:
    message = "names whether its environment is production exactly when it names an environment"
    _refused(changed(OCTOBER, run(SAMPLE, production=None)), message)


def test_ending_and_reason_must_agree() -> None:
    _refused(changed(OCTOBER, end(SAMPLE, ending="abandoned")), "a closed run names a reason for closing")


def test_statement_digest_and_reason_both_refused() -> None:
    message = "names its run statement's content digest or why it has none, never both"
    _refused(changed(OCTOBER, end(SAMPLE, no_statement_reason="signing_failed")), message)
    _refused(changed(OCTOBER, end(SAMPLE, statement_content_digest=None)), message)


def test_subject_for_run_without_statement_refused() -> None:
    value = changed(OCTOBER)
    value["subject"].append({"name": value["predicate"]["runs"][SPANNING]["run_id"], "digest": {"sha256": "0" * 64}})
    _refused(value, "the run list's subjects are the run statements of exactly its listed runs")


def test_missing_subject_refused() -> None:
    value = changed(OCTOBER)
    value["subject"] = []
    _refused(value, "the run list's subjects are the run statements of exactly its listed runs")


def test_keyed_hash_pattern() -> None:
    _refused(changed(OCTOBER, head(1, "X" * 64)), "64 lower-case hexadecimal digits")
    _refused(changed(OCTOBER, head(1, "a" * 63)), "64 lower-case hexadecimal digits")
    assert statement(changed(OCTOBER, head(1))).predicate.ledger_head.sequence == 1


def test_reissue_reason_rebuilt_refused() -> None:
    replaces = {"digest": "sha256:" + "0" * 64, "key_id": "dev-server-signing-key", "reason": "rebuilt"}
    with pytest.raises(ValidationError):
        statement(changed(OCTOBER, predicate(replaces=replaces)))


def test_every_no_statement_reason_has_a_sentence() -> None:
    reasons = set(get_args(NoStatementReason))
    assert reasons == set(DISPLAY_WORDS.run_list.no_statement_reasons)
    assert len(reasons) == 5


def test_a_run_list_names_at_most_the_cap() -> None:
    value = changed(OCTOBER, predicate(run_count=MAX_LISTED_RUNS + 1))
    value["predicate"]["runs"] = [value["predicate"]["runs"][SAMPLE]] * (MAX_LISTED_RUNS + 1)
    with pytest.raises(ValidationError, match="at most 50000 items"):
        statement(value)


def test_extra_field_refused() -> None:
    with pytest.raises(ValidationError):
        statement(changed(OCTOBER, predicate(extra=1)))
    with pytest.raises(ValidationError):
        statement({**document(OCTOBER), "extra": 1})


def test_month_helpers() -> None:
    assert month_of("2026-10-29T02:35:00.000Z") == "2026-10-01T00:00:00Z"
    assert month_label("2026-10-01T00:00:00Z") == "2026-10"
