"""The run list statements the model refuses, for ``refresh_vectors.py``: each case changes the payload of the sample
chain's run list of ``2026-10`` (``run_lists/2026-10.json``) and is not signed, since the model reads a payload, not an
envelope. ``cases`` gives each with the model's message, and refuses to give a case the model accepts or refuses with
another message than its table names (a message of the validation library itself is not named: it is recorded)."""

from __future__ import annotations

import base64
import copy
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from iltero_schemas.models.common.run_list import MAX_LISTED_RUNS, RunListStatement

Edit = Callable[[dict[str, Any]], None]
# The runs of the sample chain's run list of 2026-10, by their place in it: sorted by run id.
SAMPLE, SPANNING, UNDECIDED, OPEN = range(4)
ENDED_BEFORE_OPENING = "2026-10-19T00:00:00Z"
FORMAT = "a run list covers one calendar month in UTC: it ends at the start of the month after the one it starts"
PREVIOUS = "a run list names the previous month's run list, unless it is the organization's first"
READ_AFTER = "a run list reads its runs' statements after its period ends, and is issued no earlier than it read them"
SUBJECTS = (
    "the run list's subjects are the run statements of exactly its listed runs that ended with a statement, each "
    "named by its run id, sorted, each once"
)
TOO_MANY = f"a run list too large to list names more than {MAX_LISTED_RUNS} runs, lists none and has no subjects"


def _predicate(**fields: Any) -> Edit:
    def edit(document: dict[str, Any]) -> None:
        document["predicate"].update(fields)

    return edit


def _run(index: int, **fields: Any) -> Edit:
    def edit(document: dict[str, Any]) -> None:
        document["predicate"]["runs"][index].update(fields)

    return edit


def _end(index: int, **fields: Any) -> Edit:
    def edit(document: dict[str, Any]) -> None:
        document["predicate"]["runs"][index]["end"].update(fields)

    return edit


def _both(*edits: Edit) -> Edit:
    def edit(document: dict[str, Any]) -> None:
        for each in edits:
            each(document)

    return edit


def _swap_first_two_runs(document: dict[str, Any]) -> None:
    runs = document["predicate"]["runs"]
    runs[0], runs[1] = runs[1], runs[0]


def _list_a_run_twice(document: dict[str, Any]) -> None:
    runs = document["predicate"]["runs"]
    runs.append(copy.deepcopy(runs[0]))
    document["predicate"]["run_count"] = len(runs)


def _head(**fields: Any) -> Edit:
    def edit(document: dict[str, Any]) -> None:
        document["predicate"]["ledger_head"].update(fields)

    return edit


def _previous(**fields: Any) -> Edit:
    def edit(document: dict[str, Any]) -> None:
        document["predicate"]["previous"].update(fields)

    return edit


def _subjects(*names: str) -> Edit:
    def edit(document: dict[str, Any]) -> None:
        document["subject"] = [{"name": name, "digest": {"sha256": "0" * 64}} for name in names]

    return edit


def _spanning_id(document: dict[str, Any]) -> str:
    return str(document["predicate"]["runs"][SPANNING]["run_id"])


def _subject_of_the_spanning_run(document: dict[str, Any]) -> None:
    _subjects(document["subject"][0]["name"], _spanning_id(document))(document)


# Each case: its name, its change to the sample statement, and the message the model refuses it with (None for the
# validation library's own message).
TABLE: list[tuple[str, Edit, str | None]] = [
    ("period_start_with_a_fraction_of_a_second", _predicate(period_start="2026-10-01T00:00:00.5Z"), None),
    ("period_end_not_the_next_month", _predicate(period_end="2026-12-01T00:00:00Z"), FORMAT),
    ("period_of_a_month_before_it_starts", _predicate(period_end="2026-09-01T00:00:00Z"), FORMAT),
    (
        "first_period_after_the_period",
        _predicate(first_period_start="2026-11-01T00:00:00Z"),
        "a run list's first period starts no later than its own",
    ),
    ("first_run_list_naming_a_previous_one", _predicate(first_period_start="2026-10-01T00:00:00Z"), PREVIOUS),
    ("later_run_list_naming_no_previous_one", _predicate(previous=None), PREVIOUS),
    (
        "previous_run_list_not_of_the_month_before",
        _previous(period_start="2026-08-01T00:00:00Z"),
        "a run list's previous run list is the one for the month before",
    ),
    ("statements_read_before_the_period_ends", _predicate(statements_read_at="2026-10-31T00:00:00Z"), READ_AFTER),
    ("issued_before_the_statements_were_read", _predicate(issued_at="2026-11-02T00:00:00Z"), READ_AFTER),
    (
        "undecided_statement_read_before_the_wait_ended",
        _predicate(statements_read_at="2026-11-02T00:00:00Z"),
        "a run list that lists a run whose statement was not decided read the statements at least 48 hours after its "
        "period ended",
    ),
    (
        "too_many_runs_with_runs_listed",
        _predicate(listing="too_many_runs_to_list", run_count=MAX_LISTED_RUNS + 1),
        TOO_MANY,
    ),
    (
        "too_many_runs_counting_few",
        _both(_predicate(listing="too_many_runs_to_list", runs=[], run_count=4), _subjects()),
        TOO_MANY,
    ),
    (
        "listed_runs_not_as_many_as_the_count",
        _predicate(run_count=5),
        "a run list that lists its runs names as many as its run count",
    ),
    ("runs_not_sorted_by_run_id", _swap_first_two_runs, "a run list names its runs sorted by run id, each once"),
    ("run_listed_twice", _list_a_run_twice, "a run list names its runs sorted by run id, each once"),
    (
        "run_opened_at_the_period_end",
        _run(OPEN, opened_at="2026-11-01T00:00:00Z"),
        "a listed run opened before the run list's period ends",
    ),
    (
        "run_ended_before_the_period_started",
        _end(SAMPLE, ended_at="2026-09-30T23:59:59Z"),
        "a listed run did not end before the run list's period started",
    ),
    (
        "run_ended_at_the_period_end",
        _end(SAMPLE, ended_at="2026-11-01T00:00:00Z"),
        "a listed run ended before the run list's period ended; a run still open then is listed with no end",
    ),
    (
        "run_ended_before_it_opened",
        _end(UNDECIDED, ended_at=ENDED_BEFORE_OPENING),
        "a listed run ends no earlier than it opened",
    ),
    (
        "environment_of_an_activity_that_has_none",
        _run(SAMPLE, activity="image_build"),
        "a listed run names an environment exactly when its activity changes or reads one",
    ),
    (
        "environment_without_its_production_flag",
        _run(SAMPLE, production=None),
        "a listed run names whether its environment is production exactly when it names an environment",
    ),
    (
        "ending_and_reason_not_agreeing",
        _end(SAMPLE, ending="abandoned"),
        "a closed run names a reason for closing and an abandoned run a reason for abandoning",
    ),
    (
        "run_statement_digest_and_reason_both",
        _end(SAMPLE, no_statement_reason="signing_failed"),
        "a listed run that ended names its run statement's content digest or why it has none, never both",
    ),
    (
        "run_statement_digest_and_reason_neither",
        _end(SAMPLE, statement_content_digest=None),
        "a listed run that ended names its run statement's content digest or why it has none, never both",
    ),
    ("subject_for_a_run_without_a_statement", _subject_of_the_spanning_run, SUBJECTS),
    ("run_statement_without_a_subject", _subjects(), SUBJECTS),
    (
        "ledger_head_keyed_hash_not_hexadecimal",
        _head(keyed_hash="X" * 64),
        "a ledger head's keyed hash is 64 lower-case hexadecimal digits",
    ),
    (
        "run_list_replacing_one_for_another_reason",
        _predicate(replaces={"digest": "sha256:" + "0" * 64, "key_id": "dev-server-signing-key", "reason": "rebuilt"}),
        None,
    ),
    ("field_beside_the_run_list_fields", _predicate(extra=1), None),
]


def _base(folder: Path) -> dict[str, Any]:
    envelope = json.loads((folder / "2026-10.json").read_bytes())
    document: dict[str, Any] = json.loads(base64.b64decode(envelope["payload"]))
    return document


def cases(folder: Path) -> list[dict[str, Any]]:
    """The cases, each with its statement and the message the model refuses it with. ``folder`` is
    ``vectors/run_lists``. Raises ``ValueError`` for a case the model refuses with another message than the one its
    table names, or accepts."""
    base = _base(folder)
    written = []
    for name, edit, expected in TABLE:
        document = copy.deepcopy(base)
        edit(document)
        try:
            RunListStatement.model_validate(document)
        except ValidationError as error:
            message = str(error.errors()[0]["msg"]).removeprefix("Value error, ")
        else:
            raise ValueError(f"the model accepts the case {name}")
        if expected is not None and message != expected:
            raise ValueError(f"the case {name} is refused with {message!r}, not {expected!r}")
        written.append({"name": name, "statement": document, "message": message})
    return written
