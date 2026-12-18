"""The run list: the document a server signs for one organization and one calendar month, naming every run it opened
that was open at some time in the month.

It is an in-toto Statement (version 1): its subjects are the run statements of the listed runs that ended with one, each
named by its run id with the sha256 digest of its payload, and its predicate (``RunListPredicate``) names the server,
the organization, the month, the runs, the previous month's run list, and the evidence ledger head the server read when
it cut the month.

A month is a fixed calendar month in UTC, from ``YYYY-MM-01T00:00:00Z`` to the first instant of the next month. A run
is listed in a month when the server opened it before the month ended and it had not ended before the month started.
Each run is shown as it stood at the month's end: a run that ended before then gives its end, any other run is listed
with no end, even if it ended before the list was built. A run opened in one month and ended in a later month is listed
in both, and has an end in the later list only. Local runs and run opens the server refused are never listed.

``statements_read_at`` is when the server read which of the month's runs had a run statement: a run that ended in the
month has either its run statement's content digest (``statement_content_digest``) or the reason it has none
(``no_statement_reason``). A server waits at most ``STATEMENT_DECISION_WAIT_SECONDS`` after the month's end for a run
statement to be decided. A month with more than ``MAX_LISTED_RUNS`` runs is still signed and chained, with its run
count and no runs (``listing`` is ``too_many_runs_to_list``).

The predicate type ``https://iltero.com/statements/run-list/v1`` names the document; it is never fetched. The statement
is read strictly: every field is required and nothing else is accepted. Its envelope, signature and verification are in
``iltero_schemas.run_list``.
"""

from __future__ import annotations

import re
from typing import Annotated, Final, Literal

from pydantic import Field, field_validator, model_validator

from iltero_schemas.canonical.common.encoding import INT_MAX
from iltero_schemas.change_types.common.activity import RUN_TYPES_IN_AN_ENVIRONMENT
from iltero_schemas.change_types.common.registry import ACTIVITIES
from iltero_schemas.models.common.archive_names import MONTH_LABEL_PATTERN
from iltero_schemas.models.common.base import StrictModel, sorted_unique
from iltero_schemas.models.common.change_type import ActivityName
from iltero_schemas.models.common.fields import (
    NANOSECONDS_PER_SECOND,
    Digest,
    EnvironmentKey,
    Timestamp,
    Uuid,
    nanoseconds_between,
)
from iltero_schemas.models.common.in_toto import StatementType, SubjectDigest
from iltero_schemas.models.common.replacement import Replacement, ServerName
from iltero_schemas.models.common.run_end import RunEnding, RunEndingReason, check_ending_and_reason

__all__ = [
    "KEYED_HASH_PATTERN",
    "LedgerHead",
    "ListedRun",
    "ListedRunEnd",
    "ListedStatement",
    "MAX_LISTED_RUNS",
    "MONTH_START_PATTERN",
    "MonthStart",
    "NOT_DECIDED_AT_THE_CUT",
    "NoStatementReason",
    "RUN_LIST_PREDICATE_TYPE",
    "RunListPredicate",
    "RunListPredicateType",
    "RunListReference",
    "RunListReissueReason",
    "RunListReplacement",
    "RunListStatement",
    "RunListing",
    "SECONDS_PER_HOUR",
    "STATEMENT_DECISION_WAIT_SECONDS",
    "month_before",
    "month_label",
    "month_of",
    "next_month_start",
]

RunListPredicateType = Literal["https://iltero.com/statements/run-list/v1"]
RUN_LIST_PREDICATE_TYPE: Final[RunListPredicateType] = "https://iltero.com/statements/run-list/v1"
# Why a server re-issued a run list: the key that signed the run list it replaces was revoked. A month is cut once, so a
# run list is never built again.
RunListReissueReason = Literal["signing_key_revoked"]
RunListReplacement = Replacement[RunListReissueReason]
# Whether a run list names its runs, or only how many there were because there were too many to list.
RunListing = Literal["runs_listed", "too_many_runs_to_list"]
# Why a run that ended has no run statement in a run list: the server's finer reasons stay with the server.
NoStatementReason = Literal[
    "contract_cannot_state_the_run",
    "integrity_check_failed",
    "no_valid_signing_key",
    "signing_failed",
    "statement_not_decided_at_the_cut",
]
# The reason of a run whose run statement the server had neither signed nor withheld when it read them.
NOT_DECIDED_AT_THE_CUT: Final[NoStatementReason] = "statement_not_decided_at_the_cut"
# The most runs a run list names; a month with more is signed with its run count and no runs.
MAX_LISTED_RUNS: Final = 50_000
# The longest a cut waits after the month's end for a run statement to be signed or withheld: longer than any signing
# retry. A run list that names a run not decided read its statements no earlier than this after the month ended.
SECONDS_PER_HOUR: Final = 60 * 60
STATEMENT_DECISION_WAIT_SECONDS: Final = 48 * SECONDS_PER_HOUR
MONTH_START_PATTERN: Final = rf"^{MONTH_LABEL_PATTERN}-01T00:00:00Z$"
KEYED_HASH_PATTERN = r"^[0-9a-f]{64}$"
_KEYED_HASH = re.compile(KEYED_HASH_PATTERN)
# The first instant of a calendar month in UTC, with no fraction of a second.
MonthStart = Annotated[str, Field(pattern=MONTH_START_PATTERN)]
_MONTHS_IN_A_YEAR = 12


def month_label(period_start: str) -> str:
    """The month a ``MonthStart`` names, as ``YYYY-MM``."""
    return period_start[:7]


def _month_number(period_start: str) -> int:
    return int(period_start[:4]) * _MONTHS_IN_A_YEAR + int(period_start[5:7]) - 1


def _month_start_of(number: int) -> str:
    year, month = divmod(number, _MONTHS_IN_A_YEAR)
    return f"{year:04d}-{month + 1:02d}-01T00:00:00Z"


def next_month_start(period_start: str) -> str:
    """The first instant of the month after the one ``period_start`` starts."""
    return _month_start_of(_month_number(period_start) + 1)


def month_before(period_start: str) -> str:
    """The first instant of the month before the one ``period_start`` starts."""
    return _month_start_of(_month_number(period_start) - 1)


def month_of(timestamp: str) -> str:
    """The first instant of the calendar month in UTC that holds the ``Timestamp`` ``timestamp``."""
    return f"{timestamp[:7]}-01T00:00:00Z"


class LedgerHead(StrictModel):
    """The head of the server's evidence ledger when it cut the month: the sequence number of the newest entry and its
    keyed hash. Only the server can check it; a reader checks that two heads it holds do not contradict each other."""

    sequence: Annotated[int, Field(ge=1, le=INT_MAX)]
    keyed_hash: str

    @field_validator("keyed_hash")
    @classmethod
    def _sixty_four_hexadecimal_digits(cls, value: str) -> str:
        if not _KEYED_HASH.fullmatch(value):
            raise ValueError("a ledger head's keyed hash is 64 lower-case hexadecimal digits")
        return value


class RunListReference(StrictModel):
    """A run list named by its month and its content digest (``statement.run_list_content_digest``): what a run list
    names as the month before it, and what a run statement names as the newest run list the server had cut when it
    signed."""

    period_start: MonthStart
    content_digest: Digest


class ListedStatement(StrictModel):
    """One run statement a run list names, as an in-toto subject: the run's id, and the sha256 digest of the run
    statement's payload as it was signed when the month was cut."""

    name: Uuid
    digest: SubjectDigest


class ListedRunEnd(StrictModel):
    """How a listed run ended before the month's end: when, how and why, and exactly one of the content digest of its
    run statement (``statement.statement_content_digest``) and the reason it has none."""

    ended_at: Timestamp
    ending: RunEnding
    ending_reason: RunEndingReason
    statement_content_digest: Digest | None
    no_statement_reason: NoStatementReason | None

    @model_validator(mode="after")
    def _consistent(self) -> ListedRunEnd:
        check_ending_and_reason(self.ending, self.ending_reason)
        if (self.statement_content_digest is None) == (self.no_statement_reason is None):
            raise ValueError(
                "a listed run that ended names its run statement's content digest or why it has none, never both"
            )
        return self


class ListedRun(StrictModel):
    """One run a run list names: its id, activity, environment and whether that environment is production (as the
    server served it when the run opened), when it opened, and how it ended (null for a run still open at the month's
    end)."""

    run_id: Uuid
    activity: ActivityName
    environment: EnvironmentKey | None
    production: bool | None
    opened_at: Timestamp
    end: ListedRunEnd | None

    @model_validator(mode="after")
    def _consistent(self) -> ListedRun:
        in_an_environment = ACTIVITIES[self.activity].run_type in RUN_TYPES_IN_AN_ENVIRONMENT
        if (self.environment is None) == in_an_environment:
            raise ValueError("a listed run names an environment exactly when its activity changes or reads one")
        if (self.production is None) != (self.environment is None):
            raise ValueError(
                "a listed run names whether its environment is production exactly when it names an environment"
            )
        if self.end is not None and nanoseconds_between(self.opened_at, self.end.ended_at) < 0:
            raise ValueError("a listed run ends no earlier than it opened")
        return self


def _check_runs(predicate: RunListPredicate) -> None:
    """The rules of the runs a run list names, which need its period."""
    ids = [run.run_id for run in predicate.runs]
    if not sorted_unique(ids):
        raise ValueError("a run list names its runs sorted by run id, each once")
    for run in predicate.runs:
        if nanoseconds_between(run.opened_at, predicate.period_end) <= 0:
            raise ValueError("a listed run opened before the run list's period ends")
        if run.end is None:
            continue
        if nanoseconds_between(predicate.period_start, run.end.ended_at) < 0:
            raise ValueError("a listed run did not end before the run list's period started")
        if nanoseconds_between(run.end.ended_at, predicate.period_end) <= 0:
            raise ValueError(
                "a listed run ended before the run list's period ended; a run still open then is listed with no end"
            )
    undecided = any(
        run.end is not None and run.end.no_statement_reason == NOT_DECIDED_AT_THE_CUT for run in predicate.runs
    )
    wait = STATEMENT_DECISION_WAIT_SECONDS * NANOSECONDS_PER_SECOND
    if undecided and nanoseconds_between(predicate.period_end, predicate.statements_read_at) < wait:
        raise ValueError(
            f"a run list that lists a run whose statement was not decided read the statements at least "
            f"{STATEMENT_DECISION_WAIT_SECONDS // SECONDS_PER_HOUR} hours after its period ended"
        )


class RunListPredicate(StrictModel):
    """What the server states about the month: the server (by its host name, as its keys name it), the organization
    (by its id, as the server states it), the first month the server kept run lists for the organization, this month
    and the first instant after it, when the server read the month's run statements and when it issued the run list,
    the previous month's run list (null for the first month), the evidence ledger head, whether it names its runs, how
    many there were, the runs, and the run list it replaces (null for one that replaces none)."""

    server: ServerName
    organization_id: Uuid
    first_period_start: MonthStart
    period_start: MonthStart
    period_end: MonthStart
    statements_read_at: Timestamp
    issued_at: Timestamp
    previous: RunListReference | None
    ledger_head: LedgerHead
    listing: RunListing
    run_count: Annotated[int, Field(ge=0, le=INT_MAX)]
    runs: Annotated[list[ListedRun], Field(max_length=MAX_LISTED_RUNS)]
    replaces: RunListReplacement | None

    @model_validator(mode="after")
    def _consistent(self) -> RunListPredicate:
        if self.period_end != next_month_start(self.period_start):
            raise ValueError(
                "a run list covers one calendar month in UTC: it ends at the start of the month after the one it starts"
            )
        if self.first_period_start > self.period_start:
            raise ValueError("a run list's first period starts no later than its own")
        first = self.period_start == self.first_period_start
        if (self.previous is None) != first:
            raise ValueError("a run list names the previous month's run list, unless it is the organization's first")
        if self.previous is not None and self.previous.period_start != month_before(self.period_start):
            raise ValueError("a run list's previous run list is the one for the month before")
        if (
            nanoseconds_between(self.period_end, self.statements_read_at) < 0
            or nanoseconds_between(self.statements_read_at, self.issued_at) < 0
        ):
            raise ValueError(
                "a run list reads its runs' statements after its period ends, and is issued no earlier than it read "
                "them"
            )
        if self.listing == "runs_listed" and self.run_count != len(self.runs):
            raise ValueError("a run list that lists its runs names as many as its run count")
        if self.listing == "too_many_runs_to_list" and (self.run_count <= MAX_LISTED_RUNS or self.runs):
            raise ValueError(
                f"a run list too large to list names more than {MAX_LISTED_RUNS} runs, lists none and has no subjects"
            )
        _check_runs(self)
        return self


class RunListStatement(StrictModel):
    """The in-toto Statement a server signs for a month (see the module's description).

    Its subjects are the run statements of the listed runs that ended with one, each named by its run id, sorted by it,
    each once.
    """

    type: StatementType = Field(alias="_type")
    subject: list[ListedStatement]
    predicate_type: RunListPredicateType = Field(alias="predicateType")
    predicate: RunListPredicate

    @model_validator(mode="after")
    def _consistent(self) -> RunListStatement:
        expected = [
            run.run_id
            for run in self.predicate.runs
            if run.end is not None and run.end.statement_content_digest is not None
        ]
        if [subject.name for subject in self.subject] != expected:
            raise ValueError(
                "the run list's subjects are the run statements of exactly its listed runs that ended with a "
                "statement, each named by its run id, sorted, each once"
            )
        return self
