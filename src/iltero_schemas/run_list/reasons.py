"""Why a run list is refused, and the ways the run lists a reader holds do not agree with each other, with a run
statement, with a record or with an audit package, as one reason code each.

``NOT_A_RUN_LIST``: the bytes are not a run list: not an envelope as this contract writes one, or a payload that is not
the canonical JSON of a run list. ``RUN_LIST_DOES_NOT_HOLD``: the bytes are a signed envelope that cannot be relied on:
it carries more or fewer than one signature, its key is not trusted, of another purpose, revoked or of another server
than the run list names, its signature does not verify, or it says it was issued before its key's status began or after
its key was retired. A run list re-issued for a revoked key is also refused when the key it replaces is not a key of
the trust set for run lists of the same server, was retired or revoked before the run list's period ended, is not
revoked, is its own key, or was revoked after the re-issue. A signature carries no trusted time, so the checks of the
key's dates are ones of consistency only.

``REISSUE_DIFFERENCES`` are the ways a re-issued run list is not the run list it replaces
(``reissue.run_list_reissue_differences``). ``CHAIN_PROBLEMS`` are the ways the run lists a reader holds do not agree
with each other (``chain.run_list_chain_problems``). ``STATEMENT_PROBLEMS`` and ``RECORD_PROBLEMS`` are the ways a run
statement or a record does not agree with the run lists a reader holds (``statements``). ``POPULATION_PROBLEMS`` are the
ways the runs of an audit package and the run lists a reader holds do not agree (``population``). ``RUN_LIST_NOTES`` are
what a check says that is not a problem.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

from iltero_schemas.signing.envelope import ANOTHER_PAYLOAD_TYPE as ANOTHER_PAYLOAD_TYPE
from iltero_schemas.signing.envelope import NOT_AN_ENVELOPE as NOT_AN_ENVELOPE
from iltero_schemas.signing.envelope import NOT_EXACTLY_ONE_SIGNATURE as NOT_EXACTLY_ONE_SIGNATURE
from iltero_schemas.signing.envelope import NOT_JSON as NOT_JSON
from iltero_schemas.signing.envelope import PAYLOAD_NOT_BASE64 as PAYLOAD_NOT_BASE64
from iltero_schemas.signing.envelope import PAYLOAD_NOT_CANONICAL as PAYLOAD_NOT_CANONICAL
from iltero_schemas.signing.envelope import SIGNATURE_INVALID as SIGNATURE_INVALID
from iltero_schemas.signing.envelope import TOO_LARGE as TOO_LARGE
from iltero_schemas.signing.envelope import EnvelopeError
from iltero_schemas.signing.replaced_key import REISSUED_BEFORE_THE_REVOCATION as REISSUED_BEFORE_THE_REVOCATION
from iltero_schemas.signing.replaced_key import REISSUED_BY_THE_REPLACED_KEY as REISSUED_BY_THE_REPLACED_KEY
from iltero_schemas.signing.replaced_key import REPLACED_KEY_NOT_REVOKED as REPLACED_KEY_NOT_REVOKED
from iltero_schemas.signing.replaced_key import REPLACED_KEY_NOT_TRUSTED as REPLACED_KEY_NOT_TRUSTED
from iltero_schemas.signing.replaced_key import REPLACED_KEY_OF_ANOTHER_PURPOSE as REPLACED_KEY_OF_ANOTHER_PURPOSE
from iltero_schemas.signing.replaced_key import REPLACED_KEY_OF_ANOTHER_SERVER as REPLACED_KEY_OF_ANOTHER_SERVER

# The key's refusals mean the same for a run list as for a run statement and keep their codes.
from iltero_schemas.statement.reasons import KEY_NOT_TRUSTED as KEY_NOT_TRUSTED
from iltero_schemas.statement.reasons import KEY_OF_ANOTHER_PURPOSE as KEY_OF_ANOTHER_PURPOSE
from iltero_schemas.statement.reasons import KEY_OF_ANOTHER_SERVER as KEY_OF_ANOTHER_SERVER
from iltero_schemas.statement.reasons import KEY_REVOKED as KEY_REVOKED
from iltero_schemas.statement.reasons import REPLACED_DIGEST_DIFFERS as REPLACED_DIGEST_DIFFERS
from iltero_schemas.statement.reasons import REPLACED_KEY_DIFFERS as REPLACED_KEY_DIFFERS

__all__ = [
    "CHAIN_PROBLEMS",
    "CHAIN_RESTARTED",
    "CONTENT_DIFFERS",
    "KEY_NOT_VALID_AT_THE_ISSUE",
    "LEDGER_HEAD_DIFFERS",
    "LEDGER_HEAD_GOES_BACK",
    "LISTED_RUN_DIFFERS",
    "LISTED_RUN_DIFFERS_FROM_ITS_RECORD",
    "LISTED_RUN_DIFFERS_FROM_ITS_STATEMENT",
    "LISTED_RUN_NOT_PACKAGED",
    "LISTED_STATEMENT_DIFFERS",
    "MONTH_NOT_CHECKED_REASONS",
    "MONTH_NOT_ENDED_WHEN_ISSUED",
    "NOT_A_RUN_LIST",
    "NOT_ISSUED_AFTER_THE_RUN_LIST_IT_REPLACES",
    "NO_RUN_LIST_HELD",
    "OPEN_RUN_NOT_IN_NEXT_LIST",
    "PACKAGED_RUN_NOT_LISTED",
    "PAYLOAD_NOT_A_RUN_LIST",
    "POPULATION_PROBLEMS",
    "PREVIOUS_RUN_LIST_DIFFERS",
    "RECORD_PROBLEMS",
    "RECORD_RUN_NOT_LISTED",
    "REISSUED_RUN_LIST_DIFFERS",
    "REISSUE_DIFFERENCES",
    "REPLACED_KEY_RETIRED_BEFORE_THE_PERIOD_ENDED",
    "RUN_LIST_DOES_NOT_HOLD",
    "RUN_LIST_FILE_REFUSED",
    "RUN_LIST_ISSUED_AFTER_THE_PACKAGE",
    "RUN_LIST_LEFT_OUT_OF_PACKAGE",
    "RUN_LIST_NOTES",
    "RUN_LIST_NOT_HELD",
    "RUN_LIST_NOT_ITS_MONTH",
    "RUN_LIST_OF_ANOTHER_ORGANIZATION",
    "RUN_LIST_OF_ANOTHER_SERVER",
    "RUN_NOT_IN_PREVIOUS_LIST",
    "RUN_STATEMENT_BEFORE_THE_FIRST_RUN_LIST",
    "RUN_STATEMENT_NOT_LISTED",
    "RUN_STATEMENT_OF_ANOTHER_ORGANIZATION",
    "RUN_STATEMENT_OF_ANOTHER_SERVER",
    "RunListError",
    "RunListProblem",
    "STATEMENT_DECIDED_AFTER_THE_CUT",
    "STATEMENT_NAMES_ANOTHER_RUN_LIST",
    "STATEMENT_NAMES_AN_OLDER_RUN_LIST",
    "STATEMENT_PROBLEMS",
    "TOO_MANY_RUNS_TO_LIST",
    "TWO_RUN_LISTS_FOR_ONE_MONTH",
]

PAYLOAD_NOT_A_RUN_LIST: Final = "payload_not_a_run_list"
NOT_A_RUN_LIST: Final = frozenset(
    {
        TOO_LARGE,
        NOT_JSON,
        NOT_AN_ENVELOPE,
        ANOTHER_PAYLOAD_TYPE,
        PAYLOAD_NOT_BASE64,
        PAYLOAD_NOT_A_RUN_LIST,
        PAYLOAD_NOT_CANONICAL,
    }
)

# The run list says it was issued before its key's status began or after its key was retired.
KEY_NOT_VALID_AT_THE_ISSUE: Final = "key_not_valid_at_the_issue"
# The key of the run list a re-issue replaces was retired or revoked before the replaced run list's period ended, so it
# cannot have signed it.
REPLACED_KEY_RETIRED_BEFORE_THE_PERIOD_ENDED: Final = "replaced_key_retired_before_the_period_ended"
RUN_LIST_DOES_NOT_HOLD: Final = frozenset(
    {
        NOT_EXACTLY_ONE_SIGNATURE,
        KEY_NOT_TRUSTED,
        KEY_OF_ANOTHER_PURPOSE,
        KEY_REVOKED,
        SIGNATURE_INVALID,
        KEY_OF_ANOTHER_SERVER,
        KEY_NOT_VALID_AT_THE_ISSUE,
        REISSUED_BY_THE_REPLACED_KEY,
        REPLACED_KEY_NOT_TRUSTED,
        REPLACED_KEY_OF_ANOTHER_PURPOSE,
        REPLACED_KEY_OF_ANOTHER_SERVER,
        REPLACED_KEY_RETIRED_BEFORE_THE_PERIOD_ENDED,
        REPLACED_KEY_NOT_REVOKED,
        REISSUED_BEFORE_THE_REVOCATION,
    }
)

# How a re-issued run list differs from the run list it replaces: the one given is not the one it names by digest, or
# was signed with another key than it names; its content differs; or it is not issued after the run list it replaces.
CONTENT_DIFFERS: Final = "content_differs"
NOT_ISSUED_AFTER_THE_RUN_LIST_IT_REPLACES: Final = "not_issued_after_the_run_list_it_replaces"
REISSUE_DIFFERENCES: Final = frozenset(
    {
        REPLACED_DIGEST_DIFFERS,
        REPLACED_KEY_DIFFERS,
        CONTENT_DIFFERS,
        NOT_ISSUED_AFTER_THE_RUN_LIST_IT_REPLACES,
    }
)

# How the run lists a reader holds disagree with each other.
RUN_LIST_OF_ANOTHER_ORGANIZATION: Final = "run_list_of_another_organization"
RUN_LIST_OF_ANOTHER_SERVER: Final = "run_list_of_another_server"
TWO_RUN_LISTS_FOR_ONE_MONTH: Final = "two_run_lists_for_one_month"
REISSUED_RUN_LIST_DIFFERS: Final = "reissued_run_list_differs"
PREVIOUS_RUN_LIST_DIFFERS: Final = "previous_run_list_differs"
RUN_LIST_NOT_HELD: Final = "run_list_not_held"
CHAIN_RESTARTED: Final = "chain_restarted"
LEDGER_HEAD_GOES_BACK: Final = "ledger_head_goes_back"
LEDGER_HEAD_DIFFERS: Final = "ledger_head_differs"
OPEN_RUN_NOT_IN_NEXT_LIST: Final = "open_run_not_in_next_list"
RUN_NOT_IN_PREVIOUS_LIST: Final = "run_not_in_previous_list"
LISTED_RUN_DIFFERS: Final = "listed_run_differs"
CHAIN_PROBLEMS: Final = frozenset(
    {
        RUN_LIST_OF_ANOTHER_ORGANIZATION,
        RUN_LIST_OF_ANOTHER_SERVER,
        TWO_RUN_LISTS_FOR_ONE_MONTH,
        REISSUED_RUN_LIST_DIFFERS,
        PREVIOUS_RUN_LIST_DIFFERS,
        RUN_LIST_NOT_HELD,
        CHAIN_RESTARTED,
        LEDGER_HEAD_GOES_BACK,
        LEDGER_HEAD_DIFFERS,
        OPEN_RUN_NOT_IN_NEXT_LIST,
        RUN_NOT_IN_PREVIOUS_LIST,
        LISTED_RUN_DIFFERS,
    }
)

# How a run statement disagrees with the run lists a reader holds, where it holds the run list of the month in question.
RUN_STATEMENT_NOT_LISTED: Final = "run_statement_not_listed"
LISTED_STATEMENT_DIFFERS: Final = "listed_statement_differs"
LISTED_RUN_DIFFERS_FROM_ITS_STATEMENT: Final = "listed_run_differs_from_its_statement"
RUN_STATEMENT_OF_ANOTHER_ORGANIZATION: Final = "run_statement_of_another_organization"
RUN_STATEMENT_OF_ANOTHER_SERVER: Final = "run_statement_of_another_server"
STATEMENT_NAMES_ANOTHER_RUN_LIST: Final = "statement_names_another_run_list"
RUN_STATEMENT_BEFORE_THE_FIRST_RUN_LIST: Final = "run_statement_before_the_first_run_list"
STATEMENT_NAMES_AN_OLDER_RUN_LIST: Final = "statement_names_an_older_run_list"
STATEMENT_PROBLEMS: Final = frozenset(
    {
        RUN_STATEMENT_NOT_LISTED,
        LISTED_STATEMENT_DIFFERS,
        LISTED_RUN_DIFFERS_FROM_ITS_STATEMENT,
        RUN_STATEMENT_OF_ANOTHER_ORGANIZATION,
        RUN_STATEMENT_OF_ANOTHER_SERVER,
        STATEMENT_NAMES_ANOTHER_RUN_LIST,
        RUN_STATEMENT_BEFORE_THE_FIRST_RUN_LIST,
        STATEMENT_NAMES_AN_OLDER_RUN_LIST,
    }
)

# How a record disagrees with the run lists a reader holds.
RECORD_RUN_NOT_LISTED: Final = "record_run_not_listed"
LISTED_RUN_DIFFERS_FROM_ITS_RECORD: Final = "listed_run_differs_from_its_record"
RECORD_PROBLEMS: Final = frozenset({RECORD_RUN_NOT_LISTED, LISTED_RUN_DIFFERS_FROM_ITS_RECORD})

# What a check says that is not a problem: a run list lists a run's statement as not decided when the month was cut, and
# the reader holds the statement the server signed later.
STATEMENT_DECIDED_AFTER_THE_CUT: Final = "statement_decided_after_the_cut"
RUN_LIST_NOTES: Final = frozenset({STATEMENT_DECIDED_AFTER_THE_CUT})

# How the runs of an audit package and the run lists a reader holds disagree: a run a run list lists as ended in the
# package's period with a run statement is not in the package; a run in the package is not listed; a run list file of
# the package is refused, or is not for the month its name gives; a run list the reader holds for a month of the period,
# issued before the package, is not in it; a run list the reader holds for a month of the period says it was issued
# after the package.
LISTED_RUN_NOT_PACKAGED: Final = "listed_run_not_packaged"
PACKAGED_RUN_NOT_LISTED: Final = "packaged_run_not_listed"
RUN_LIST_FILE_REFUSED: Final = "run_list_file_refused"
RUN_LIST_NOT_ITS_MONTH: Final = "run_list_not_its_month"
RUN_LIST_LEFT_OUT_OF_PACKAGE: Final = "run_list_left_out_of_package"
RUN_LIST_ISSUED_AFTER_THE_PACKAGE: Final = "run_list_issued_after_the_package"
POPULATION_PROBLEMS: Final = frozenset(
    {
        LISTED_RUN_NOT_PACKAGED,
        PACKAGED_RUN_NOT_LISTED,
        RUN_LIST_FILE_REFUSED,
        RUN_LIST_NOT_ITS_MONTH,
        RUN_LIST_LEFT_OUT_OF_PACKAGE,
        RUN_LIST_ISSUED_AFTER_THE_PACKAGE,
    }
)

# Why a month of an audit package's period was not checked against a run list: the reader holds none for it, or the
# month's run list names no runs because there were too many. A month with no run list held that had not ended by the
# time the package says it was issued gives ``month_not_ended_when_issued`` instead of ``no_run_list_held``, since no
# run list for it can have existed. When more than one applies, the first of these in this order is given:
# ``too_many_runs_to_list`` (a run list is held), ``month_not_ended_when_issued``, ``no_run_list_held``.
NO_RUN_LIST_HELD: Final = "no_run_list_held"
TOO_MANY_RUNS_TO_LIST: Final = "too_many_runs_to_list"
MONTH_NOT_ENDED_WHEN_ISSUED: Final = "month_not_ended_when_issued"
MONTH_NOT_CHECKED_REASONS: Final = frozenset({NO_RUN_LIST_HELD, TOO_MANY_RUNS_TO_LIST, MONTH_NOT_ENDED_WHEN_ISSUED})


@dataclass(frozen=True)
class RunListProblem:
    """One way run lists, run statements, records or an audit package disagree: a code of one of the sets above, and a
    sentence. A note (``RUN_LIST_NOTES``) has the same shape."""

    reason: str
    problem: str


class RunListError(EnvelopeError):
    """A run list refused: ``reason`` is its code, of ``NOT_A_RUN_LIST`` or ``RUN_LIST_DOES_NOT_HOLD``, and the message
    says why in a sentence."""
