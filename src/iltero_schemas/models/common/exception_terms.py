"""What every exception shares, whatever it covers and whoever wrote it: when it holds, and the rules all follow.

An exception says that an assertion does not have to hold for an environment and what its scope names, between two
times. A project writes its own in a ``LocalExceptions`` file (``models.iac.local_exceptions``); the server serves its
own in a ``ServedExceptions`` document (``models.common.served_exceptions``). What a scope names depends on its kind:
resources, each by its address (``models.iac.resource_exceptions``), or the findings of a container image's
vulnerability scans (``models.image.vulnerability_exceptions``).

Each scope gives what it covers as **keys** (``ScopeTerms.keys``), each starting with the scope's kind, so two kinds of
scope never cover the same thing. The functions here read any exception through ``ExceptionTerms`` and the keys a result
is matched by, so one rule decides which exception covers a result, whichever wrote it and whatever it covers.
"""

from __future__ import annotations

from collections.abc import Collection, Iterable, Sequence
from datetime import timedelta
from typing import Literal, Protocol, TypeVar

from iltero_schemas.assertions.paths import BUILT_IN_IDS
from iltero_schemas.models.common.fields import parse_timestamp

# The longest an exception may hold, from when it starts, so each is reviewed at least once a year.
MAX_EXCEPTION_DAYS = 365
MAX_EXCEPTION_DURATION = timedelta(days=MAX_EXCEPTION_DAYS)

# The kinds of scope: exceptions about resources (``models.iac.resource_exceptions``) and about the findings of
# vulnerability scans (``models.image.vulnerability_exceptions``). A new kind adds a value.
ScopeKind = Literal["resources", "vulnerability_findings"]
# What an exception covers, as one key of its scope: the scope's kind first, then what tells one covered thing from
# another of that kind.
ScopeKey = tuple[ScopeKind, *tuple[object, ...]]
# The order of the failed results a stage names as excepted: the assertion id, the kind of failure, the resource by its
# scheme, value and scope (empty for a failure about no resource), then the engine.
FailureOrder = tuple[str, str, tuple[str, str, tuple[tuple[str, str], ...]], str]
# Why no exception that is about a result's assertion and what it covers covers the result: those name another
# environment, or the run names none; or every one has expired, or one holds only later. A reason that says nothing came
# close is one of each kind of scope.
NotInForceReason = Literal["for_another_environment", "run_names_no_environment", "not_yet_in_force", "expired"]


class AssertionTerms(Protocol):
    """The assertion an exception is about, by its id."""

    @property
    def id(self) -> str: ...


class ScopeTerms(Protocol):
    """What an exception covers: an assertion, in one environment, for what its keys name."""

    @property
    def assertion(self) -> AssertionTerms: ...

    @property
    def environment(self) -> str: ...

    @property
    def keys(self) -> frozenset[ScopeKey]: ...


class ExceptionTerms(Protocol):
    """An exception of any shape: its id, what it covers and the times it holds between."""

    @property
    def id(self) -> str: ...

    @property
    def scope(self) -> ScopeTerms: ...

    @property
    def valid_from(self) -> str: ...

    @property
    def expires_at(self) -> str: ...


AnyException = TypeVar("AnyException", bound=ExceptionTerms)


def check_exception(exception: ExceptionTerms) -> None:
    """Raise ``ValueError`` unless ``exception`` follows the rules every exception follows: it never covers a built-in
    assertion, and it ends after it starts and at most ``MAX_EXCEPTION_DAYS`` later."""
    if exception.scope.assertion.id in BUILT_IN_IDS:
        raise ValueError("an exception never covers a built-in assertion: what it records is never waived")
    ends, starts = parse_timestamp(exception.expires_at), parse_timestamp(exception.valid_from)
    if ends <= starts:
        raise ValueError("an exception expires after it starts")
    if (ends[0] - starts[0], ends[1]) > (MAX_EXCEPTION_DURATION, starts[1]):
        raise ValueError(f"an exception lasts at most {MAX_EXCEPTION_DAYS} days from when it starts")


def check_exception_list(exceptions: Sequence[ExceptionTerms]) -> None:
    """Raise ``ValueError`` unless each exception has an id of its own and at most one covers an assertion,
    environment and key at any time, so the one that covers a result is never a choice."""
    ids = [exception.id for exception in exceptions]
    if len(set(ids)) != len(ids):
        raise ValueError("each exception has an id of its own")
    for index, exception in enumerate(exceptions):
        if any(_overlap(exception, other) for other in exceptions[index + 1 :]):
            raise ValueError(
                "no two exceptions cover the same assertion, environment and resource or finding at the same time"
            )


def _overlap(first: ExceptionTerms, second: ExceptionTerms) -> bool:
    """Whether two exceptions cover one assertion, environment and key at some same time."""
    if (first.scope.assertion.id, first.scope.environment) != (second.scope.assertion.id, second.scope.environment):
        return False
    if not first.scope.keys & second.scope.keys:
        return False
    return parse_timestamp(first.valid_from) <= parse_timestamp(second.expires_at) and parse_timestamp(
        second.valid_from
    ) <= parse_timestamp(first.expires_at)


def in_force(exception: ExceptionTerms, at: str) -> bool:
    """Whether ``exception`` holds at the time ``at``: from ``valid_from`` up to and including ``expires_at``."""
    return parse_timestamp(exception.valid_from) <= parse_timestamp(at) <= parse_timestamp(exception.expires_at)


def covers(exception: ExceptionTerms, assertion_id: str, keys: Collection[ScopeKey]) -> bool:
    """Whether ``exception`` is about ``assertion_id`` and covers one of ``keys``, the keys a result is matched by."""
    return exception.scope.assertion.id == assertion_id and not exception.scope.keys.isdisjoint(keys)


def exceptions_about(
    exceptions: Iterable[AnyException], assertion_id: str, keys: Collection[ScopeKey]
) -> list[AnyException]:
    """The exceptions about ``assertion_id`` that cover one of ``keys``, whatever their environment and times."""
    return [exception for exception in exceptions if covers(exception, assertion_id, keys)]


def exception_in_force(
    exceptions: Iterable[AnyException],
    assertion_id: str,
    keys: Collection[ScopeKey],
    environment: str | None,
    at: str,
) -> AnyException | None:
    """The exception that covers ``assertion_id`` for one of ``keys``, in ``environment``, at the time ``at``: at most
    one does for one key (``check_exception_list``). None when none does, and for a run that names no environment."""
    for exception in exceptions_about(exceptions, assertion_id, keys):
        if exception.scope.environment == environment and in_force(exception, at):
            return exception
    return None


def why_not_in_force(about: Iterable[ExceptionTerms], environment: str | None, at: str) -> NotInForceReason | None:
    """Why none of ``about``, the exceptions about a result's assertion and what it covers, covers it in
    ``environment`` at the time ``at``; None when one does. ``about`` is never empty: when nothing came close, the kind
    of scope says so in its own words."""
    if environment is None:
        return "run_names_no_environment"
    here = [exception for exception in about if exception.scope.environment == environment]
    if not here:
        return "for_another_environment"
    if any(in_force(exception, at) for exception in here):
        return None
    # Between two exceptions, the next one is not yet in force.
    if all(parse_timestamp(exception.expires_at) < parse_timestamp(at) for exception in here):
        return "expired"
    return "not_yet_in_force"
