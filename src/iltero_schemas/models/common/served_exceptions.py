"""``ServedExceptions``: the exceptions the server serves one stage of a run it opened.

A served exception (``ServedException``) says that an assertion does not have to hold for an environment and what its
scope names, between two times, why, who asked for it and who approved it in Iltero, and when, and the requester's own
reference, if they gave one. It names the assertion's document it was approved for by its digest. Its scope is one of
two kinds: resources, each by its address (``models.iac.resource_exceptions.ResourcesScope``), or findings of the
vulnerability scans of the builds of one source repository, or of the external images accepted from one image
repository (``models.image.vulnerability_exceptions.VulnerabilityFindingsScope``).

The server serves the exceptions in force for one stage of one run as this document. The stage keeps a copy of it and
names each failed result an exception covers (``ServedExceptionsUsed``), of the kind its scope covers
(``ExceptedFailure``). The result stays failed: an exception records an approved deviation beside it, never in its
place. A reader works out again which exception covers each failed result (``served_exception_for``) from the copy the
record keeps. That shows the record agrees with the copy it kept, not that the server served it: only the server
confirms that. The rules every exception follows are in ``models.common.exception_terms``.

The exception names who asked for it and who approved it by each one's Iltero user id in the organization
(``IlteroUser``), not by an account at an identity provider. Records identify people: an Iltero user id is the same
everywhere that organization's records name that user, and the record also names the run's own continuous integration
(CI) run and attempt. The contract checks that the two Iltero user ids differ: two Iltero users, which does not show
they are two people. The server says whether the requester and the approver are each the run's starter
(``requester_and_run_starter``, ``approver_and_run_starter``), or that it could not tell. The run's settings say whether
the server serves an exception whose approver is the run's starter, or whom it could not tell from the run's starter, or
refuses it (``RunSettings.exceptions_approved_by_the_run_starter``); the requester is never judged. The run's starter is
the account of the continuous integration system that started the run, not necessarily the author of the change, and
``same_user`` means the server links that account to this Iltero user. The server says nothing of who started a later
attempt of the run: the record's continuous integration run and attempt say that.

A record holds the exceptions the server served for its run: those in force, by its word, when the run opened, the
same for every attempt, at the stage its activity applies them at (``Activity.stage_that_applies_served_exceptions``):
the plan stage of a change made with an IaC tool, the pre-deploy stage of an image deploy. One approved or revoked later
changes only a new run. Each attempt still holds an exception to its own reference time.
"""

from __future__ import annotations

from collections.abc import Collection, Iterable
from dataclasses import dataclass
from typing import Annotated, Literal

from pydantic import AfterValidator, Field, model_validator

from iltero_schemas.models.common.base import API_VERSION as API_VERSION
from iltero_schemas.models.common.base import StageValue, StrictModel
from iltero_schemas.models.common.exception_terms import (
    ScopeKey,
    check_exception,
    check_exception_list,
    exception_in_force,
    exceptions_about,
    near_miss_exception,
    why_not_in_force,
)
from iltero_schemas.models.common.fields import (
    AssertionRef,
    Digest,
    Identifier,
    MemberPath,
    Timestamp,
    Uuid,
    parse_timestamp,
    plain_text,
)
from iltero_schemas.models.common.iltero_user import IlteroUser
from iltero_schemas.models.common.server_held_parts import MAX_SERVED_ITEMS, Text
from iltero_schemas.models.iac.resource_exceptions import (
    ExceptedResourceFailure,
    NoResourceExceptionReason,
    ResourcesScope,
)
from iltero_schemas.models.image.vulnerability_exceptions import (
    ExceptedFindingsFailure,
    NoFindingExceptionReason,
    VulnerabilityFindingsScope,
)

__all__ = [
    "ExceptedFailure",
    "KIND",
    "MAX_EXCEPTED_FAILURES",
    "MAX_SERVED_EXCEPTIONS_BYTES",
    "NoServedException",
    "NoServedExceptionReason",
    "SameAsRunStarter",
    "ServedException",
    "ServedExceptionScope",
    "ServedExceptions",
    "ServedExceptionsMetadata",
    "ServedExceptionsSpec",
    "ServedExceptionsUsed",
    "TRACKING_REFERENCE_MAX_LENGTH",
    "TrackingReference",
    "served_exception_for",
    "served_exception_or_near_miss",
    "sorted_excepted_failures",
]

KIND = "ServedExceptions"
# The most failed results a stage names as excepted: each is one failed event of the stage, so no more than a record
# holds events (``car.MAX_EVENTS``, which cannot be imported here).
MAX_EXCEPTED_FAILURES = 100_000
# The largest served exceptions document, in canonical JSON bytes: far more than the exceptions in force for one stage
# need, and bounded because a reader reads the stage's copy whole. The server serves none larger.
MAX_SERVED_EXCEPTIONS_BYTES = 16 * 1024 * 1024

# Why no served exception covers a failed result: a reason an exception of its kind gives, or one only a served
# exception gives. The one that covers the assertion and what the result is about was approved for another document of
# the assertion (another digest or version), or was approved after the stage's reference time.
NoServedExceptionReason = (
    NoResourceExceptionReason
    | NoFindingExceptionReason
    | Literal["approved_for_another_document_of_the_assertion", "approved_after_the_reference_time"]
)
# What a served exception covers, told apart by ``kind``.
ServedExceptionScope = Annotated[ResourcesScope | VulnerabilityFindingsScope, Field(discriminator="kind")]
# A failed result a served exception covers, of the kind its scope covers, told apart by ``kind``.
ExceptedFailure = Annotated[ExceptedResourceFailure | ExceptedFindingsFailure, Field(discriminator="kind")]


# The longest tracking reference, in characters: room for a ticket or change request number.
TRACKING_REFERENCE_MAX_LENGTH = 256


def _plain_reference(value: str) -> str:
    """``value`` when it is plain text with no whitespace at either end; raises ``ValueError`` otherwise."""
    if value.strip() != value:
        raise ValueError("must not start or end with whitespace, so a blank reference is refused too")
    return plain_text(value)


# The requester's own reference to a ticket or change request, as plain text.
TrackingReference = Annotated[
    str, Field(min_length=1, max_length=TRACKING_REFERENCE_MAX_LENGTH), AfterValidator(_plain_reference)
]

# Whether an Iltero user an exception names is the starter of the run it is served to (``ServedException``).
SameAsRunStarter = Literal["same_user", "different_users", "could_not_tell"]


class ServedException(StrictModel):
    """One exception approved in Iltero: an assertion waived for an environment and what its scope names, between two
    times, why, who asked for it, who approved it and when, and the requester's own reference, if they gave one."""

    id: Identifier
    """The identifier of the exception, each once in the document."""
    status: Literal["approved"]
    """Always ``approved``: the server serves only approved exceptions."""
    scope: ServedExceptionScope
    """What the exception covers: an assertion, never a built-in one, in one environment, for named resources or for
    findings of vulnerability scans, told apart by ``kind``."""
    valid_from: Timestamp
    """The time from which the exception is in force."""
    expires_at: Timestamp
    """The time at which the exception stops being in force: after it starts, and at most 365 days later."""
    requested_by: IlteroUser
    """The Iltero user who asked for the exception."""
    approved_by: IlteroUser
    """The Iltero user who approved the exception, never the Iltero user who asked for it."""
    approved_at: Timestamp
    """The time at which the exception was approved, no later than it expires."""
    requester_and_run_starter: SameAsRunStarter
    """Whether the requester is the run's starter, as the server found: ``same_user``; ``different_users``, only when
    the server linked both to Iltero users and they differ, which shows two Iltero users, not two people; or
    ``could_not_tell``, when it could not link them, which never means they differ. The requester is never judged:
    the person who asks is often the one who runs the change."""
    approver_and_run_starter: SameAsRunStarter
    """Whether the approver is the run's starter, as the server found: ``same_user``; ``different_users``, only when
    the server linked both to Iltero users and they differ, which shows two Iltero users, not two people; or
    ``could_not_tell``, when it could not link them, which never means they differ. The run's settings say whether the
    server serves an exception whose approver is the run's starter or could not be told apart from them."""
    reason: Text
    """The reason the exception was granted, as plain text a person wrote."""
    tracking_reference: TrackingReference | None
    """The reference the requester gave, to their own ticket or change request, with the request the approver
    approved; null when they gave none. Iltero does not check it against any ticketing system. It is kept in records,
    so it should hold no personal data. A reader shows it as given, as plain text, never as a link."""

    @model_validator(mode="after")
    def _follows_the_rules_of_a_served_exception(self) -> ServedException:
        check_exception(self)
        if parse_timestamp(self.approved_at) > parse_timestamp(self.expires_at):
            raise ValueError("an exception is approved no later than it expires")
        if self.requested_by.id == self.approved_by.id:
            raise ValueError("an exception is approved by someone other than who asked for it")
        return self


class ServedExceptionsMetadata(StrictModel):
    """The run and the stage the exceptions were served to."""

    run_id: Uuid
    """The identifier of the run the exceptions were served to."""
    stage: StageValue
    """The stage of the run the exceptions were served to."""


class ServedExceptionsSpec(StrictModel):
    """The exceptions in force for the stage, each id once, and at most one for an assertion, environment and resource
    or finding at any time, so the one that covers a result is never a choice. Empty when none is."""

    exceptions: Annotated[list[ServedException], Field(max_length=MAX_SERVED_ITEMS)]
    """The exceptions in force for the stage, each identifier once, and at most one covering an assertion, environment
    and resource or finding at any time; empty when none is."""

    @model_validator(mode="after")
    def _one_exception_at_a_time(self) -> ServedExceptionsSpec:
        check_exception_list(self.exceptions)
        found: dict[str, str] = {}
        for exception in self.exceptions:
            for person, finding in (
                (exception.requested_by.id, exception.requester_and_run_starter),
                (exception.approved_by.id, exception.approver_and_run_starter),
            ):
                if found.setdefault(person, finding) != finding:
                    raise ValueError(
                        "a run has one starter, so one Iltero user is found to be them, or not, in every exception"
                    )
        starters = {person for person, finding in found.items() if finding == "same_user"}
        if len(starters) > 1:
            raise ValueError("a run has one starter, so at most one Iltero user is found to be them")
        return self


class ServedExceptions(StrictModel):
    """The exceptions the server served one stage of a run."""

    api_version: Literal["iltero.com/v1"] = Field(alias="apiVersion")
    """Always ``iltero.com/v1``, the version of the document format."""
    kind: Literal["ServedExceptions"]
    """Always ``ServedExceptions``, which tells this document apart from the other kinds."""
    metadata: ServedExceptionsMetadata
    """The run and the stage the server served the exceptions to."""
    spec: ServedExceptionsSpec
    """The exceptions the server served the stage."""


@dataclass(frozen=True)
class NoServedException:
    """Why no served exception covers a failed result, and the exception a note about it names: the exception that came
    closest (``near_miss_exception``), whose environment and times the note shows; None when ``reason`` says that no
    exception was about the result."""

    reason: NoServedExceptionReason
    exception: ServedException | None


def served_exception_or_near_miss(
    exceptions: Iterable[ServedException],
    assertion: AssertionRef,
    keys: Collection[ScopeKey],
    environment: str | None,
    at: str,
    nothing_close: NoServedExceptionReason,
) -> ServedException | NoServedException:
    """The served exception that covers a failed result of ``assertion`` matched by ``keys`` (a resource, or a finding
    by its own id or its alias), in ``environment``, at the stage's reference time ``at``: one in force then, approved
    for that assertion's document (its id, version and digest) and approved no later than ``at``. Otherwise why none
    does, with the exception that came closest: ``nothing_close``, the reason of the result's kind, when none is about
    its assertion and keys; then the reasons any exception gives; then those only a served exception gives."""
    about = exceptions_about(exceptions, assertion.id, keys)
    if not about:
        return NoServedException(nothing_close, None)
    reason = why_not_in_force(about, environment, at)
    if reason is not None:
        return NoServedException(reason, near_miss_exception(about, reason, environment, at))
    found = exception_in_force(about, assertion.id, keys, environment, at)
    if found is None:
        raise AssertionError("why_not_in_force found an exception in force, so exception_in_force finds it too")
    if found.scope.assertion != assertion:
        return NoServedException("approved_for_another_document_of_the_assertion", found)
    if parse_timestamp(found.approved_at) > parse_timestamp(at):
        return NoServedException("approved_after_the_reference_time", found)
    return found


def served_exception_for(
    exceptions: Iterable[ServedException],
    assertion: AssertionRef,
    keys: Collection[ScopeKey],
    environment: str | None,
    at: str,
    nothing_close: NoServedExceptionReason,
) -> ServedException | NoServedExceptionReason:
    """``served_exception_or_near_miss``, giving only the reason when no served exception covers the result."""
    found = served_exception_or_near_miss(exceptions, assertion, keys, environment, at, nothing_close)
    return found.reason if isinstance(found, NoServedException) else found


class ServedExceptionsUsed(StrictModel):
    """The served exceptions a stage applied: the digest of the ``ServedExceptions`` document's canonical JSON, where
    the stage keeps those canonical bytes, and each failed result an exception covers.

    ``excepted_failures`` is sorted by assertion id, kind, resource and engine, each once; empty when no exception
    covers a failed result.
    """

    digest: Digest
    """The digest of the canonical JSON of the served exceptions document the stage applied."""
    copy_path: MemberPath
    """The path, relative to the record's directory, of the stage's copy of the served exceptions document, kept as
    its canonical JSON bytes."""
    excepted_failures: Annotated[list[ExceptedFailure], Field(max_length=MAX_EXCEPTED_FAILURES)]
    """The failed results a served exception covers, sorted by assertion id, kind, resource and engine, each once;
    empty when none is covered."""

    @model_validator(mode="after")
    def _sorted_each_once(self) -> ServedExceptionsUsed:
        keys = [failure.order for failure in self.excepted_failures]
        if keys != sorted(set(keys)):
            raise ValueError("excepted_failures is sorted by assertion id, kind, resource and engine, each once")
        return self


def sorted_excepted_failures(
    failures: Iterable[ExceptedResourceFailure | ExceptedFindingsFailure],
) -> list[ExceptedResourceFailure | ExceptedFindingsFailure]:
    """``failures`` in the order a stage lists them: by assertion id, kind, then the resource by scheme, value and unit
    (none for findings), then engine, each string by Unicode code point."""
    return sorted(failures, key=lambda failure: failure.order)
