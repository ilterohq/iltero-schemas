"""``ServedExceptions``: the exceptions the server serves one stage of a run it opened.

A served exception (``ServedException``) says that an assertion does not have to hold for an environment and what its
scope names, between two times, why, who asked for it and who approved it in Iltero, and when. It names the assertion's
document it was approved for by its digest. Its scope is one of two kinds: resources, each by its address
(``models.iac.resource_exceptions.ResourcesScope``), or findings of the vulnerability scans of the builds of one source
repository (``models.image.vulnerability_exceptions.VulnerabilityFindingsScope``).

The server serves the exceptions in force for one stage of one run as this document. The stage keeps a copy of it and
names each failed result an exception covers (``ServedExceptionsUsed``), of the kind its scope covers
(``ExceptedFailure``). The result stays failed: an exception records an approved deviation beside it, never in its
place. A reader works out again which exception covers each failed result (``served_exception_for``) from the copy the
record keeps. That shows the record agrees with the copy it kept, not that the server served it: only the server
confirms that. The rules every exception follows are in ``models.common.exception_terms``.

The exception names who asked for it and who approved it by the pseudonym Iltero issued each one's Iltero user
(``Pseudonym``), not by an account at an identity provider. Iltero keeps which user each pseudonym stands for; erasing
that removes Iltero's link only. A pseudonym is the same in every exception of that user, and the record also names the
run's own continuous integration (CI) run and attempt, so the person may still be identified without it. The contract
checks that the two pseudonyms differ: two Iltero users, which does not show they are two people. The server says
whether the requester and the approver are each the run's starter (``requester_and_run_starter``,
``approver_and_run_starter``), or that it could not tell. The run's starter is the account of the continuous
integration system that triggered the run, not necessarily the author of the change, and ``same_user`` means the
server links that account to this Iltero user. The server says nothing of who triggered a later attempt of the run:
the record's continuous integration run and attempt say that.

The server reads the exceptions in force when it opens a run and serves that one document to every attempt of the stage
its activity applies them at (``Activity.stage_that_applies_served_exceptions``): the plan stage of a change made with
an IaC tool, the pre-deploy stage of an image deploy. An exception approved after the run opened applies from a new run
of the pipeline. Each attempt still holds an exception to its own reference time.
"""

from __future__ import annotations

from collections.abc import Collection, Iterable
from typing import Annotated, Literal

from pydantic import Field, model_validator

from iltero_schemas.models.common.base import API_VERSION as API_VERSION
from iltero_schemas.models.common.base import StageValue, StrictModel
from iltero_schemas.models.common.exception_terms import (
    ScopeKey,
    check_exception,
    check_exception_list,
    exception_in_force,
    exceptions_about,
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
)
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


# Whether an Iltero user an exception names is the starter of the run it is served to (``ServedException``).
SameAsRunStarter = Literal["same_user", "different_users", "could_not_tell"]


class Pseudonym(StrictModel):
    """An Iltero user, by the pseudonym Iltero issued them for the organization: the same for one user in every
    exception of that organization, and unrelated to the same person's pseudonym in another. Iltero keeps which user it
    stands for."""

    provider: Literal["iltero_pseudonym"]
    id: Uuid


class ServedException(StrictModel):
    """One exception approved in Iltero: an assertion waived for an environment and what its scope names, between two
    times, why, who asked for it, who approved it and when."""

    id: Identifier
    status: Literal["approved"]
    scope: ServedExceptionScope
    valid_from: Timestamp
    expires_at: Timestamp
    requested_by: Pseudonym
    approved_by: Pseudonym
    approved_at: Timestamp
    # Whether the requester is the run's starter, as the server found: ``same_user``; ``different_users``,
    # only when the server linked both to Iltero users and they differ, which shows two Iltero users, not two people;
    # or ``could_not_tell``, when it could not link them, which never means they differ. A requester found to be the
    # run's starter is recorded, not refused: a reader judges it.
    requester_and_run_starter: SameAsRunStarter
    # The same for the approver. An approver found to be the run's starter is recorded, not refused, because the
    # exception was approved before the run opened; a reader judges it.
    approver_and_run_starter: SameAsRunStarter
    reason: Text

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
    stage: StageValue


class ServedExceptionsSpec(StrictModel):
    """The exceptions in force for the stage, each id once, and at most one for an assertion, environment and resource
    or finding at any time, so the one that covers a result is never a choice. Empty when none is."""

    exceptions: Annotated[list[ServedException], Field(max_length=MAX_SERVED_ITEMS)]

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
    kind: Literal["ServedExceptions"]
    metadata: ServedExceptionsMetadata
    spec: ServedExceptionsSpec


def served_exception_for(
    exceptions: Iterable[ServedException],
    assertion: AssertionRef,
    keys: Collection[ScopeKey],
    environment: str | None,
    at: str,
    nothing_close: NoServedExceptionReason,
) -> ServedException | NoServedExceptionReason:
    """The served exception that covers a failed result of ``assertion`` matched by ``keys`` (a resource, or a finding
    by its own id or its alias), in ``environment``, at the stage's reference time ``at``: one in force then, approved
    for that assertion's document (its id, version and digest) and approved no later than ``at``. Otherwise why none
    does: ``nothing_close``, the reason of the result's kind, when none is about its assertion and keys; then the
    reasons any exception gives; then those only a served exception gives."""
    about = exceptions_about(exceptions, assertion.id, keys)
    if not about:
        return nothing_close
    reason = why_not_in_force(about, environment, at)
    if reason is not None:
        return reason
    found = exception_in_force(about, assertion.id, keys, environment, at)
    if found is None:
        raise AssertionError("why_not_in_force found an exception in force, so exception_in_force finds it too")
    if found.scope.assertion != assertion:
        return "approved_for_another_document_of_the_assertion"
    if parse_timestamp(found.approved_at) > parse_timestamp(at):
        return "approved_after_the_reference_time"
    return found


class ServedExceptionsUsed(StrictModel):
    """The served exceptions a stage applied: the digest of the ``ServedExceptions`` document's canonical JSON, where
    the stage keeps those canonical bytes, and each failed result an exception covers.

    ``excepted_failures`` is sorted by assertion id, kind, resource and engine, each once; empty when no exception
    covers a failed result.
    """

    digest: Digest
    copy_path: MemberPath
    excepted_failures: Annotated[list[ExceptedFailure], Field(max_length=MAX_EXCEPTED_FAILURES)]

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
