"""What an exception about resources covers, and the failed result of a stage one covers.

An exception about resources (``ResourcesScope``, and a project's own ``LocalExceptionScope``) names each resource by
its address in the IaC tool's configuration, scoped by its unit, the identity the plan stage keys the subject by: a
resource being created has no cloud identity yet, and one that is replaced gets a new one. A failed result it covers
(``ExceptedResourceFailure``) names the resource the same way.

The rules every exception follows, whatever it covers, are in ``models.common.exception_terms``.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import TYPE_CHECKING, Annotated, Final, Literal

from pydantic import Field, model_validator

from iltero_schemas.models.common.assertion_id import change_type_of_id
from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.change_type import IAC_CHANGE_TYPE
from iltero_schemas.models.common.exception_terms import FailureOrder, NotInForceReason, ScopeKey
from iltero_schemas.models.common.fields import AssertionRef, Identifier, Identity
from iltero_schemas.models.common.server_held_parts import Engine
from iltero_schemas.models.common.subjects import ADDRESS_IDENTITY_SCHEMES

if TYPE_CHECKING:
    from iltero_schemas.models.common.event import AssuranceEvent

__all__ = [
    "ExceptedResourceFailure",
    "MAX_EXCEPTION_RESOURCES",
    "NO_EXCEPTION_FOR_THE_ASSERTION_AND_RESOURCE",
    "NoResourceExceptionReason",
    "RESOURCES_KIND",
    "ResourcesScope",
    "check_an_iac_assertion",
    "check_named_by_their_addresses",
    "named_by_its_address",
    "resource_scope_key",
]

# The kind of scope, and of excepted failure, about resources.
RESOURCES_KIND: Final = "resources"
# The most resources one exception covers.
MAX_EXCEPTION_RESOURCES = 256
# Why no exception about resources covers a result when none is about its assertion and resource: nothing came close.
NO_EXCEPTION_FOR_THE_ASSERTION_AND_RESOURCE: Final = "no_exception_for_the_assertion_and_resource"
NoResourceExceptionReason = Literal["no_exception_for_the_assertion_and_resource"] | NotInForceReason


def named_by_its_address(identity: Identity) -> bool:
    """Whether ``identity`` names a resource by its address in the IaC tool's configuration, scoped by its unit and
    nothing else: the identity an exception names a resource by."""
    return (
        identity.scheme in ADDRESS_IDENTITY_SCHEMES and identity.scope is not None and set(identity.scope) == {"unit"}
    )


def check_named_by_their_addresses(resources: Iterable[Identity]) -> None:
    """Raise ``ValueError`` unless an exception names each of ``resources`` by its address, scoped by its unit."""
    if not all(named_by_its_address(resource) for resource in resources):
        raise ValueError("an exception names each resource by its address, scoped by its unit and nothing else")


def check_an_iac_assertion(assertion_id: str) -> None:
    """Raise ``ValueError`` unless ``assertion_id`` names an assertion about a change made with an IaC tool: an
    exception about resources is never about an assertion of another change type, or of every change type."""
    try:
        change_type = change_type_of_id(assertion_id)
    except ValueError:
        change_type = None
    if change_type != IAC_CHANGE_TYPE:
        raise ValueError(
            "an exception about resources names an assertion of a change made with an IaC tool: its id's second "
            "segment is IAC"
        )


def _resource_key(identity: Identity) -> tuple[str, str, tuple[tuple[str, str], ...] | None]:
    """What tells one resource from another: the scheme, value and scope of the identity naming it."""
    scope = None if identity.scope is None else tuple(sorted(identity.scope.items()))
    return (identity.scheme, identity.value, scope)


def resource_scope_key(identity: Identity) -> ScopeKey:
    """What an exception about resources covers of the resource ``identity`` names, told apart from what an exception of
    another kind covers."""
    return (RESOURCES_KIND, _resource_key(identity))


class ResourcesScope(StrictModel):
    """What a served exception about resources covers: one assertion's document, in one environment, for the resources
    it names, each by its address, scoped by its unit.

    ``kind`` names the shape: an exception about resources. Another kind of scope is a shape of its own.
    """

    kind: Literal["resources"]
    """Always ``resources``, which tells this scope apart from other kinds of exception scope."""
    assertion: AssertionRef
    """The assertion document the exception covers, by its id, version and digest; always an infrastructure as code
    (IaC) assertion."""
    environment: Identifier
    """The name of the environment the exception covers."""
    resources: Annotated[list[Identity], Field(min_length=1, max_length=MAX_EXCEPTION_RESOURCES)]
    """The resources the exception covers, each named by its address scoped by its unit; at least one."""

    @model_validator(mode="after")
    def _named_by_their_addresses(self) -> ResourcesScope:
        check_an_iac_assertion(self.assertion.id)
        check_named_by_their_addresses(self.resources)
        return self

    @property
    def keys(self) -> frozenset[ScopeKey]:
        """What the exception covers: each resource it names."""
        return frozenset(resource_scope_key(resource) for resource in self.resources)


class ExceptedResourceFailure(StrictModel):
    """A failed result of the stage about a resource that a served exception covers: the assertion, the resource, the
    evaluator that gave it (together, the one event they name) and the exception."""

    kind: Literal["resources"]
    """Always ``resources``, which tells a failed result about a resource apart from other kinds."""
    assertion: AssertionRef
    """The assertion whose result failed, by its id, version and digest."""
    resource: Identity
    """The resource the failed result is about, named by its address scoped by its unit."""
    engine: Engine
    """The evaluator that gave the failed result: ``opa`` for the Open Policy Agent (OPA) evaluator, or the scanner
    that decided it."""
    exception_id: Identifier
    """The id of the served exception that covers the failed result."""

    @model_validator(mode="after")
    def _named_by_its_address(self) -> ExceptedResourceFailure:
        if not named_by_its_address(self.resource):
            raise ValueError("an excepted failed result names its resource by its address, scoped by its unit")
        return self

    @property
    def order(self) -> FailureOrder:
        """Where the failure stands among those a stage names: by assertion id, kind, resource, then engine."""
        scheme, value, scope = _resource_key(self.resource)
        return (self.assertion.id, self.kind, (scheme, value, scope or ()), self.engine)

    @property
    def exception_ids(self) -> frozenset[str]:
        """The exception that covers the failure."""
        return frozenset({self.exception_id})

    def names_event(self, event: AssuranceEvent) -> bool:
        """Whether ``event`` is the result the failure names: its assertion, engine and one of its subject's
        identities."""
        return (
            event.assertion == self.assertion
            and event.engine == self.engine
            and any(_resource_key(identity) == _resource_key(self.resource) for identity in event.subject.identities)
        )
