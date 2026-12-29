"""The drift check: what two readings of a unit's deployed resources, taken after the deployment, found.

After the apply, the pipeline asks the infrastructure-as-code (IaC) tool to
read every resource its state holds back from the cloud, twice, without
changing anything (a refresh-only plan). A resource has drifted when a reading
finds it changed or gone since the apply wrote it. The second reading, the
latest, says what drifted. A resource that differed in the first reading but
not in the latest is listed apart, and the check does not say why. A resource
whose only difference is that the state held its tags as not set, and the
reading found them empty, is listed apart too and does not count as drifted:
the IaC tool can report this difference for a new resource without tags even
when nobody changed it. The check does not say why it appears. The readings are
at least ``minimum_interval_seconds`` apart, by the times the tool wrote into
each. Neither reading writes the state, so both compare the resources with the
state as it stands when the tool reads it: after the apply of a change, the
state the apply wrote.

The check keeps addresses only: no attribute value, and no copy of either
reading. The same pipeline took the apply and both readings, so the check
reports what that pipeline saw, and nothing about resources outside the state
or attributes the tool does not read back.

A post-verify evaluation input carries it as ``drift_check``, and the record
carries the same shape. A runtime check's record carries the readings alone
(``DriftReadings``), with the two lists that say where the unit's current state
differs from its applied identities document (``RuntimeDriftCheck``).
"""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import Field, model_validator

from iltero_schemas.models.common.base import StrictModel, sorted_unique
from iltero_schemas.models.common.fields import (
    NANOSECONDS_PER_SECOND,
    Address,
    Count,
    Digest,
    GivenFileDigest,
    Identifier,
    Timestamp,
    Uuid,
    nanoseconds_between,
    parse_timestamp,
)
from iltero_schemas.models.common.size_limits import MAX_RESOURCES
from iltero_schemas.models.iac.deployment import Deployment
from iltero_schemas.models.iac.tool_names import IacTool

__all__ = [
    "Difference",
    "DriftCheck",
    "DriftReadings",
    "DriftedResource",
    "MAX_MINIMUM_INTERVAL_SECONDS",
    "NO_DRIFT_CHECK_WITHOUT_THE_STATE",
    "RuntimeDriftCheck",
    "TOOLS_WITH_DRIFT_READER",
    "check_against_deployment",
    "read_no_earlier_than",
]

# The longest a reader accepts as the least time between the readings: a day, far longer than a settle time needs.
MAX_MINIMUM_INTERVAL_SECONDS = 86_400
# The IaC tools whose drift a pipeline can read back, so whose post-verify stage a record cannot call unsupported.
TOOLS_WITH_DRIFT_READER: frozenset[IacTool] = frozenset({"terraform"})
# How a resource differs from what the apply wrote: its values changed, or it is no longer there.
Difference = Literal["changed", "deleted"]


# A drift check reads back the resources the state after the apply named, so it needs that state.
NO_DRIFT_CHECK_WITHOUT_THE_STATE = (
    "post-verify needs the identities the state after the apply gives, and the state after the apply was not read"
)


class DriftedResource(StrictModel):
    """One resource of the state that differed from what the apply wrote in a reading, by its address."""

    address: Address
    """The address of the resource that differs from what the apply wrote."""
    difference: Difference
    """How the resource differs from what the apply wrote: ``changed``, its values changed, or ``deleted``, it is no
    longer there."""


class DriftReadings(StrictModel):
    """What two refresh-only readings of one unit's deployed resources found: the resources that differ from the unit's
    state as the infrastructure as code (IaC) tool held it when it read them."""

    tool: IacTool
    """The infrastructure as code (IaC) tool that made the readings."""
    tool_version: Identifier
    """The version of the infrastructure as code (IaC) tool that made the readings."""
    resources_read: Annotated[int, Field(ge=0, le=MAX_RESOURCES)]
    """How many managed resources the readings read: after a deployment, every resource the record's identities list;
    in a runtime check, the managed resources of the second reading's state plus those its drift lists as deleted."""
    first_reading_at: Timestamp
    """The time the tool wrote into the first reading."""
    second_reading_at: Timestamp
    """The time the tool wrote into the second reading, at least ``minimum_interval_seconds`` after the first."""
    first_reading_digest: GivenFileDigest | None
    """The digest of the first refresh-only plan as the tool wrote it, which the record never keeps: made with the
    run's digest key in a tracked run; null in a local run."""
    second_reading_digest: GivenFileDigest | None
    """The digest of the second refresh-only plan as the tool wrote it, which the record never keeps: made with the
    run's digest key in a tracked run; null in a local run. Present exactly when ``first_reading_digest`` is."""
    minimum_interval_seconds: Annotated[int, Field(gt=0, le=MAX_MINIMUM_INTERVAL_SECONDS)]
    """The least time, in seconds, the two readings had to be apart; at most one day."""
    differences: Annotated[list[DriftedResource], Field(max_length=MAX_RESOURCES)]
    """The resources the second reading, the latest, found changed or gone, without those in
    ``empty_tags_only_differences``; sorted by address, each once."""
    differences_count: Count
    """The number of entries in ``differences``, which an assertion can compare."""
    first_reading_only_differences: Annotated[list[DriftedResource], Field(max_length=MAX_RESOURCES)]
    """Each resource that was changed or gone in the first reading but not in the second, as the first reading found
    it; sorted by address, each once."""
    empty_tags_only_differences: Annotated[list[Address], Field(max_length=MAX_RESOURCES)]
    """The addresses of the resources whose only difference, in the latest reading that found one, is their tags, which
    the state held as not set and the reading found empty; sorted, each once. The infrastructure as code (IaC) tool
    lists them as changed, and the check does not count them in ``differences``. A resource is listed here only when
    every other value was compared and equal: one with a value that is unknown or redacted is in ``differences``. That
    nothing else differed is what the pipeline reports: the record keeps no reading to check it with. A resource may
    also be in ``first_reading_only_differences``, when the first reading found it changed or gone."""

    @model_validator(mode="after")
    def _consistent(self) -> DriftReadings:
        apart = nanoseconds_between(self.first_reading_at, self.second_reading_at)
        if apart < self.minimum_interval_seconds * NANOSECONDS_PER_SECOND:
            raise ValueError("the second reading is at least minimum_interval_seconds after the first")
        if not sorted_unique([resource.address for resource in self.differences]):
            raise ValueError("the differences are sorted by address and name each resource once")
        if self.differences_count != len(self.differences):
            raise ValueError("differences_count is the number of differences")
        if (self.first_reading_digest is None) != (self.second_reading_digest is None):
            raise ValueError("the drift check names the digests of both readings, or of neither")
        if self.first_reading_digest is not None and self.first_reading_digest == self.second_reading_digest:
            raise ValueError("the two readings are two refresh-only plans, so their digests differ")
        first_only = [resource.address for resource in self.first_reading_only_differences]
        if not sorted_unique(first_only):
            raise ValueError(
                "the differences in the first reading only are sorted by address and name each resource once"
            )
        if set(first_only) & {resource.address for resource in self.differences}:
            raise ValueError(
                "a resource the latest reading found changed or deleted is not listed as differing in the first only"
            )
        empty_tags_only = self.empty_tags_only_differences
        if not sorted_unique(empty_tags_only):
            raise ValueError("the resources that differ only by empty tags are sorted by address and named once")
        if set(empty_tags_only) & {resource.address for resource in self.differences}:
            raise ValueError("a resource that differs only by empty tags is not listed as changed or deleted")
        if len(self.addresses_that_differed()) > self.resources_read:
            raise ValueError("only a resource that was read can differ")
        return self

    def addresses_that_differed(self) -> set[str]:
        """The address of every resource a reading found different in any way."""
        listed = {resource.address for resource in [*self.differences, *self.first_reading_only_differences]}
        return listed | set(self.empty_tags_only_differences)


class DriftCheck(DriftReadings):
    """Two readings of one unit's deployed resources, for one run's change, and the resources that drifted."""

    run_id: Uuid
    """The id of the run this check was made for, so the check cannot be presented for another run."""
    change_digest: Digest
    """The digest of the change this check was made for."""


class RuntimeDriftCheck(DriftReadings):
    """A drift check a runtime check's record carries: the pipeline's claim of what two refresh-only readings found.

    They compare the deployed resources with the unit's current state, which may have moved since the applied
    identities document was recorded; the two lists say where the state and the document differ. At runtime
    ``resources_read`` is the number of addresses the readings read: the managed resources of the second reading's
    state, and the resources its drift lists as deleted. The readings say nothing about whether that state is the one a
    tracked change applied (a change written to the state outside a tracked change shows as no drift), nor about
    resources outside the state. The drift check is not tied to one run.
    """

    addresses_not_in_the_applied_identities: Annotated[list[Address], Field(max_length=MAX_RESOURCES)]
    """The addresses the readings read that the applied identities document does not list; sorted, each once."""
    addresses_not_in_the_state: Annotated[list[Address], Field(max_length=MAX_RESOURCES)]
    """The addresses the applied identities document lists that the second reading's state does not hold, so the
    readings did not read them; sorted, each once."""

    @model_validator(mode="after")
    def _lists_reconcile(self) -> RuntimeDriftCheck:
        not_listed = self.addresses_not_in_the_applied_identities
        not_read = self.addresses_not_in_the_state
        if not (sorted_unique(not_listed) and sorted_unique(not_read)):
            raise ValueError(
                "the addresses not in the applied identities and the addresses not in the state are each sorted and "
                "named once"
            )
        if set(not_listed) & set(not_read):
            raise ValueError(
                "an address is either read and not listed by the applied identities document, or listed and not read, "
                "never both"
            )
        if len(not_listed) > self.resources_read:
            raise ValueError("only a resource that was read can be missing from the applied identities document")
        return self


def read_no_earlier_than(reading_at: str, event_at: str) -> bool:
    """Whether a reading dated ``reading_at`` was taken no earlier than ``event_at``, at the reading's precision.

    An IaC tool may date a reading in whole seconds, from when it started (Terraform does), so a reading that starts
    in the second an event happened can be dated before the event's fraction of that second. A reading written without
    a fraction of a second is compared with the whole second the event fell in; one written with a fraction, even
    ``.000``, exactly.
    """
    reading, event = parse_timestamp(reading_at), parse_timestamp(event_at)
    return reading >= (event if "." in reading_at else (event[0], 0))


def check_against_deployment(check: DriftCheck, deployment: Deployment) -> None:
    """Raise ``ValueError`` unless ``check`` was read by the tool that applied ``deployment``, after the apply."""
    if check.tool != deployment.apply.source.tool:
        raise ValueError("the drift check was read by the IaC tool that applied the deployment")
    timing = deployment.apply.timing
    if timing is not None and not read_no_earlier_than(check.first_reading_at, timing.ended_at):
        raise ValueError("the drift check's first reading was taken no earlier than the second the apply ended in")
