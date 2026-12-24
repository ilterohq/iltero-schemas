"""The parts of a stage's coverage: the subjects in scope, the assertions required, and what was left out."""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import Field, model_validator

from iltero_schemas.canonical.common.encoding import digest_of
from iltero_schemas.models.common.base import StageValue, StrictModel
from iltero_schemas.models.common.coverage_gaps import IdentityReason
from iltero_schemas.models.common.fields import Address, Count, Digest, Identifier, RawText
from iltero_schemas.models.common.size_limits import MAX_RESOURCES

__all__ = [
    "AssertionsRequired",
    "Excluded",
    "ExclusionReason",
    "SubjectsInScope",
    "SubstitutedInput",
    "Truncated",
]

# Why a plan resource is left out of the subjects in scope: not managed by the configuration, a deposed object, a type
# that creates no object outside the tool, or an identity that was redacted or cannot be named.
ExclusionReason = Literal["not_managed", "deposed", "makes_no_outside_object", IdentityReason]


class Excluded(StrictModel):
    """A plan resource left out of the subjects in scope, by its index in the plan's resource list (``plan_index``)."""

    plan_index: Count
    """The position of the left-out resource in the plan's resource list, counted from 0."""
    id: RawText | None
    """The resource's address as the plan wrote it, null when it was redacted. An address that cannot be named is
    kept as written, whatever its characters."""
    reason: ExclusionReason
    """Why the resource was left out of the subjects in scope: ``not_managed``, the configuration does not manage it;
    ``deposed``, an object the tool replaced and still has to destroy; ``makes_no_outside_object``, a type that creates
    no object outside the tool; ``identity_redacted`` or ``identity_unnameable``, an identity that was redacted or
    cannot be named."""


class SubjectsInScope(StrictModel):
    """The subjects a stage's checks are counted against: how many (``value``), how they were counted
    (``counted_from``), the digest of the source they were counted from (``source_digest``), how many plan resources
    the plan removes (``removed_by_plan``) and which were left out (``excluded``)."""

    value: Count
    """How many subjects the stage's checks are counted against."""
    counted_from: Literal[
        "plan_resource_enumeration", "change_unit", "deployment_unit", "artifact_unit", "runtime_reading"
    ]
    """How the subjects were counted: ``plan_resource_enumeration``, each resource the plan names;
    ``change_unit``, the unit's one change; ``deployment_unit``, the unit's one deployment; ``artifact_unit``, the one
    artifact a build of the unit produced; ``runtime_reading``, each resource a runtime check's reading of the
    environment names."""
    source_digest: Digest
    """The digest of what the subjects were counted from, such as the plan, the change, the deployment or the
    runtime reading."""
    removed_by_plan: Count
    """How many of the plan's resources are gone after the change, such as those it deletes; they are not subjects
    in scope. 0 for a scope not counted from a plan."""
    excluded: Annotated[list[Excluded], Field(max_length=MAX_RESOURCES)]
    """The plan resources left out of the subjects in scope, each with its reason; each once, in the plan's order.
    Empty for a scope not counted from a plan."""

    @model_validator(mode="after")
    def _one_subject(self) -> SubjectsInScope:
        from_a_unit = self.counted_from not in ("plan_resource_enumeration", "runtime_reading")
        if from_a_unit and (self.value, self.removed_by_plan, self.excluded) != (1, 0, []):
            raise ValueError("a scope counted from a unit is that one subject, with nothing removed or excluded")
        if self.counted_from == "runtime_reading" and (self.removed_by_plan, self.excluded) != (0, []):
            raise ValueError("a scope counted from a runtime reading has nothing removed by a plan or excluded")
        indexes = [entry.plan_index for entry in self.excluded]
        if indexes != sorted(set(indexes)):
            raise ValueError("a plan resource is excluded once, for one reason, in the plan's order")
        return self

    def counts_one(self, part: StrictModel) -> bool:
        """Whether the scope counts one subject, ``part`` (a deployment or a drift check), by the digest of its JSON
        form."""
        return self.value == 1 and self.source_digest == digest_of(part.model_dump(mode="json", by_alias=True))


class AssertionsRequired(StrictModel):
    """The assertions a stage was required to evaluate, whether or not each was evaluated, and the digest of that set.

    ``project_files``: the set as the project's files gave it.
    ``server_pinned``: the assertions the server set for this stage of the run. The record's top level combines the
    stage digests by stage name.
    """

    value: Count
    """How many assertions the stage was required to evaluate; a record's combined coverage adds up its stages'."""
    origin: Literal["server_pinned", "project_files"]
    """Where the required set came from: ``server_pinned``, the assertions the server set for this stage of the run;
    ``project_files``, the project's own files. A record's combined coverage gives ``project_files`` when any stage's
    set came from the project's files."""
    required_assertion_digest: Digest
    """The digest of the set of required assertions, over each assertion's id, version and document digest; a
    record's combined coverage gives the digest of its stages' digests, by stage name."""


class Truncated(StrictModel):
    """Whether a stage's list of evaluations was cut short, with the limit and the reason when it was."""

    value: bool
    """Whether the stage's list of evaluations was cut short."""
    limit: Count | None
    """The number of evaluations the list was cut at; null when it was not cut short."""
    reason: Identifier | None
    """Why the list of evaluations was cut short; null when it was not."""


class SubstitutedInput(StrictModel):
    """An input the stage could not read, which its tool replaced with a placeholder value.

    ``upstream_state``: the state of a unit this one reads from, such as a remote state another unit wrote.
    ``source`` is the tool's address of the input (for Terraform, the module path and the data source, with no
    instance key). A stage lists its entries sorted by ``source``, by Unicode code point.
    A stage's own entries name no stage; a record's combined coverage names each entry's stage. The list is the
    writer's claim: an empty one does not show that no input was replaced.
    """

    kind: Literal["upstream_state"]
    """The kind of input that was replaced: ``upstream_state``, the state of another unit this one reads from, such
    as a remote state that unit wrote."""
    source: Address
    """The tool's address of the replaced input; for Terraform, the module path and the data source, with no
    instance key."""
    stage: StageValue | None
    """The stage the input was replaced in, in a record's combined coverage; null in a stage's own coverage."""
