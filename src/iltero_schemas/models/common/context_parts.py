"""The parts of an ``AssuranceContext`` (``models.common.context``): who ran the evaluation, for which organization,
the source and its commit, the subject, the proposed change and its plan, and a resource as the plan shows it.

A resource is named by its address in the configuration of the infrastructure-as-code (IaC) tool. The resources that
refer to it (``resource.related``) are embedded as the plan adapter observed them. A related resource's ``resource`` is
null when its values were not carried; an evaluation that reads through it is ``unknown``.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Annotated, Any, Literal

from pydantic import (
    ConfigDict,
    Field,
    model_validator,
)

from iltero_schemas.canonical.iac.plan import check_plan_digest_version
from iltero_schemas.categories import UNCATEGORIZED
from iltero_schemas.categories.common.shipped import ResourceCategoriesDigest
from iltero_schemas.categories.common.table import CategoryTable
from iltero_schemas.models.common.assertion import ProviderName
from iltero_schemas.models.common.base import API_VERSION as API_VERSION
from iltero_schemas.models.common.base import StageValue, StrictModel, TargetKindValue
from iltero_schemas.models.common.change_type import (
    ActivityName,
)
from iltero_schemas.models.common.fields import (
    MAX_SUBJECT_IDENTITIES,
    Action,
    Address,
    ArtifactDigestSource,
    AssertionKey,
    Commit,
    Digest,
    Identifier,
    Identity,
    PlanDigest,
    Timestamp,
    Uuid,
    check_artifact_digest,
)
from iltero_schemas.models.common.pipeline_definitions import AllowedPipelineDefinitions
from iltero_schemas.models.common.redaction import MaybeRedacted, MaybeRedactedAddress
from iltero_schemas.models.common.unknown_markers import NotReported, NotSuppliedByTheServer
from iltero_schemas.models.iac.tool_names import IacTool
from iltero_schemas.models.iac.tools.variants import (
    RelatedToolData,
    ResourceToolData,
    check_arguments_left_out,
    check_arguments_that_refer_to_a_resource,
    check_related_names,
    check_tool_data,
)

__all__ = [
    "CommitRef",
    "Environment",
    "EvaluationRun",
    "GitRef",
    "Identified",
    "Named",
    "OrganizationScope",
    "Plan",
    "PlanResource",
    "ProposedChange",
    "RelatedResource",
    "Relation",
    "ResourceIndexEntry",
    "ResourceTypeNotReviewed",
    "RunRef",
    "Source",
    "Subject",
    "check_categories",
]

Relation = Literal["attached_to", "member_of", "targets", "configures"]


class Named(StrictModel):
    """Something known by its name."""

    name: Identifier
    """The name the thing is known by."""


class Identified(StrictModel):
    """Something known by its id."""

    id: Identifier
    """The identifier the thing is known by."""


class EvaluationRun(StrictModel):
    """An evaluation run: its id, the activity and stage it belongs to, its time by the clock of the machine the stage
    ran on, and the assertion."""

    id: Identifier
    """The id every evaluation of the stage run shares; the Iltero CLI writes the id of the run."""
    activity: ActivityName
    """The name of the activity the evaluation belongs to, the kind of work recorded, such as ``iac_change``."""
    stage: StageValue
    """The stage the evaluation belongs to, such as ``plan`` or ``post_deploy``."""
    timestamp: Timestamp
    """The time of the stage run, by the clock of the machine the stage ran on; every evaluation of the stage shares
    it."""
    assertion: AssertionKey
    """The assertion the evaluation runs, by id and version."""


class RunRef(StrictModel):
    """The run an input belongs to, by Iltero's run id."""

    id: Uuid
    """The id of the run the input belongs to, a universally unique identifier (UUID)."""


class Environment(StrictModel):
    """The environment the change is for: its name, whether the policy it runs under treats it as production, and the
    pipeline definitions it allows a run's job to come from (each a repository, a file's path, and a Git reference or a
    commit; an empty list allows none).

    ``production`` and ``allowed_pipeline_definitions`` come from the server's policy for the environment; a local run
    cannot know them, so both hold the unknown marker and a condition that reads one is ``unknown``, never false.
    """

    name: Identifier
    """The name of the environment the change is for."""
    production: bool | NotSuppliedByTheServer
    """Whether the server's policy treats the environment as production; the unknown marker in a local run, and a
    condition that reads it is then ``unknown``."""
    allowed_pipeline_definitions: AllowedPipelineDefinitions | NotSuppliedByTheServer
    """The pipeline definitions the environment allows a run's job to come from, where an empty list allows none; the
    unknown marker in a local run."""

    @model_validator(mode="after")
    def _both_from_the_server(self) -> Environment:
        if isinstance(self.production, NotSuppliedByTheServer) != isinstance(
            self.allowed_pipeline_definitions, NotSuppliedByTheServer
        ):
            raise ValueError(
                "an environment's allowed pipeline definitions hold the unknown marker exactly when its production "
                "flag does: both come from the server"
            )
        return self


class OrganizationScope(StrictModel):
    """Organizational scope; a part is null when the run has none, such as a run not opened under a workspace."""

    organization: Identified | None = None
    """The organization the run belongs to, or null when the run has none."""
    workspace: Identified | None = None
    """The workspace the run belongs to, or null when the run was not opened under a workspace."""
    environment: Environment | None = None
    """The environment the change is for, or null when the run has none."""


class CommitRef(StrictModel):
    """A reference to one commit by its hash."""

    sha: Commit
    """The hash of the commit."""


class GitRef(StrictModel):
    """A branch or a tag, by type and name."""

    type: Literal["branch", "tag"]
    """Whether the reference is a ``branch`` or a ``tag``."""
    name: Identifier
    """The name of the branch or tag."""


class Source(StrictModel):
    """The code the change comes from.

    The commit is always known. ``repository`` is null for a checkout with no remote, ``ref`` for a detached head, and
    ``pull_request`` for a run outside a pull request; a run on a developer's machine is never one. A record of a
    tracked run always names its repository.
    """

    vcs: Literal["git"]
    """Always ``git``, the version control system the code comes from."""
    commit: CommitRef
    """The commit the change comes from, which is always known."""
    repository: Named | None = None
    """The repository the code comes from, by name; null for a checkout with no remote."""
    ref: GitRef | None = None
    """The branch or tag the code was checked out from, or null for a detached head (a checkout of a commit that is
    on no branch)."""
    pull_request: Identified | None = None
    """The pull request the run is for, or null for a run outside a pull request."""


class Subject(StrictModel):
    """What the evaluation is about: its key, and every identity known for it."""

    kind: TargetKindValue
    """The kind of thing the evaluation is about: ``resource``, ``change``, ``deployment``, ``assurance`` or
    ``artifact``."""
    key: Digest
    """The subject's key: the digest of its kind and its local identity, such as a resource's address in its unit, so
    one subject has one key in every record."""
    identities: Annotated[list[Identity], Field(min_length=1, max_length=MAX_SUBJECT_IDENTITIES)]
    """Every identity known for the subject, at least one, including its local identity."""


class ResourceTypeNotReviewed(StrictModel):
    """What stands in place of a resource's category when nobody has reviewed its type: an evaluation that reads it is
    unknown."""

    model_config = ConfigDict(serialize_by_alias=True)

    unknown: Literal[True] = Field(alias="__unknown")
    """Always true, written under the key ``__unknown``, which tells this marker apart from a value: it stands for
    the category of a resource whose type nobody has reviewed."""
    reason: Literal["resource_type_not_reviewed"]
    """Always ``resource_type_not_reviewed``: the contract's table does not hold the resource type."""


class ResourceIndexEntry(StrictModel):
    """One line of the plan's table of contents: which resource, of which type and category, planned to do what.

    ``provider`` is the provider's short name (``aws``). ``category`` is the category the contract's table for the
    plan's tool gives the type; ``uncategorized`` for a type reviewed as being in none; the unknown marker for a type
    nobody has reviewed; null exactly for a provider with no categories.
    """

    id: Address
    """The resource's address in the configuration of the infrastructure as code (IaC) tool, such as
    ``aws_s3_bucket.logs``."""
    provider: ProviderName
    """The short name of the provider the resource comes from, such as ``aws``."""
    type: Identifier
    """The resource type the tool gives the resource, such as ``aws_s3_bucket``."""
    category: Identifier | ResourceTypeNotReviewed | None
    """The category the contract's table for the plan's tool gives the resource type, such as ``s3_bucket``;
    ``uncategorized`` for a type that was reviewed and is in no category; the unknown marker for a type nobody has
    reviewed; null for a provider that has no categories."""

    action: Action
    """What the plan does to the resource, such as ``create``, ``update`` or ``delete``."""
    module: Address | None
    """The address of the module the resource sits in, such as ``module.network``; null when it is not in a module."""


def check_categories(
    categories: CategoryTable, tool: IacTool, entries: Sequence[ResourceIndexEntry | PlanResource]
) -> None:
    """Raise ``ValueError`` unless every entry names the category ``categories``, the resource categories the input was
    written with, give its type as ``tool`` declares it."""
    for entry in entries:
        named = categories.category_of(tool, entry.provider, entry.type)
        if entry.provider not in categories.categories:
            valid = entry.category is None
        elif categories.is_uncategorized(tool, entry.provider, entry.type):
            valid = entry.category == UNCATEGORIZED
        elif named is None:
            valid = isinstance(entry.category, ResourceTypeNotReviewed)
        else:
            valid = entry.category == named
        if not valid:
            raise ValueError(f"every entry names the category the {tool} table gives its type")


class ProposedChange(StrictModel):
    """The proposed change: the resources it touches, and its change digest, the digest of its change type, its unit,
    the input's environment and its unit's plan, which an approval binds to."""

    resources: list[ResourceIndexEntry]
    """The resources the proposed change touches, one entry for each."""
    digest: Digest
    """The change digest: the digest of the change type, the unit, the environment and the plan, which an approval binds
    to."""


class Plan(StrictModel):
    """The plan artifact: its digests, what the infrastructure as code (IaC) tool said about it, and every resource it
    covers."""

    tool: IacTool
    """The infrastructure as code (IaC) tool that wrote the plan."""
    format_version: Identifier
    """The version of the plan format the tool wrote, as the plan names it."""
    tool_version: Identifier | NotReported
    """The version of the tool that wrote the plan, or the not-reported marker when the plan does not say."""
    digest: PlanDigest
    """The plan's digest under its tool's rule, which leaves out how the plan was rendered: in a tracked run, a
    hash-based message authentication code (HMAC-SHA256) made with the run's digest key; in a local run, the SHA-256
    digest of the redacted plan."""
    digest_version: Identifier
    """The version of the tool's rule that made the plan digest: a version of the rule made with the run's digest key
    for a digest made that way, of the rule over the redacted plan for any other."""
    artifact_digest: Digest | None
    """The digest of the saved plan file; null when no saved plan was given."""
    artifact_digest_source: ArtifactDigestSource
    """Where the saved plan file's digest comes from: ``saved_plan``, a saved plan file was given; ``not_provided``,
    none was, and the digest is null."""
    source_commit: Commit
    """The commit the plan was made from, which is the source's commit."""
    resource_categories_digest: ResourceCategoriesDigest
    """The digest of the resource categories of the contract release the resources' categories are from: the categories
    a check may name, the category of each resource type, and the types reviewed as being in no category."""
    complete: bool | NotReported
    """Whether the tool says the plan is complete, or the not-reported marker when the tool's plan format has no such
    flag."""
    applyable: bool | NotReported
    """Whether the tool says the plan can be applied, or the not-reported marker when the plan does not say."""
    resources: list[ResourceIndexEntry]
    """Every resource the plan covers, one entry for each."""

    @model_validator(mode="after")
    def _artifact_digest_has_its_source(self) -> Plan:
        check_artifact_digest(self.artifact_digest, self.artifact_digest_source)
        return self

    @model_validator(mode="after")
    def _digest_version_is_the_tools(self) -> Plan:
        check_plan_digest_version(self.tool, self.digest_version, self.digest)
        return self


class RelatedResource(StrictModel):
    """Another resource that refers to this one, with its values as planned, or null when they were not carried."""

    address: MaybeRedactedAddress
    """The address of the related resource, or the redacted marker when it was hidden."""
    type: MaybeRedacted
    """The type of the related resource, or the redacted marker when it was hidden."""
    relation: Relation
    """How the related resource refers to this one: ``attached_to``, ``member_of``, ``targets`` or ``configures``.
    ``configures`` is given when the related resource's type name is this resource's type name followed by an underscore
    and more, such as ``aws_s3_bucket_public_access_block`` for ``aws_s3_bucket``, unless its attributes show that it
    refers to another resource of this type instead."""
    via: list[MaybeRedacted]
    """Where the reference is written in the related resource: the attributes that hold it, or ``count``, ``for_each``,
    ``depends_on``, ``provisioner`` or ``module``; the redacted marker for each one that was hidden. An attribute
    that takes the reference through a module input is listed by its own name. One that takes it through ``each.key`` or
    ``each.value`` is listed beside ``for_each``, or beside ``module`` when the ``for_each`` is on a module call.
    ``module`` stands for a module call's ``depends_on``, ``count`` or ``for_each``. An attribute the
    plan's tool is known to name a resource with, such as an S3 bucket's name, is listed when its known value is this
    resource's name, even when it holds no reference. One whose known value shows that it names another resource is not
    listed, nor is one whose value after the change the plan shows while this resource's own name is known only after
    the deployment. A resource the plan removes is judged by its values before, and is listed also when it holds the
    name this resource had before the change."""
    resource: dict[str, Any] | None
    """The related resource's planned values, or null when its values were not carried; an evaluation that reads through
    it is then ``unknown``."""
    tool_data: RelatedToolData
    """What only the plan's tool says about how the reference was matched, such as whether the plan shows that it names
    this resource; told apart by ``tool``."""


class PlanResource(StrictModel):
    """One managed resource as the plan describes it, values before and after, with the resources that refer to it."""

    id: Address
    """The resource's address in the configuration of the infrastructure as code (IaC) tool, such as
    ``aws_s3_bucket.logs``."""
    provider: ProviderName
    """The short name of the provider the resource comes from, such as ``aws``."""
    type: Identifier
    """The resource type the tool gives the resource, such as ``aws_s3_bucket``."""
    category: Identifier | ResourceTypeNotReviewed | None
    """The category the contract's table for the plan's tool gives the resource type, such as ``s3_bucket``;
    ``uncategorized`` for a type that was reviewed and is in no category; the unknown marker for a type nobody has
    reviewed; null for a provider that has no categories."""
    name: MaybeRedacted
    """The resource's name, or the redacted marker when it was hidden."""
    module: Address | None
    """The address of the module the resource sits in, such as ``module.network``; null when it is not in a module."""
    action: Action
    """What the plan does to the resource, such as ``create``, ``update`` or ``delete``."""
    before: Any
    """The resource's values before the plan is applied."""
    after: Any
    """The resource's values as the plan has them after it is applied."""
    related: list[RelatedResource]
    """The other resources that refer to this one, as the plan's tool adapter found them."""
    tool_data: ResourceToolData
    """What only the tool that planned the resource says about it, such as why it is replaced; told apart by
    ``tool``."""

    @model_validator(mode="after")
    def _related_data_of_its_tool(self) -> PlanResource:
        check_tool_data(self.tool_data.tool, [related.tool_data for related in self.related], "related.tool_data")
        return self

    @model_validator(mode="after")
    def _arguments_left_out_are_unknown(self) -> PlanResource:
        check_arguments_left_out(self.tool_data, self.type, self.action, self.after)
        return self

    @model_validator(mode="after")
    def _arguments_that_refer_to_a_resource_are_unknown(self) -> PlanResource:
        check_arguments_that_refer_to_a_resource(self.tool_data, self.action, self.after)
        return self

    @model_validator(mode="after")
    def _related_names_agree(self) -> PlanResource:
        planned = self.after if self.after is not None else self.before
        for related in self.related:
            if isinstance(related.type, str) and related.resource is not None:
                after = related.resource.get("after")
                values = after if after is not None else related.resource.get("before")
                check_related_names(
                    self.tool_data.tool,
                    (self.type, planned),
                    (related.type, values),
                    related.via,
                    before=self.before,
                    related_is_removed=after is None,
                )
        return self
