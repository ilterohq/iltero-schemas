"""The checked content: what a record's change is about and its evaluations ran on, named by its digest.

Every evaluation names the checked content it read, so an evaluation of other
content cannot be added to a record. For an infrastructure change made with an
infrastructure-as-code (IaC) tool, the checked content is the plan, named by
the plan digest (``canonical.plan_digest``) and the version of the rule that
computed it. For a container image, it is the image, named by its repository
and its digest: the same image promoted to several environments is the same
checked content. For a runtime check, it is the resources deployed in one
environment as the check read them, named by the digest of the reading and by
the identities documents the reading was resolved against.
"""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import Field, model_validator

from iltero_schemas.canonical.iac.plan import check_plan_digest_version
from iltero_schemas.models.common.base import StrictModel, sorted_unique
from iltero_schemas.models.common.fields import Digest, Identifier, PlanDigest
from iltero_schemas.models.common.units_file import MAX_UNITS
from iltero_schemas.models.iac.tool_names import IacTool
from iltero_schemas.models.image.naming import ImageRepository

__all__ = [
    "CheckedContent",
    "CheckedDeployedResources",
    "CheckedImage",
    "CheckedPlan",
    "checked_deployed_resources",
    "checked_image",
    "checked_plan",
    "content_digest",
]


class CheckedPlan(StrictModel):
    """A plan, by its digest, the infrastructure as code (IaC) tool that wrote it, and the version of the tool's rule
    that computed the digest."""

    kind: Literal["plan"]
    """Always ``plan``, which tells a checked plan apart from a checked image or checked deployed resources."""
    digest: PlanDigest
    """The plan's digest under its tool's rule, which leaves out how the plan was rendered: in a tracked run, a
    hash-based message authentication code (HMAC-SHA256) made with the run's digest key; in a local run, the SHA-256
    digest of the redacted plan."""
    digest_version: Identifier
    """The version of the tool's rule that made the plan digest: a version of the rule made with the run's digest key
    for a digest made that way, of the rule over the redacted plan for any other."""
    tool: IacTool
    """The infrastructure as code (IaC) tool that wrote the plan, such as ``terraform``."""

    @model_validator(mode="after")
    def _version_is_the_tools(self) -> CheckedPlan:
        check_plan_digest_version(self.tool, self.digest_version, self.digest)
        return self


class CheckedImage(StrictModel):
    """A container image, by its repository and its digest."""

    kind: Literal["container_image"]
    """Always ``container_image``, which tells a checked image apart from a checked plan or checked deployed
    resources."""
    repository: ImageRepository
    """The repository the image is in."""
    digest: Digest
    """The image's digest: the digest of its index for an image of several platforms, or of its manifest for an image
    pushed as a single manifest."""


class CheckedDeployedResources(StrictModel):
    """The resources deployed in one environment, as a runtime check read them: by the digest of the reading, and by the
    digests of the applied identities documents the reading was resolved against, sorted, each once, at most one per
    unit of the environment and at most 64. A reading that names no identities document lists none."""

    kind: Literal["deployed_resources"]
    """Always ``deployed_resources``, which tells checked deployed resources apart from a checked plan or a checked
    image."""
    reading_digest: Digest
    """The digest of the redacted reading the runtime stage counted its resources from, which the stage keeps."""
    identities_digests: Annotated[list[Digest], Field(max_length=MAX_UNITS)]
    """The digests of the applied identities documents the reading was resolved against, at most one for each unit;
    sorted, each once; empty when the reading was resolved against none."""

    @model_validator(mode="after")
    def _sorted(self) -> CheckedDeployedResources:
        if not sorted_unique(self.identities_digests):
            raise ValueError("the identities documents a reading was resolved against are named sorted, each once")
        return self


# The content an evaluation names, told apart by ``kind``.
CheckedContent = Annotated[CheckedPlan | CheckedImage | CheckedDeployedResources, Field(discriminator="kind")]


def content_digest(content: CheckedContent) -> str | None:
    """The digest of a checked plan or image; None for deployed resources, which a postponed check never compares."""
    return None if isinstance(content, CheckedDeployedResources) else content.digest


def checked_plan(digest: str, digest_version: str, tool: IacTool) -> CheckedPlan:
    """The plan with the digest ``digest``, computed by version ``digest_version`` of ``tool``'s rule."""
    return CheckedPlan(kind="plan", digest=digest, digest_version=digest_version, tool=tool)


def checked_image(repository: str, digest: str) -> CheckedImage:
    """The image with the digest ``digest`` in ``repository``."""
    return CheckedImage(kind="container_image", repository=repository, digest=digest)


def checked_deployed_resources(reading_digest: str, identities_digests: list[str]) -> CheckedDeployedResources:
    """The deployed resources of the reading with the digest ``reading_digest``, resolved against the identities
    documents ``identities_digests`` names."""
    return CheckedDeployedResources(
        kind="deployed_resources", reading_digest=reading_digest, identities_digests=identities_digests
    )
