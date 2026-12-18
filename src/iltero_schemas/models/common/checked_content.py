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
    """A plan, by its digest and the IaC tool and version of the rule that computed it."""

    kind: Literal["plan"]
    digest: PlanDigest
    digest_version: Identifier
    tool: IacTool

    @model_validator(mode="after")
    def _version_is_the_tools(self) -> CheckedPlan:
        check_plan_digest_version(self.tool, self.digest_version, self.digest)
        return self


class CheckedImage(StrictModel):
    """A container image, by its repository and its digest: the index digest for an image of several platforms."""

    kind: Literal["container_image"]
    repository: ImageRepository
    digest: Digest


class CheckedDeployedResources(StrictModel):
    """The resources deployed in one environment, as a runtime check read them: by the digest of the reading, and by the
    digests of the applied identities documents the reading was resolved against, sorted, each once, at most one per
    unit of the environment (``MAX_UNITS``). A reading that names no identities document lists none."""

    kind: Literal["deployed_resources"]
    # The digest of the redacted reading the runtime stage counted its resources from, which the stage keeps.
    reading_digest: Digest
    identities_digests: Annotated[list[Digest], Field(max_length=MAX_UNITS)]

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
