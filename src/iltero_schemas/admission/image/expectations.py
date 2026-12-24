"""What an admission check expects of a build: the server that ran it, the organization it ran for, the repositories it
may have run in, and the checks it must have been required to make.

Every field is required and has no default, so a check never admits more than its operator wrote. ``None`` is written
explicitly where a field leaves a question open, and is never the same as an empty set. The models are read strictly
(unknown fields refused, a flag that is not a boolean refused), so a component reads its settings with them.
"""

from __future__ import annotations

from typing import Annotated

from pydantic import Field, StrictBool, field_validator

from iltero_schemas.canonical.common.encoding import digest_of
from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.bundle import MAX_BUNDLE_ASSERTIONS
from iltero_schemas.models.common.ci import CiSystem
from iltero_schemas.models.common.fields import Digest, Identifier, Uuid
from iltero_schemas.models.common.pipeline_definitions import (
    MAX_ALLOWED_PIPELINE_DEFINITIONS,
    AllowedPipelineDefinition,
)
from iltero_schemas.models.common.replacement import ServerName

__all__ = ["AdmissionExpectations", "AllowedSource", "MAX_ALLOWED_SOURCES", "NO_SOURCE_ALLOWED", "expectations_digest"]

NO_SOURCE_ALLOWED = "an admission check allows at least one source repository"
# The most repositories one check allows.
MAX_ALLOWED_SOURCES = 256


class AllowedSource(StrictModel):
    """A repository a build may have run in, named the way the CI system names it: the CI system, the instance of it
    (its host name, such as github.com) and the repository's id there, which does not change when the repository is
    renamed."""

    ci_provider: CiSystem
    """The continuous integration (CI) system the build's job ran on, such as ``github_actions``."""
    ci_instance: Identifier
    """The instance of the CI system that hosts the repository, named by its host name, such as ``github.com``."""
    repository_id: Identifier
    """The repository's id at the CI system, which stays the same when the repository is renamed."""

    @property
    def sort_key(self) -> tuple[str, str, str]:
        """The order a list of sources keeps: by CI system, instance and repository id."""
        return self.ci_provider, self.ci_instance, self.repository_id


class AdmissionExpectations(StrictModel):
    """What an admission check expects, every field required.

    ``server`` is the name of the server the run statement's key belongs to, and ``organization_id`` the organization
    the build ran for: one key signs the statements of every organization of a server. ``allowed_sources`` holds the
    repositories a build may have run in, at least one. ``allowed_pipeline_definitions`` holds the pipeline definitions
    the build's job may have run from; null, written explicitly, allows any definition of an allowed repository,
    and an empty set allows none. ``required_assertions`` holds the digests of the assertion documents the build must
    have been required to evaluate; null, written explicitly, expects none. ``require_policy_results_decided_again``
    asks that the server decided the build's policy results again and got the same ones.
    """

    server: ServerName
    """The host name of the server whose key must have signed the build's run statement, as the statement names
    it."""
    organization_id: Uuid
    """The id of the organization the build must have run for."""
    allowed_sources: Annotated[frozenset[AllowedSource], Field(max_length=MAX_ALLOWED_SOURCES)]
    """The repositories the build's job may have run in; at least one, at most 256."""
    allowed_pipeline_definitions: (
        Annotated[frozenset[AllowedPipelineDefinition], Field(max_length=MAX_ALLOWED_PIPELINE_DEFINITIONS)] | None
    )
    """The pipeline definitions the build's job may have run from; null allows any definition of an allowed
    repository, and an empty set allows none."""
    required_assertions: Annotated[frozenset[Digest], Field(max_length=MAX_BUNDLE_ASSERTIONS)] | None
    """The digests of the assertion documents the build's record must hold a plan-stage evaluation of; null expects
    none."""
    require_policy_results_decided_again: StrictBool
    """Whether the server must have decided the build's policy results again and reached the same ones."""

    @field_validator("allowed_sources")
    @classmethod
    def _at_least_one_source(cls, sources: frozenset[AllowedSource]) -> frozenset[AllowedSource]:
        if not sources:
            raise ValueError(NO_SOURCE_ALLOWED)
        return sources


def expectations_digest(expectations: AdmissionExpectations) -> str:
    """The digest of ``expectations`` as canonical JSON (RFC 8785), each set as a sorted list (sources by CI system,
    instance and repository id; pipeline definitions as ``AllowedPipelineDefinition.sort_key`` sorts them; assertion
    digests as text): what a decision says it was made against."""
    definitions = expectations.allowed_pipeline_definitions
    sources = sorted(expectations.allowed_sources, key=lambda each: each.sort_key)
    return digest_of(
        {
            "server": expectations.server,
            "organization_id": expectations.organization_id,
            "allowed_sources": [source.model_dump(mode="json") for source in sources],
            "allowed_pipeline_definitions": None
            if definitions is None
            else [entry.model_dump(mode="json") for entry in sorted(definitions, key=lambda each: each.sort_key)],
            "required_assertions": None
            if expectations.required_assertions is None
            else sorted(expectations.required_assertions),
            "require_policy_results_decided_again": expectations.require_policy_results_decided_again,
        }
    )
