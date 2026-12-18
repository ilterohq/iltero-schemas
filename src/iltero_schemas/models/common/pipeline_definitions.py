"""Pipeline definitions: the files a continuous integration (CI) system runs, such as a GitHub workflow or a GitLab CI
configuration, and the definitions an environment allows a run's job to come from.

A **pipeline definition** is named the way the CI system's identity token names it: the repository that holds the
file, by the name the token gives, the file's path from the repository's root, the Git reference it was read at (null
when the job pinned it to a commit), and the commit it was read at.

An **allowed pipeline definition** is one entry of an environment's list: a repository and a path, and exactly one of a
Git reference or a commit. A job's definition matches an entry when the repository and the path are the same and the
entry's reference, or its commit, is the definition's. A job started by a tag also matches the branch entry the server
names in the verified source's ``job_definition_admitted_by_protected_tag``, which must be one of the environment's
entries. An empty list allows no definition, and the starter assertion
``ILT.COMMON.CHANGE.SOURCE.JOB_RAN_FROM_AN_ALLOWED_PIPELINE_DEFINITION`` fails a job of an environment that lists none.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Annotated

from pydantic import AfterValidator, Field, model_validator

from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.fields import Commit, Identifier, ProjectPath

__all__ = [
    "AllowedPipelineDefinition",
    "AllowedPipelineDefinitions",
    "MAX_ALLOWED_PIPELINE_DEFINITIONS",
    "PipelineDefinition",
    "definition_allowed",
]

# More definitions than an environment's jobs come from.
MAX_ALLOWED_PIPELINE_DEFINITIONS = 256


class PipelineDefinition(StrictModel):
    """A pipeline definition as the CI system's identity token names it: its repository, its path from the
    repository's root, the Git reference it was read at (null when the job pinned it to a commit), and its commit."""

    repository: Identifier
    """The repository that holds the pipeline file, by the name the CI (continuous integration) system's identity
    token gives it."""
    path: ProjectPath
    """The path of the pipeline file from the repository's root."""
    ref: Identifier | None
    """The Git reference, such as a branch or tag, the file was read at; null when the job pinned it to a commit."""
    commit: Commit
    """The id of the commit the file was read at."""


class AllowedPipelineDefinition(StrictModel):
    """A pipeline definition an environment allows: a repository, a path from its root, and exactly one of a Git
    reference or a commit."""

    repository: Identifier
    """The repository that holds the allowed pipeline file, by the name the CI system's identity token gives it."""
    path: ProjectPath
    """The path of the allowed pipeline file from the repository's root."""
    ref: Identifier | None
    """The Git reference the file is allowed at; null when the entry names a commit instead."""
    commit: Commit | None
    """The commit the file is allowed at; null when the entry names a Git reference instead."""

    @model_validator(mode="after")
    def _one_ref_or_commit(self) -> AllowedPipelineDefinition:
        if (self.ref is None) == (self.commit is None):
            raise ValueError("an allowed pipeline definition names exactly one of a Git reference or a commit")
        return self

    @property
    def sort_key(self) -> tuple[str, str, str, str]:
        """The order a list of allowed definitions keeps: by repository, path, Git reference and commit, an absent
        reference or commit first."""
        return (self.repository, self.path, self.ref or "", self.commit or "")


def _sorted_each_once(entries: list[AllowedPipelineDefinition]) -> list[AllowedPipelineDefinition]:
    keys = [entry.sort_key for entry in entries]
    if any(earlier >= later for earlier, later in zip(keys, keys[1:], strict=False)):
        raise ValueError(
            "a list of allowed pipeline definitions is sorted by repository, path, Git reference and commit, each "
            "entry once"
        )
    return entries


# An environment's allowed pipeline definitions, sorted, each once; an empty list allows none.
AllowedPipelineDefinitions = Annotated[
    list[AllowedPipelineDefinition],
    Field(max_length=MAX_ALLOWED_PIPELINE_DEFINITIONS),
    AfterValidator(_sorted_each_once),
]


def definition_allowed(
    definition: PipelineDefinition,
    admitted_by_protected_tag: AllowedPipelineDefinition | None,
    entries: Iterable[AllowedPipelineDefinition],
) -> bool:
    """Whether a job's pipeline definition is one of ``entries``, as the starter assertion
    ``ILT.COMMON.CHANGE.SOURCE.JOB_RAN_FROM_AN_ALLOWED_PIPELINE_DEFINITION`` decides it: an entry of the same repository
    and path whose Git reference is the definition's, or whose commit is the definition's; or, for a definition the
    server admitted by a protected tag (``admitted_by_protected_tag``, an entry of the same repository and path), an
    entry of that repository and path at the admitted entry's Git reference. An empty list allows nothing."""
    same_file = [
        entry for entry in entries if (entry.repository, entry.path) == (definition.repository, definition.path)
    ]
    if any(
        (entry.ref is not None and entry.ref == definition.ref)
        or (entry.commit is not None and entry.commit == definition.commit)
        for entry in same_file
    ):
        return True
    admitted = admitted_by_protected_tag
    return (
        admitted is not None
        and (admitted.repository, admitted.path) == (definition.repository, definition.path)
        and any(entry.ref == admitted.ref for entry in same_file)
    )
