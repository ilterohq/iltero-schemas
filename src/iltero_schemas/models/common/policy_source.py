"""``PolicySource``: what a directory of hand-written policy claims to decide.

The assertion language covers what most rules need, and nothing more. A rule
that needs logic beyond it is written as a **custom policy source**: a
directory of ``.rego`` files with a policy source document saying, for each of them, which
assertion it decides, at which stage, and about what.

The assertion document stays out of it. A ``TechnicalAssertion`` describes a
rule in a language this project owns and can compile; a custom policy source
is code somebody else wrote. Mixing the two would put an engine's name inside
the one document that is meant to outlive any engine. So a policy entry
carries everything an assertion carries *except* the logic — the id, the
version, the stage and the target — and the ``.rego`` files carry the logic.

The difference matters at replay. A compiled rule is re-derived from the
assertion and refused if it differs; hand-written policy cannot be, so it
runs as the retained code and every record that holds one says so.
"""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import AfterValidator, Field, model_validator

from iltero_schemas.models.common.assertion import (
    CONTROL_CHARACTERS,
    ID_MAX_LENGTH,
    ID_PATTERN,
    TITLE_MAX_LENGTH,
    VERSION_MAX_LENGTH,
    VERSION_PATTERN,
    ProcessTarget,
    ResourceTarget,
    Stage,
    Target,
    check_target,
)
from iltero_schemas.models.common.assertion_id import change_type_of_id, check_assertion_id, check_project_id
from iltero_schemas.models.common.base import API_VERSION as API_VERSION
from iltero_schemas.models.common.base import StageValue, StrictModel
from iltero_schemas.models.common.fields import ProjectDocumentMetadata

__all__ = [
    "FILE_MAX_LENGTH",
    "FILE_PATTERN",
    "KIND",
    "MAX_POLICIES",
    "PolicyAssertion",
    "PolicyEntry",
    "PolicyFile",
    "PolicySource",
    "PolicySourceSpec",
]

KIND = "PolicySource"
# A file name inside the source directory: a plain name, no directory part, no escape.
FILE_PATTERN = r"^[A-Za-z0-9._-]+\.rego$"
FILE_MAX_LENGTH = 255
# More policies than a source has any reason to hold.
MAX_POLICIES = 512

PolicyFile = Annotated[str, Field(pattern=FILE_PATTERN, max_length=FILE_MAX_LENGTH)]


def _plain_title(value: str) -> str:
    """A title a person reads: not empty, and no character that could rewrite what they see."""
    if not value.strip():
        raise ValueError("must not be empty")
    if CONTROL_CHARACTERS.search(value):
        raise ValueError("must not contain control characters")
    return value


class PolicyAssertion(StrictModel):
    """Which assertion the policy decides, and which version of it this code is."""

    id: Annotated[str, Field(pattern=ID_PATTERN, max_length=ID_MAX_LENGTH)]
    """The id of the assertion the hand-written policy decides."""
    version: Annotated[str, Field(pattern=VERSION_PATTERN, max_length=VERSION_MAX_LENGTH)]
    """The version of the assertion the hand-written policy's code is."""


class PolicyEntry(StrictModel):
    """One policy: what it claims, what it decides, when, about what, and which files it is written in."""

    title: Annotated[str, Field(max_length=TITLE_MAX_LENGTH), AfterValidator(_plain_title)]
    """What the policy claims, in words, the way an assertion's title does."""
    assertion: PolicyAssertion
    """The assertion the policy decides, by id and version; the id is the project's own, never in Iltero's
    namespace."""
    stage: StageValue
    """The stage of the run at which the policy is evaluated, such as ``plan``; never ``runtime``."""
    target: Target
    """What the policy is about: the kind of subject it checks, such as a resource or a change."""
    file: PolicyFile
    """The name of the one ``.rego`` file in the source directory the policy is written in, with no directory
    part."""

    @model_validator(mode="after")
    def _the_combination_is_one_that_exists(self) -> PolicyEntry:
        # A hand-written policy names its change type in its assertion's id; its stage and target are checked for it.
        if isinstance(self.target, ProcessTarget) and self.target.resources is not None:
            raise ValueError("a hand-written policy names no resources: no compiler writes its scope guard")
        # A hand-written policy is a project's own: its assertion is never one of Iltero's.
        check_project_id(self.assertion.id)
        if self.stage is Stage.RUNTIME:
            raise ValueError(
                "a hand-written policy is never for the runtime stage: a runtime check runs no policy engine"
            )
        change_type = change_type_of_id(self.assertion.id)
        provider = self.target.resources[0].provider if isinstance(self.target, ResourceTarget) else None
        check_assertion_id(self.assertion.id, change_type, self.target.kind, provider)
        check_target(self.stage, self.target, change_type)
        return self


class PolicySourceSpec(StrictModel):
    """The policies of the directory, each assertion decided once per stage and each file written once."""

    policies: Annotated[list[PolicyEntry], Field(min_length=1, max_length=MAX_POLICIES)]
    """The policies of the source directory, at least one; each assertion is decided once per stage and each file is
    used once."""

    @model_validator(mode="after")
    def _each_assertion_is_decided_once(self) -> PolicySourceSpec:
        decided = [(entry.stage.value, entry.assertion.id) for entry in self.policies]
        if len(set(decided)) != len(decided):
            raise ValueError("two policies decide the same assertion at the same stage")
        written = [entry.file for entry in self.policies]
        if len(set(written)) != len(written):
            raise ValueError("two policies are written in the same file")
        return self


class PolicySource(StrictModel):
    """A directory of hand-written policy, read as a whole so its rules hold before any of it is loaded."""

    api_version: Literal["iltero.com/v1"] = Field(alias="apiVersion")
    """Always ``iltero.com/v1``, the version of the document format; written under the key ``apiVersion``."""
    kind: Literal["PolicySource"]
    """Always ``PolicySource``, which tells this document apart from the other kinds."""
    metadata: ProjectDocumentMetadata
    """The name the project gives the policy source."""
    spec: PolicySourceSpec
    """The policies the source directory holds."""
