"""The project file a record names as the source of something it states."""

from __future__ import annotations

from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.fields import Digest, ProjectPath

__all__ = ["DeclaredIn"]


class DeclaredIn(StrictModel):
    """A project file, by its path in the project and its digest: the file that declared a stage out of scope, or the
    file a stage read the groups of scanners it requires from."""

    path: ProjectPath
    """The path of the project file, relative to the project."""
    digest: Digest
    """The digest of the file's content."""
