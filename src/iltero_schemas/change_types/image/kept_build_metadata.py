"""The build tool's metadata file an image build kept, checked against the record.

A build reads its tag and its commit from one Buildx metadata file of the pipeline's, kept exactly as given, which
the record names by ``image.tag_resolution.read_from_evidence_ref`` and ``build_commit.evidence_ref``.
``kept_build_metadata_problems`` reads the kept file (``KeptFiles.build_metadata``) and works out again, with
``build.check_build_metadata``, that it names the image's digest, its repository with the record's tag, and the
record's build commit, or no commit when the record names none.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from iltero_schemas.canonical import digest
from iltero_schemas.change_types.image.build import ImageBuild, check_build_metadata

if TYPE_CHECKING:
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.kept_files import KeptFiles

__all__ = ["METADATA_NOT_GIVEN", "build_metadata_reference", "kept_build_metadata_problems"]

METADATA_NOT_GIVEN = "names a build tool's metadata file that is not given, or one whose bytes have another digest"


def build_metadata_reference(build: ImageBuild) -> tuple[str, str] | None:
    """Where the record names the build tool's metadata file, and the register entry's id it names; None for a build
    that reads neither its tag nor its commit from one."""
    if build.build_commit is not None:
        return "change.build_commit.evidence_ref", build.build_commit.evidence_ref
    if build.image.tag_resolution is not None:
        return "change.image.tag_resolution.read_from_evidence_ref", build.image.tag_resolution.read_from_evidence_ref
    return None


def kept_build_metadata_problems(car: CAR, build: ImageBuild, files: KeptFiles) -> list[tuple[str, str]]:
    """The way the build tool's metadata file ``build`` names, as ``files.build_metadata`` holds it by its register
    digest, is missing or is not the build's, as (where, what) pairs: empty for a build that names no such file."""
    named = build_metadata_reference(build)
    if named is None:
        return []
    where, ref_id = named
    ref = next(ref for ref in car.evidence_refs if ref.ref_id == ref_id)
    data = files.build_metadata.get(ref.digest)
    # The size is compared first, so bytes of another size are never hashed.
    if data is None or len(data) != ref.size_bytes or digest(data) != ref.digest:
        return [(where, METADATA_NOT_GIVEN)]
    try:
        check_build_metadata(build, data)
    except ValueError as error:
        return [(where, str(error))]
    return []
