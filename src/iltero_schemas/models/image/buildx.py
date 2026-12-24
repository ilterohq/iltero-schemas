"""What a Docker Buildx metadata file says about a build: the image it pushed, and the commit BuildKit built it from.

``docker buildx build --metadata-file`` writes the digest of the image it
pushed (``containerimage.digest``) and, unless provenance is turned off, a
summary of the build's provenance (``buildx.build.provenance``). For a build
whose context is a Git repository URL, BuildKit fetched the commit itself and
names it there (``invocation.configSource.digest.sha1``). For a build whose
context is a local directory, the file names no commit: BuildKit records the
local checkout's revision only in the full provenance it pushes with the
image. An image label, such as ``org.opencontainers.image.revision``, is the
pipeline's own text and is never read as the build's commit.

The file is the pipeline's, unsigned; the commit read from it is what BuildKit
wrote there, not a commit anyone verified.
"""

from __future__ import annotations

import re
from typing import NamedTuple

from iltero_schemas.models.common.fields import DIGEST_PATTERN, GIT_OBJECT_ID_PATTERN
from iltero_schemas.models.common.nested_value import value_at
from iltero_schemas.models.common.strict_json import strict_json
from iltero_schemas.models.image.build_secrets import METADATA_SECRET_IDS_KEYS, check_build_secret_ids

__all__ = ["BuildMetadata", "MAX_METADATA_BYTES", "build_metadata_of"]

# The keys Buildx writes in its metadata file.
_IMAGE_DIGEST = "containerimage.digest"
_DESCRIPTOR = "containerimage.descriptor"
_IMAGE_NAMES = "image.name"
_PROVENANCE = "buildx.build.provenance"
# Larger than any metadata file Buildx writes, which a reader refuses before parsing it.
MAX_METADATA_BYTES = 1_048_576
_COMMIT = re.compile(GIT_OBJECT_ID_PATTERN)
_DIGEST = re.compile(DIGEST_PATTERN)


class BuildMetadata(NamedTuple):
    """What a Buildx metadata file names: the image it pushed, and the commit BuildKit built it from, if any."""

    image_digest: str
    # The names the image was pushed under, each a repository and a tag, as the build was given them.
    image_names: tuple[str, ...]
    commit: str | None


def build_metadata_of(metadata: bytes) -> BuildMetadata:
    """The image digest and the build's commit the Buildx metadata file ``metadata`` names.

    Every reader of a build record reads them the same way, from the bytes the record keeps; raises ``ValueError``
    for bytes that are not a Buildx metadata file of a pushed image, or for one whose provenance lists the build's
    secrets in a shape BuildKit never writes (``build_secrets``).
    """
    if len(metadata) > MAX_METADATA_BYTES:
        raise ValueError(f"a Buildx metadata file is at most {MAX_METADATA_BYTES} bytes")
    document = strict_json(metadata, "a Buildx metadata file")
    if not isinstance(document, dict):
        raise ValueError("a Buildx metadata file is a JSON object")
    image_digest = document.get(_IMAGE_DIGEST)
    if not isinstance(image_digest, str) or not _DIGEST.fullmatch(image_digest):
        raise ValueError(f"a Buildx metadata file names the digest of the image it pushed, in {_IMAGE_DIGEST}")
    descriptor = document.get(_DESCRIPTOR)
    if descriptor is not None and value_at(descriptor, ("digest",)) != image_digest:
        raise ValueError(f"a Buildx metadata file's {_DESCRIPTOR} names the digest it names in {_IMAGE_DIGEST}")
    names = document.get(_IMAGE_NAMES, "")
    if not isinstance(names, str):
        raise ValueError(f"a Buildx metadata file names the image's names in {_IMAGE_NAMES}, separated by commas")
    commit = value_at(document, (_PROVENANCE, "invocation", "configSource", "digest", "sha1"))
    if commit is not None and (not isinstance(commit, str) or not _COMMIT.fullmatch(commit)):
        raise ValueError("a Buildx metadata file names the Git context's commit as a commit")
    check_build_secret_ids(
        value_at(document, METADATA_SECRET_IDS_KEYS), "a Buildx metadata file's list of the build's secrets"
    )
    return BuildMetadata(image_digest, tuple(name for name in names.split(",") if name), commit)
