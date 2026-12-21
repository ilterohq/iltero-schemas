"""How a container image is named: its repository, its digest, and a tag the pipeline gave.

An image is identified by its **digest**, the SHA-256 of its manifest; for an
image built for several platforms, the digest of its **index**, the manifest
that lists one image per platform. A tag is only a name a registry points at
an image, and can be moved, so a record commits to the digest and keeps a tag
for reading only.

A repository is always written in one spelling, so that one image is never
named two ways: fully qualified, with its registry host (``docker.io/library/
nginx``, never ``nginx``), lower case, and with no tag or digest in it.

The module also reads the platform digests an image index lists, and holds the
model of the image a build produced (``ImageArtifact``).
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Annotated, Any, Final

from pydantic import AfterValidator, Field, model_validator

from iltero_schemas.models.common.base import StrictModel, sorted_unique
from iltero_schemas.models.common.document_names import DocumentName
from iltero_schemas.models.common.fields import DIGEST_PATTERN, Commit, Digest, plain_text
from iltero_schemas.models.common.sent_documents import SentDocumentError
from iltero_schemas.models.common.strict_json import strict_json
from iltero_schemas.models.common.unknown_markers import NotReported

__all__ = [
    "ATTESTATION_MEDIA_TYPES",
    "DEFAULT_PORT",
    "DOCKER_HUB",
    "IMAGE_INDEX",
    "INDEX_MEDIA_TYPES",
    "ImageArtifact",
    "ImageReference",
    "ImageRepository",
    "ImageTag",
    "MAX_INDEX_BYTES",
    "MAX_PLATFORM_DIGESTS",
    "MAX_PLATFORM_LENGTH",
    "MAX_PORT",
    "OCI_INDEX_MEDIA_TYPE",
    "PlatformOfImage",
    "REFERENCE_MAX_LENGTH",
    "REPOSITORY_MAX_LENGTH",
    "TAG_MAX_LENGTH",
    "check_platform_digests",
    "check_platform_name",
    "check_platforms",
    "image_index_document",
    "image_index_entries",
    "in_one_spelling",
    "platform_digests_in_index",
    "platform_digests_of",
    "repository_of",
]

# The name of the document that lists the images of an image index.
IMAGE_INDEX: DocumentName = "image_index"

# The longest repository name a registry accepts.
REPOSITORY_MAX_LENGTH = 255
# The longest tag a registry accepts.
TAG_MAX_LENGTH = 128
# The length of a digest: ``sha256:`` and 64 hexadecimal characters.
_DIGEST_LENGTH = len("sha256:") + 64
# The longest image reference: a repository, a colon and a tag, an at sign and a digest.
REFERENCE_MAX_LENGTH = REPOSITORY_MAX_LENGTH + 1 + TAG_MAX_LENGTH + 1 + _DIGEST_LENGTH
# More platforms than any image is built for.
MAX_PLATFORM_DIGESTS = 64
# The longest platform name, such as ``linux/arm/v7``: far more than an operating system, an architecture and a variant
# need, so a name never grows a line of text.
MAX_PLATFORM_LENGTH = 128
# Larger than any image index a build pushes, which a reader refuses before parsing it.
MAX_INDEX_BYTES = 4_194_304
# A host name label: at most 63 characters, as DNS allows.
_HOST_PART = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_HOST = re.compile(rf"{_HOST_PART}(?:\.{_HOST_PART})*")
# A port: 1 to 65535, written without leading zeros.
_PORT = re.compile(r"[1-9][0-9]{0,4}")
MAX_PORT = 65_535
# The port HTTPS uses when none is written; a repository never writes it, so it has one spelling.
DEFAULT_PORT = 443
_PATH_PART = re.compile(r"[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*")
# Docker Hub's registry host. A repository there names its namespace, ``library`` for the official images.
DOCKER_HUB: Final = "docker.io"
# Other spellings of Docker Hub's host, written as ``docker.io`` instead.
_DOCKER_HUB_ALIASES = frozenset({"index.docker.io", "registry-1.docker.io", "registry.hub.docker.com"})
_TAG_PATTERN = rf"^[A-Za-z0-9_][A-Za-z0-9_.-]{{0,{TAG_MAX_LENGTH - 1}}}$"
# The file types of an image index: the Open Container Initiative's, and Docker's manifest list.
OCI_INDEX_MEDIA_TYPE = "application/vnd.oci.image.index.v1+json"
INDEX_MEDIA_TYPES = frozenset({OCI_INDEX_MEDIA_TYPE, "application/vnd.docker.distribution.manifest.list.v2+json"})
# The file types of a Sigstore bundle, the signed statement a build's attestation is kept as.
# Versions 0.1 and 0.2 are named only with a version parameter; 0.3 is named either way.
ATTESTATION_MEDIA_TYPES = frozenset(
    {f"application/vnd.dev.sigstore.bundle+json;version=0.{minor}" for minor in (1, 2, 3)}
    | {"application/vnd.dev.sigstore.bundle.v0.3+json"}
)


def _repository(value: str) -> str:
    registry, _, path = value.partition("/")
    host, colon, port = registry.partition(":")
    parts = path.split("/") if path else []
    if not _HOST.fullmatch(host) or not ("." in host or colon or host == "localhost"):
        raise ValueError("an image repository starts with its registry host, such as docker.io/library/nginx")
    if colon and (not _PORT.fullmatch(port) or int(port) > MAX_PORT):
        raise ValueError(f"an image repository's port is a number from 1 to {MAX_PORT}, without leading zeros")
    if colon and int(port) == DEFAULT_PORT:
        raise ValueError(f"an image repository leaves out the default port {DEFAULT_PORT}")
    if not parts or not all(_PATH_PART.fullmatch(part) for part in parts):
        raise ValueError("an image repository is lower case, with no tag or digest")
    if host in _DOCKER_HUB_ALIASES or (host == DOCKER_HUB and colon):
        raise ValueError(f"an image repository on Docker Hub is written with the host {DOCKER_HUB}")
    if host == DOCKER_HUB and len(parts) < 2:
        raise ValueError(f"an image repository on Docker Hub names its namespace, such as {DOCKER_HUB}/library/nginx")
    return value


# A repository in its one spelling: registry host, then path, lower case, with no tag or digest.
ImageRepository = Annotated[str, Field(min_length=1, max_length=REPOSITORY_MAX_LENGTH), AfterValidator(_repository)]
# A tag as a registry accepts it.
ImageTag = Annotated[str, Field(pattern=_TAG_PATTERN)]
_TAG = re.compile(_TAG_PATTERN)


def repository_of(reference: str) -> str:
    """The repository a checked ``ImageReference`` names, without its tag or digest."""
    name = reference.partition("@")[0]
    repository, colon, tag = name.rpartition(":")
    return repository if colon and "/" not in tag else name


def _reference(value: str) -> str:
    name, at, digest = value.partition("@")
    if at and not _DIGEST.fullmatch(digest):
        raise ValueError("an image reference's digest is sha256: and 64 lower-case hexadecimal characters")
    repository = repository_of(value)
    if repository != name and not _TAG.fullmatch(name[len(repository) + 1 :]):
        raise ValueError("an image reference's tag is one a registry accepts")
    if len(repository) > REPOSITORY_MAX_LENGTH:
        raise ValueError(f"an image reference's repository is at most {REPOSITORY_MAX_LENGTH} characters")
    _repository(repository)
    return value


def in_one_spelling(repository: str) -> str:
    """``repository`` written the way a tool may have been given it, such as ``acme/api`` or ``nginx``, in its one
    spelling: Docker Hub's host and ``library`` namespace added where left out, its other host names written
    ``docker.io``, and the default port left out. Raises ``ValueError`` when the result is still not a repository."""
    first, slash, rest = repository.partition("/")
    if not slash:
        first, rest = DOCKER_HUB, f"library/{repository}"
    elif "." not in first and ":" not in first and first != "localhost":
        first, rest = DOCKER_HUB, repository
    host, colon, port = first.partition(":")
    if colon and port == str(DEFAULT_PORT):
        first = host
    if first in _DOCKER_HUB_ALIASES:
        first = DOCKER_HUB
    if first == DOCKER_HUB and "/" not in rest:
        rest = f"library/{rest}"
    return _repository(f"{first}/{rest}")


# An image as a workload names it: its repository in its one spelling, then, optionally, a tag, a digest, or both
# (``ghcr.io/acme/api:1.4.2@sha256:…``).
ImageReference = Annotated[str, Field(min_length=1, max_length=REFERENCE_MAX_LENGTH), AfterValidator(_reference)]


# The annotation a build tool puts on the manifest of an attestation it stored in the index, and its value there. Such a
# manifest's platform is unknown: it describes another manifest, it is not an image of a platform.
_REFERENCE_TYPE = "vnd.docker.reference.type"
_ATTESTATION_MANIFEST = "attestation-manifest"
# The annotation that names, by digest, the platform image an attestation manifest describes.
_REFERENCE_DIGEST = "vnd.docker.reference.digest"
_UNKNOWN_PLATFORM = {"os": "unknown", "architecture": "unknown"}
_DIGEST = re.compile(DIGEST_PATTERN)


def _is_attestation(entry: Mapping[str, Any]) -> bool:
    """Whether a manifest of an index is a build's attestation, not an image of a platform."""
    annotations = entry.get("annotations")
    platform = entry.get("platform")
    return (
        isinstance(annotations, dict)
        and annotations.get(_REFERENCE_TYPE) == _ATTESTATION_MANIFEST
        and isinstance(platform, dict)
        and {key: platform.get(key) for key in _UNKNOWN_PLATFORM} == _UNKNOWN_PLATFORM
    )


def image_index_document(index: bytes) -> Any:
    """The JSON document in the raw image index ``index``, parsed strictly. Raises ``ValueError`` for bytes that are not
    JSON, and ``SentDocumentError``, with the reason ``over_its_limits``, for more than ``MAX_INDEX_BYTES``."""
    if len(index) > MAX_INDEX_BYTES:
        raise SentDocumentError(f"an image index is at most {MAX_INDEX_BYTES} bytes", "over_its_limits")
    return strict_json(index, "an image index")


def image_index_entries(document: object) -> list[dict[str, Any]]:
    """The manifests the image index ``document``, already parsed, lists, each an object. Raises ``ValueError`` for a
    document that is not an image index."""
    manifests = document.get("manifests") if isinstance(document, dict) else None
    if not isinstance(manifests, list) or not all(isinstance(entry, dict) for entry in manifests):
        raise ValueError("an image index lists its manifests")
    return manifests


def platform_digests_in_index(document: object) -> list[str]:
    """The platform digests the image index ``document``, already parsed, lists, in order, without its attestation
    manifests (``platform_digests_of``). Raises ``ValueError`` for a document that is not an image index, or lists more
    than ``MAX_PLATFORM_DIGESTS`` platform images (``SentDocumentError``, with the reason ``over_its_limits``)."""
    digests = set()
    described = set()
    for entry in image_index_entries(document):
        if _is_attestation(entry):
            named = entry["annotations"].get(_REFERENCE_DIGEST)
            if not isinstance(named, str):
                raise ValueError("every attestation manifest of an image index names a platform image the index lists")
            described.add(named)
            continue
        digest = entry.get("digest")
        if not isinstance(digest, str) or not _DIGEST.fullmatch(digest):
            raise ValueError("every manifest of an image index is named by its sha256 digest")
        digests.add(digest)
        if len(digests) > MAX_PLATFORM_DIGESTS:
            raise SentDocumentError(
                f"an image index lists at most {MAX_PLATFORM_DIGESTS} platform images", "over_its_limits"
            )
    if described - digests:
        raise ValueError("every attestation manifest of an image index names a platform image the index lists")
    return sorted(digests)


def platform_digests_of(index: bytes) -> list[str]:
    """The platform digests the raw image index ``index`` lists, in order, without its attestation manifests. An
    attestation manifest is told apart by its annotation and its unknown platform, and must name, by its
    ``vnd.docker.reference.digest`` annotation, a platform image the index lists; an index with one that names none, or
    another image, is refused.

    Every reader of a build record computes them the same way, from the bytes the record keeps; raises ``ValueError``
    for bytes that are not an image index, or that list more than ``MAX_PLATFORM_DIGESTS`` platform images.
    """
    return platform_digests_in_index(image_index_document(index))


def check_platform_digests(image_digest: str, platform_digests: list[str]) -> None:
    """Raise ``ValueError`` unless ``platform_digests`` are distinct, in order, and none is the image's own digest."""
    if not sorted_unique(platform_digests):
        raise ValueError("platform_digests are named once each, in order")
    if image_digest in platform_digests:
        raise ValueError("platform_digests are the index's children, never the index digest itself")


def check_platform_name(name: str) -> str:
    """``name``, the platform an image index names for a platform image, when it is plain text of at most
    ``MAX_PLATFORM_LENGTH`` characters that has a UTF-8 form (half of a surrogate pair has none); raises ``ValueError``
    otherwise."""
    if len(name) > MAX_PLATFORM_LENGTH:
        raise ValueError(f"a platform name is at most {MAX_PLATFORM_LENGTH} characters")
    try:
        name.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("a platform name is text that has a UTF-8 form") from None
    return plain_text(name)


class PlatformOfImage(StrictModel):
    """One platform image an image index lists: its digest, and the platform the index names for it, as
    ``os/architecture`` with the variant after a third ``/`` when there is one (``linux/arm/v7``)."""

    digest: Digest
    """The digest of one platform image the image index lists."""
    platform: Annotated[str, Field(min_length=1), AfterValidator(check_platform_name)] | None
    """The platform the image index names for the platform image, as ``os/architecture`` with the variant after a third
    slash when there is one, such as ``linux/arm/v7``; null when the index names no platform for it."""


def check_platforms(platform_digests: list[str], platforms: list[PlatformOfImage]) -> None:
    """Raise ``ValueError`` unless ``platforms`` name the platform of each of ``platform_digests``, once each, in the
    same order."""
    if [entry.digest for entry in platforms] != platform_digests:
        raise ValueError("platforms name the platform of each of platform_digests, once each, in the same order")


class ImageArtifact(StrictModel):
    """The image a build produced: where it was pushed, its digest, the digest of each platform's image, and the
    commit the build tool's provenance names."""

    repository: ImageRepository
    """The image repository the build pushed the image to, written in full: its registry host, ``docker.io`` for Docker
    Hub, then its path, with Docker Hub's ``library/`` namespace for an official image, in lower case."""
    digest: Digest
    """The digest of the image the build produced; for an image built for several platforms, the digest of its index."""
    platform_digests: Annotated[list[Digest], Field(max_length=MAX_PLATFORM_DIGESTS)]
    """The digests of the images the index lists, one per platform, without the build's attestation manifests; sorted,
    each once, and empty for an image pushed as a single manifest."""
    build_commit: Commit | NotReported
    """The commit the build tool's provenance names; the not-reported marker when it names none. The check
    ``ILT.IMAGE.ARTIFACT.SOURCE.BUILD_COMMIT_MATCHES_VERIFIED_COMMIT`` compares it with the commit the server verified
    for the run."""

    @model_validator(mode="after")
    def _platforms(self) -> ImageArtifact:
        check_platform_digests(self.digest, self.platform_digests)
        return self
