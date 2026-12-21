"""The manifest of one platform image, read strictly from its bytes.

A **platform image** is the image of one platform (such as ``linux/arm64``) that an image index lists, or the image
itself when it was pushed as a single manifest. Its **manifest** names the image's configuration and its layers, each
by digest; the image's digest is the SHA-256 of the manifest's bytes, so a manifest is kept byte for byte, never
rewritten. A scanner's report names the configuration digest (Trivy) or embeds the manifest (Grype), and the manifest
ties the report to the platform image.

A manifest is refused when the record's redaction policy would hide anything in it: a kept manifest cannot be redacted,
since its digest is the image's own.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from iltero_schemas.canonical.common.encoding import digest
from iltero_schemas.models.common.assertion import CONTROL_CHARACTERS
from iltero_schemas.models.common.fields import DIGEST_PATTERN
from iltero_schemas.models.common.sent_documents import (
    DEFAULT_REFUSAL_REASON,
    SentDocumentError,
    SentDocumentReason,
    read_given_sent_document,
    read_json_within,
)
from iltero_schemas.models.image.naming import INDEX_MEDIA_TYPES
from iltero_schemas.models.image.sent_document_limits import PLATFORM_MANIFEST_LIMITS
from iltero_schemas.redaction.common.policy import RedactionPolicy
from iltero_schemas.redaction.common.problems import redaction_problems

__all__ = [
    "MANIFEST_MEDIA_TYPES",
    "MAX_ANNOTATIONS",
    "MAX_LAYERS",
    "OCI_MANIFEST_MEDIA_TYPE",
    "PlatformManifest",
    "PlatformManifestError",
    "SCHEMA_VERSION",
    "platform_manifest_of",
    "read_platform_manifest",
    "staged_manifest_digest",
]

# The file types of one image's manifest: the Open Container Initiative's, and Docker's version 2.
OCI_MANIFEST_MEDIA_TYPE = "application/vnd.oci.image.manifest.v1+json"
MANIFEST_MEDIA_TYPES = frozenset({OCI_MANIFEST_MEDIA_TYPE, "application/vnd.docker.distribution.manifest.v2+json"})
# More layers than an image is built of: Docker refuses an image of more than 127, and the largest captured has 45.
MAX_LAYERS = 256
# More annotations than a manifest carries.
MAX_ANNOTATIONS = 256
# The schema version of every image manifest of these types.
SCHEMA_VERSION = 2


class PlatformManifestError(SentDocumentError):
    """Bytes that are not one image's manifest, or a manifest the record's redaction policy would hide anything in."""

    def __init__(self, message: str, reason: SentDocumentReason = DEFAULT_REFUSAL_REASON) -> None:
        super().__init__(message, reason)


# The keys every descriptor of a manifest (its reference to one file of the image) holds. A manifest may hold other
# keys, as registries and tools add their own (such as ``x-osdp-filename``) and readers ignore them; it is kept byte
# for byte, so they stay, and the redaction check reads them.
_DESCRIPTOR_KEYS = frozenset({"mediaType", "digest", "size"})
_DIGEST = re.compile(DIGEST_PATTERN)


def _text(value: object) -> bool:
    return isinstance(value, str) and not CONTROL_CHARACTERS.search(value)


def _annotations(value: object) -> bool:
    return isinstance(value, dict) and all(_text(key) and _text(text) for key, text in value.items())


def _check_annotation_count(value: object, what: str) -> None:
    """Refuse ``value``, the annotations of the part of a manifest named ``what``, when it holds more than
    ``MAX_ANNOTATIONS``."""
    if isinstance(value, dict) and len(value) > MAX_ANNOTATIONS:
        raise PlatformManifestError(f"{what} holds more annotations than a manifest may", "over_its_limits")


def _descriptor(value: object, what: str) -> str:
    """The digest ``value``, one descriptor of a manifest, names; raises ``PlatformManifestError`` for a descriptor
    that is not as a manifest writes it."""
    if not isinstance(value, dict) or _DESCRIPTOR_KEYS - set(value):
        raise PlatformManifestError(f"{what} names a file of the image by its type, digest and size")
    size = value["size"]
    if not _text(value["mediaType"]) or not isinstance(size, int) or isinstance(size, bool) or size < 0:
        raise PlatformManifestError(f"{what} names a file of the image by its type and its size in bytes")
    if not isinstance(value["digest"], str) or not _DIGEST.fullmatch(value["digest"]):
        raise PlatformManifestError(f"{what} names a file of the image by its sha256 digest")
    if "annotations" in value:
        _check_annotation_count(value["annotations"], what)
    if "annotations" in value and not _annotations(value["annotations"]):
        raise PlatformManifestError(f"{what} annotates a file with plain text only")
    return str(value["digest"])


@dataclass(frozen=True)
class PlatformManifest:
    """One platform image's manifest, read: the image's digest (of the manifest's bytes), the manifest's type, the
    digest of the image's configuration, and the number of layers it names."""

    digest: str
    media_type: str
    configuration_digest: str
    layer_count: int


def _read(data: bytes, what: str) -> dict[str, Any]:
    """The JSON object in ``data``, read within ``PLATFORM_MANIFEST_LIMITS`` before it is parsed, so a manifest or an
    index nested too deep, or holding too many values, is refused rather than read."""
    try:
        document = read_json_within(
            data, max_bytes=PLATFORM_MANIFEST_LIMITS.max_bytes, max_values=PLATFORM_MANIFEST_LIMITS.max_values
        )
    except SentDocumentError as error:
        raise PlatformManifestError(f"{what} cannot be read: {error}", error.reason) from None
    if not isinstance(document, dict):
        raise PlatformManifestError(f"{what} is not a JSON object")
    return document


def platform_manifest_of(data: bytes, policy: RedactionPolicy, what: str) -> PlatformManifest:
    """The manifest in ``data``, the bytes of one platform image's manifest, named ``what`` in a refusal. Raises
    ``PlatformManifestError`` for bytes that are not one image's manifest (an image index among them), and for a
    manifest ``policy`` would hide a value or a key in."""
    document = _read(data, what)
    media_type = document.get("mediaType")
    if isinstance(media_type, str) and media_type in INDEX_MEDIA_TYPES:
        raise PlatformManifestError(f"{what} is an image index, not the manifest of one platform image")
    if "manifests" in document:
        raise PlatformManifestError(f"{what} lists manifests, as an image index does, not the manifest of one image")
    if not isinstance(media_type, str) or media_type not in MANIFEST_MEDIA_TYPES:
        raise PlatformManifestError(f"{what} is not an image manifest of a type this reader reads")
    if document.get("schemaVersion") != SCHEMA_VERSION:
        raise PlatformManifestError(f"{what} is an image manifest of schema version {SCHEMA_VERSION}")
    if "annotations" in document:
        _check_annotation_count(document["annotations"], what)
    if "annotations" in document and not _annotations(document["annotations"]):
        raise PlatformManifestError(f"{what} annotates the image with plain text only")
    if "subject" in document:
        _descriptor(document["subject"], f"{what} subject")
    layers = document.get("layers")
    if not isinstance(layers, list) or len(layers) > MAX_LAYERS:
        raise PlatformManifestError(
            f"{what} lists at most {MAX_LAYERS} layers",
            DEFAULT_REFUSAL_REASON if not isinstance(layers, list) else "over_its_limits",
        )
    for number, layer in enumerate(layers):
        _descriptor(layer, f"{what} layer {number}")
    configuration_digest = _descriptor(document.get("config"), f"{what} config")
    if redaction_problems(policy, document, marks=[], anchors=[()], names=()).count:
        raise PlatformManifestError(
            f"{what} holds a value or a key the record's redaction policy would hide", "holds_a_redacted_value"
        )
    return PlatformManifest(digest(data), media_type, configuration_digest, len(layers))


def read_platform_manifest(
    data: bytes, *, size_bytes: int, named_digest: str, policy: RedactionPolicy
) -> PlatformManifest:
    """The manifest in ``data``, sent byte for byte as the register entry of ``size_bytes`` and ``named_digest``, read
    within ``PLATFORM_MANIFEST_LIMITS``. Raises ``PlatformManifestError`` otherwise (``read_given_sent_document``,
    ``platform_manifest_of``)."""
    try:
        read_given_sent_document(
            data, size_bytes=size_bytes, named_digest=named_digest, limits=PLATFORM_MANIFEST_LIMITS
        )
    except SentDocumentError as error:
        raise PlatformManifestError(str(error), error.reason) from None
    return platform_manifest_of(data, policy, "a platform image's manifest")


def staged_manifest_digest(index: bytes) -> str:
    """The digest of the one manifest the ``index.json`` of an image layout staged for one scan lists. Both scanners
    read the first manifest of a layout, or the one for the runner's platform, without saying which, so a staged layout
    lists exactly one image manifest, never an index, and a scan then reads that one. Raises
    ``PlatformManifestError`` otherwise."""
    manifests = _read(index, "a staged layout's index").get("manifests")
    if not isinstance(manifests, list) or len(manifests) != 1 or not isinstance(manifests[0], dict):
        raise PlatformManifestError("a staged layout's index lists exactly one manifest")
    listed_type = manifests[0].get("mediaType")
    if not isinstance(listed_type, str) or listed_type not in MANIFEST_MEDIA_TYPES:
        raise PlatformManifestError("a staged layout's index lists the manifest of one platform image, not an index")
    found = manifests[0].get("digest")
    if not isinstance(found, str) or not _DIGEST.fullmatch(found):
        raise PlatformManifestError("a staged layout's index names its manifest by its sha256 digest")
    return found
