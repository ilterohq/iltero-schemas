"""A build's record attached to its image, as the manifest of an artifact that refers to the image.

An image registry that follows version 1.1 of the Open Container Initiative's image specification keeps an artifact
beside the image it refers to: a small manifest whose ``subject`` names the image by digest, and whose files (its
layers) are stored in the registry. A build's record is attached this way, to the image's own digest and to the digest
of each platform image its index lists. The manifest holds two layers, in this order: the build's record, as canonical
JSON (RFC 8785), and the run statement the server signed when the build's run ended, as the envelope the server gave.
Its configuration is the empty descriptor, since the artifact has no configuration.

``read_attached_build_record`` reads a manifest strictly and says which two files it names. It checks the manifest's
shape only; whether the files are the ones it names, and whether they hold, is the decision of ``admission``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Final

from iltero_schemas.canonical.common.encoding import digest
from iltero_schemas.models.common.assertion import CONTROL_CHARACTERS
from iltero_schemas.models.common.fields import DIGEST_PATTERN
from iltero_schemas.models.common.sent_documents import (
    RECORD_LIMITS,
    SentDocumentError,
    SentDocumentLimits,
    read_json_within,
)
from iltero_schemas.models.image.naming import INDEX_MEDIA_TYPES
from iltero_schemas.models.image.platform_manifest import MANIFEST_MEDIA_TYPES, OCI_MANIFEST_MEDIA_TYPE
from iltero_schemas.statement.envelope import MAX_RUN_STATEMENT_BYTES

__all__ = [
    "ANOTHER_IMAGE",
    "ATTACHED_BUILD_RECORD_ARTIFACT_TYPE",
    "ATTACHED_BUILD_RECORD_LIMITS",
    "AttachedBuildRecord",
    "AttachedBuildRecordError",
    "BAD_ANNOTATIONS",
    "BAD_DESCRIPTOR",
    "EMPTY_CONFIG_BYTES",
    "EMPTY_CONFIG_DIGEST",
    "EMPTY_CONFIG_MEDIA_TYPE",
    "LAYER_TOO_LARGE",
    "LayerRef",
    "MAX_ATTACHED_BUILD_RECORD_ANNOTATIONS",
    "NOT_A_MANIFEST",
    "NOT_EMPTY_CONFIG",
    "NOT_WITHIN_LIMITS",
    "RECORD_LAYER_MEDIA_TYPE",
    "RUN_STATEMENT_LAYER_MEDIA_TYPE",
    "SCHEMA_VERSION",
    "UNKNOWN_FIELD",
    "WRONG_ARTIFACT_TYPE",
    "WRONG_LAYERS",
    "read_attached_build_record",
]

# The type of an artifact that is a build's record, and the types of its two files and of its empty configuration.
ATTACHED_BUILD_RECORD_ARTIFACT_TYPE: Final = "application/vnd.iltero.build-record.v1+json"
RECORD_LAYER_MEDIA_TYPE: Final = "application/vnd.iltero.change-assurance-record.v1+json"
RUN_STATEMENT_LAYER_MEDIA_TYPE: Final = "application/vnd.dsse.envelope.v1+json"
EMPTY_CONFIG_MEDIA_TYPE: Final = "application/vnd.oci.empty.v1+json"
# The empty configuration is the two bytes ``{}``.
EMPTY_CONFIG_BYTES: Final = b"{}"
EMPTY_CONFIG_DIGEST: Final = digest(EMPTY_CONFIG_BYTES)
SCHEMA_VERSION: Final = 2
# A manifest of two layers is under 2 KiB; the limits leave room for annotations.
ATTACHED_BUILD_RECORD_LIMITS: Final = SentDocumentLimits(max_bytes=64 * 1024, max_values=4_096)
# The most annotations one manifest or descriptor carries; a tool adds a creation time and little else.
MAX_ATTACHED_BUILD_RECORD_ANNOTATIONS: Final = 64
# The keys of the manifest, and of every descriptor in it. Annotations are read, bounded, and ignored.
_MANIFEST_KEYS: Final = frozenset(
    {"schemaVersion", "mediaType", "artifactType", "config", "layers", "subject", "annotations"}
)
_DESCRIPTOR_KEYS: Final = frozenset({"mediaType", "digest", "size", "annotations"})
_REQUIRED_DESCRIPTOR_KEYS: Final = frozenset({"mediaType", "digest", "size"})
_SUBJECT_MEDIA_TYPES: Final = INDEX_MEDIA_TYPES | MANIFEST_MEDIA_TYPES
_DIGEST: Final = re.compile(DIGEST_PATTERN)

NOT_WITHIN_LIMITS: Final = "the attached build record is larger than one may be, or is not strict JSON"
UNKNOWN_FIELD: Final = "the attached build record holds only the fields of an image manifest"
NOT_A_MANIFEST: Final = "the attached build record is not an image manifest of the Open Container Initiative"
WRONG_ARTIFACT_TYPE: Final = "the attached build record's artifact type is not that of a build's record"
BAD_DESCRIPTOR: Final = "a descriptor of the attached build record names a file by its type, digest and size only"
NOT_EMPTY_CONFIG: Final = "the attached build record's configuration is not the empty descriptor"
ANOTHER_IMAGE: Final = "the attached build record is attached to another image than the one asked about"
WRONG_LAYERS: Final = "the attached build record holds two layers: the build's record, then its run statement"
LAYER_TOO_LARGE: Final = "a layer of the attached build record is larger than what it holds may be"
BAD_ANNOTATIONS: Final = "the attached build record annotates with plain text only"


class AttachedBuildRecordError(ValueError):
    """Bytes that are not the manifest of a build's record attached to the image asked about."""


@dataclass(frozen=True)
class LayerRef:
    """One file a manifest names: the digest of its bytes and their number."""

    digest: str
    size: int


@dataclass(frozen=True)
class AttachedBuildRecord:
    """A manifest read: the digest of the image it is attached to, and the files it names, the build's record and its
    run statement."""

    subject_digest: str
    record: LayerRef
    run_statement: LayerRef


def _plain_text(value: object) -> bool:
    return isinstance(value, str) and not CONTROL_CHARACTERS.search(value)


def _check_annotations(value: object) -> None:
    if not (
        isinstance(value, dict)
        and len(value) <= MAX_ATTACHED_BUILD_RECORD_ANNOTATIONS
        and all(_plain_text(key) and _plain_text(text) for key, text in value.items())
    ):
        raise AttachedBuildRecordError(BAD_ANNOTATIONS)


def _descriptor(value: object) -> tuple[str, LayerRef]:
    """The media type and the file the descriptor ``value`` names; raises ``AttachedBuildRecordError`` for a
    descriptor that holds another key, lacks one of the three, or holds a value of another form."""
    if not isinstance(value, dict) or set(value) - _DESCRIPTOR_KEYS or _REQUIRED_DESCRIPTOR_KEYS - set(value):
        raise AttachedBuildRecordError(BAD_DESCRIPTOR)
    media_type, named, size = value["mediaType"], value["digest"], value["size"]
    if (
        not _plain_text(media_type)
        or not isinstance(named, str)
        or not _DIGEST.fullmatch(named)
        or not isinstance(size, int)
        or isinstance(size, bool)
        or size < 0
    ):
        raise AttachedBuildRecordError(BAD_DESCRIPTOR)
    if "annotations" in value:
        _check_annotations(value["annotations"])
    return media_type, LayerRef(named, size)


def _manifest(data: bytes) -> dict[str, Any]:
    try:
        document = read_json_within(
            data,
            max_bytes=ATTACHED_BUILD_RECORD_LIMITS.max_bytes,
            max_values=ATTACHED_BUILD_RECORD_LIMITS.max_values,
        )
    except SentDocumentError:
        raise AttachedBuildRecordError(NOT_WITHIN_LIMITS) from None
    if not isinstance(document, dict) or set(document) - _MANIFEST_KEYS:
        raise AttachedBuildRecordError(UNKNOWN_FIELD)
    return document


def _layer(layer: object, media_type: str, largest: int) -> LayerRef:
    named_type, found = _descriptor(layer)
    if named_type != media_type:
        raise AttachedBuildRecordError(WRONG_LAYERS)
    if found.size > largest:
        raise AttachedBuildRecordError(LAYER_TOO_LARGE)
    return found


def read_attached_build_record(data: bytes, image_digest: str) -> AttachedBuildRecord:
    """The manifest in ``data``, read strictly, which must be attached to the image ``image_digest``.

    Raises ``AttachedBuildRecordError`` with a fixed sentence, which never repeats what it refused, for a manifest that
    is larger than ``ATTACHED_BUILD_RECORD_LIMITS`` or not strict JSON, holds a field or a descriptor key an artifact
    manifest of this kind does not, is not of the artifact type of a build's record, has a configuration other than the
    empty descriptor, is attached to another image, does not hold exactly the two layers, names a layer larger than its
    kind may be, or carries annotations that are not plain text. Annotations are bounded and ignored.
    """
    document = _manifest(data)
    if document.get("schemaVersion") != SCHEMA_VERSION or document.get("mediaType") != OCI_MANIFEST_MEDIA_TYPE:
        raise AttachedBuildRecordError(NOT_A_MANIFEST)
    if document.get("artifactType") != ATTACHED_BUILD_RECORD_ARTIFACT_TYPE:
        raise AttachedBuildRecordError(WRONG_ARTIFACT_TYPE)
    if "annotations" in document:
        _check_annotations(document["annotations"])
    config_type, config = _descriptor(document.get("config"))
    if (config_type, config) != (EMPTY_CONFIG_MEDIA_TYPE, LayerRef(EMPTY_CONFIG_DIGEST, len(EMPTY_CONFIG_BYTES))):
        raise AttachedBuildRecordError(NOT_EMPTY_CONFIG)
    subject_type, subject = _descriptor(document.get("subject"))
    if subject_type not in _SUBJECT_MEDIA_TYPES or subject.digest != image_digest:
        raise AttachedBuildRecordError(ANOTHER_IMAGE)
    layers = document.get("layers")
    if not isinstance(layers, list) or len(layers) != 2:
        raise AttachedBuildRecordError(WRONG_LAYERS)
    record = _layer(layers[0], RECORD_LAYER_MEDIA_TYPE, RECORD_LIMITS.max_bytes)
    statement = _layer(layers[1], RUN_STATEMENT_LAYER_MEDIA_TYPE, MAX_RUN_STATEMENT_BYTES)
    return AttachedBuildRecord(subject.digest, record, statement)
