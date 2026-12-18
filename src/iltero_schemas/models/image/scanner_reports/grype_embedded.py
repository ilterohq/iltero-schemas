"""The image a Grype report names, checked against what the report embeds.

Grype embeds the manifest and the configuration of the image it read (``source.target.manifest`` and ``config``), each
as base64 of its bytes, beside their digests (``manifestDigest``, ``imageID``) and the image's layers by their
uncompressed digests. The reader checks each against the others before it keeps anything: the manifest hashes to
``manifestDigest`` and names the configuration, the configuration hashes to ``imageID``, and the configuration's
layers are the report's. A kept report holds the manifest as Grype embedded it, byte for byte, but never the
configuration, which can hold the build's environment.
"""

from __future__ import annotations

import base64
import binascii
from collections.abc import Mapping
from typing import Any

from iltero_schemas.canonical.common.encoding import digest
from iltero_schemas.models.common.sent_documents import SentDocumentError, read_json_within
from iltero_schemas.models.image.platform_manifest import PlatformManifestError, platform_manifest_of
from iltero_schemas.models.image.scanner_reports.common import (
    ReportError,
    platform_of,
    require_field,
    require_list_or_empty,
    require_object,
    require_string,
)
from iltero_schemas.models.image.sent_document_limits import PLATFORM_MANIFEST_LIMITS
from iltero_schemas.redaction.common.policy import BUILT_IN_REDACTION_POLICY

__all__ = [
    "MAX_EMBEDDED_CONFIGURATION_BYTES",
    "MAX_EMBEDDED_CONFIGURATION_VALUES",
    "MAX_EMBEDDED_MANIFEST_LENGTH",
    "decoded",
    "embedded_image",
    "manifest_configuration",
]

# The longest manifest a kept report holds, as Grype embeds it: base64 of a platform manifest at its limit.
MAX_EMBEDDED_MANIFEST_LENGTH = (PLATFORM_MANIFEST_LIMITS.max_bytes + 2) // 3 * 4
# The largest embedded configuration a reader reads, and the values it may hold: more than four times the 25,924 bytes
# and 495 values of the largest captured.
MAX_EMBEDDED_CONFIGURATION_BYTES = 128 * 1024
MAX_EMBEDDED_CONFIGURATION_VALUES = 4_096


def decoded(value: str, what: str) -> bytes:
    """The bytes ``value``, base64 in its one spelling (padded, with no other character), encodes. Raises
    ``ValueError`` otherwise, so one manifest is never kept in two spellings."""
    try:
        data = base64.b64decode(value, validate=True)
    except binascii.Error:
        raise ValueError(f"{what} is not base64") from None
    if base64.b64encode(data).decode("ascii") != value:
        raise ValueError(f"{what} is not base64 in its one spelling")
    return data


def manifest_configuration(manifest: bytes) -> str:
    """The configuration digest ``manifest`` names. Raises ``ValueError`` for bytes that are not a platform manifest.
    Whether the record's redaction policy would hide anything in it is checked where the record's policy is known
    (``readers.read_kept_image_report``)."""
    try:
        return platform_manifest_of(
            manifest, BUILT_IN_REDACTION_POLICY, "the manifest Grype embeds"
        ).configuration_digest
    except PlatformManifestError as error:
        raise ValueError(str(error)) from None


def _embedded(target: Mapping[str, Any], key: str, what: str) -> bytes:
    try:
        return decoded(require_string(require_field(target, key, "the report's image"), what), what)
    except ValueError as error:
        raise ReportError(str(error)) from None


def embedded_image(target: Mapping[str, Any]) -> dict[str, Any]:
    """The manifest, digests and platform of the image the report names (``source.target``), each checked against what
    it embeds: the configuration is hashed and read, then dropped. Raises ``ReportError`` otherwise."""
    manifest = _embedded(target, "manifest", "the manifest Grype embeds")
    configuration = _embedded(target, "config", "the configuration Grype embeds")
    manifest_digest = require_field(target, "manifestDigest", "the report's image")
    configuration_digest = require_field(target, "imageID", "the report's image")
    if digest(manifest) != manifest_digest:
        raise ReportError("the manifest Grype embeds is not the manifest its manifestDigest names")
    if digest(configuration) != configuration_digest:
        raise ReportError("the configuration Grype embeds is not the configuration its imageID names")
    try:
        named = platform_manifest_of(manifest, BUILT_IN_REDACTION_POLICY, "the manifest Grype embeds")
        read = read_json_within(
            configuration, max_bytes=MAX_EMBEDDED_CONFIGURATION_BYTES, max_values=MAX_EMBEDDED_CONFIGURATION_VALUES
        )
    except PlatformManifestError as error:
        raise ReportError(str(error)) from None
    except SentDocumentError as error:
        raise ReportError(f"the configuration Grype embeds cannot be read: {error}") from None
    if named.configuration_digest != configuration_digest:
        raise ReportError("the manifest Grype embeds names another configuration than the report's imageID")
    configuration_read = require_object(read, "the configuration Grype embeds")
    rootfs = require_object(
        require_field(configuration_read, "rootfs", "the configuration Grype embeds"), "the configuration's rootfs"
    )
    layers = [
        require_field(require_object(layer, "a layer of the report's image"), "digest", "a layer of the report's image")
        for layer in require_list_or_empty(require_field(target, "layers", "the report's image"), "the report's layers")
    ]
    if require_field(rootfs, "diff_ids", "the configuration's rootfs") != layers or len(layers) != named.layer_count:
        raise ReportError("the layers the grype report names are not the layers of the configuration it embeds")
    return {
        "manifest": target["manifest"],
        "manifest_digest": manifest_digest,
        "configuration_digest": configuration_digest,
        "platform": platform_of(configuration_read, "the configuration Grype embeds"),
    }
