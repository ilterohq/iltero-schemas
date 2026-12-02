"""A platform image's manifest is read from its bytes as the registry gave them, within its limits, and refused when
it is an index, is not a manifest, or holds anything the record's redaction policy would hide."""

from __future__ import annotations

import json

import pytest

from iltero_schemas.canonical.common.encoding import digest
from iltero_schemas.models.image.platform_manifest import (
    MAX_LAYERS,
    PlatformManifestError,
    platform_manifest_of,
    read_platform_manifest,
    staged_manifest_digest,
)
from iltero_schemas.models.image.sent_document_limits import PLATFORM_MANIFEST_LIMITS
from iltero_schemas.redaction.common.policy import BUILT_IN_REDACTION_POLICY
from tests.conftest import VECTORS

FOLDER = VECTORS / "scanner_reports" / "image"
MANIFEST = (FOLDER / "given" / "osrelease_only_manifest.json").read_bytes()


def test_a_manifest_is_named_by_the_digest_of_its_own_bytes() -> None:
    manifest = platform_manifest_of(MANIFEST, BUILT_IN_REDACTION_POLICY, "a manifest")
    assert manifest.digest == digest(MANIFEST)


def test_a_manifest_is_read_back_only_as_its_entry_and_within_its_limits() -> None:
    with pytest.raises(PlatformManifestError, match="not the file its register entry names"):
        read_platform_manifest(
            MANIFEST, size_bytes=len(MANIFEST), named_digest="sha256:" + "0" * 64, policy=BUILT_IN_REDACTION_POLICY
        )
    large = b" " * (PLATFORM_MANIFEST_LIMITS.max_bytes + 1)
    with pytest.raises(PlatformManifestError, match="larger than documents of its kind may be"):
        read_platform_manifest(
            large, size_bytes=len(large), named_digest=digest(large), policy=BUILT_IN_REDACTION_POLICY
        )


def test_a_manifest_of_more_layers_than_an_image_can_hold_is_refused() -> None:
    document = json.loads(MANIFEST)
    document["layers"] = document["layers"] * (MAX_LAYERS + 1)
    with pytest.raises(PlatformManifestError, match=f"at most {MAX_LAYERS} layers"):
        platform_manifest_of(json.dumps(document).encode(), BUILT_IN_REDACTION_POLICY, "a manifest")


@pytest.mark.parametrize("annotations", [{"a": 1}, {"a": "b\u0000"}], ids=["not text", "a control character"])
def test_a_manifest_annotated_with_anything_but_plain_text_is_refused(annotations: dict[str, object]) -> None:
    document = json.loads(MANIFEST) | {"annotations": annotations}
    with pytest.raises(PlatformManifestError, match="annotates the image with plain text only"):
        platform_manifest_of(json.dumps(document).encode(), BUILT_IN_REDACTION_POLICY, "a manifest")


def test_a_staged_index_that_names_its_manifest_by_no_digest_is_refused() -> None:
    index = {"manifests": [{"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": "sha256:abc"}]}
    with pytest.raises(PlatformManifestError, match="by its sha256 digest"):
        staged_manifest_digest(json.dumps(index).encode())


def test_a_manifest_nested_deeper_than_its_limits_is_refused_unread() -> None:
    deep = b'{"schemaVersion": 2, "annotations": ' + b"[" * 70 + b"]" * 70 + b"}"
    with pytest.raises(PlatformManifestError, match="a manifest cannot be read: the document nests deeper"):
        platform_manifest_of(deep, BUILT_IN_REDACTION_POLICY, "a manifest")
    with pytest.raises(PlatformManifestError, match="a staged layout's index cannot be read: the document nests"):
        staged_manifest_digest(deep)
