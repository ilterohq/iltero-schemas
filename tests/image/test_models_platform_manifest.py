"""A platform image's manifest is read from its bytes as the registry gave them, within its limits, and refused when
it is an index, is not a manifest, or holds anything the record's redaction policy would hide."""

from __future__ import annotations

import json

import pytest

from iltero_schemas.canonical.common.encoding import digest
from iltero_schemas.models.image.platform_manifest import (
    MAX_ANNOTATIONS,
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


ODD_MEDIA_TYPES = [[], ["a"], [[]], {}, {"a": 1}, None, 1, True]


@pytest.mark.parametrize("media_type", ODD_MEDIA_TYPES, ids=repr)
def test_a_manifest_whose_type_is_not_text_is_refused_as_not_a_manifest_of_a_type_this_reader_reads(
    media_type: object,
) -> None:
    document = json.loads(MANIFEST) | {"mediaType": media_type}
    with pytest.raises(PlatformManifestError, match="is not an image manifest of a type this reader reads"):
        platform_manifest_of(json.dumps(document).encode(), BUILT_IN_REDACTION_POLICY, "a manifest")


@pytest.mark.parametrize("media_type", ODD_MEDIA_TYPES, ids=repr)
def test_a_staged_index_whose_manifest_type_is_not_text_is_refused_as_not_the_manifest_of_one_platform_image(
    media_type: object,
) -> None:
    index = {"manifests": [{"mediaType": media_type, "digest": "sha256:" + "1" * 64, "size": 1}]}
    with pytest.raises(PlatformManifestError, match="lists the manifest of one platform image, not an index"):
        staged_manifest_digest(json.dumps(index).encode())


@pytest.mark.parametrize("where", ["manifest", "config", "layer"])
def test_a_manifest_that_holds_too_many_annotations_names_the_part_of_the_manifest_that_does(where: str) -> None:
    document = json.loads(MANIFEST)
    crowded = {f"key_{number}": "x" for number in range(MAX_ANNOTATIONS + 1)}
    if where == "manifest":
        document["annotations"] = crowded
    elif where == "config":
        document["config"]["annotations"] = crowded
    else:
        document["layers"][0]["annotations"] = crowded
    with pytest.raises(PlatformManifestError, match="holds more annotations than a manifest may") as refused:
        platform_manifest_of(json.dumps(document).encode(), BUILT_IN_REDACTION_POLICY, "a manifest")
    assert refused.value.reason == "over_its_limits"
    assert str(refused.value).startswith(
        {"manifest": "a manifest", "config": "a manifest config"}.get(where, "a manifest layer 0")
    )


@pytest.mark.parametrize("listed", [{}, {"mediaType": ["x"]}])
def test_an_index_that_names_no_type_is_refused_as_an_index_and_not_as_an_unknown_type(
    listed: dict[str, object],
) -> None:
    index = json.dumps({"schemaVersion": 2, "manifests": []} | listed).encode()
    with pytest.raises(PlatformManifestError, match="lists manifests, as an image index does"):
        platform_manifest_of(index, BUILT_IN_REDACTION_POLICY, "a manifest")
