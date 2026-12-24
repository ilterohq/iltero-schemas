"""Whether a kept report is about its platform image, by digest only, and the platform images of an image."""

from __future__ import annotations

import json
from typing import Any

import pytest

from iltero_schemas.models.image.platform_manifest import PlatformManifest, platform_manifest_of
from iltero_schemas.models.image.report_matches_platform import (
    PlatformImage,
    platform_images_in_index,
    platform_images_of,
    report_matches_platform_image,
)
from iltero_schemas.models.image.scanner_reports.grype import read_grype_image_report
from iltero_schemas.models.image.scanner_reports.trivy import read_trivy_image_report
from iltero_schemas.redaction.common.policy import BUILT_IN_REDACTION_POLICY
from tests.conftest import VECTORS

REPORTS = VECTORS / "scanner_reports" / "image"
GRYPE = read_grype_image_report(json.loads((REPORTS / "kept" / "alpine310_grype.json").read_text(encoding="utf-8")))
TRIVY = read_trivy_image_report(json.loads((REPORTS / "kept" / "alpine310_trivy.json").read_text(encoding="utf-8")))
MANIFEST = platform_manifest_of(
    (REPORTS / "given" / "alpine310_manifest.json").read_bytes(), BUILT_IN_REDACTION_POLICY, "the manifest"
)
OTHER = "sha256:" + "1" * 64


def test_a_grype_report_is_tied_by_the_manifest_it_holds() -> None:
    assert report_matches_platform_image(GRYPE, GRYPE.manifest_digest, None) == "matches"
    assert report_matches_platform_image(GRYPE, OTHER, MANIFEST) == "names_another_image"


def test_a_trivy_report_is_tied_by_the_kept_manifest() -> None:
    assert report_matches_platform_image(TRIVY, MANIFEST.digest, MANIFEST) == "matches"


def test_a_trivy_report_without_a_manifest_is_not_confirmed() -> None:
    assert report_matches_platform_image(TRIVY, MANIFEST.digest, None) == "not_confirmed"


def test_a_manifest_of_another_platform_image_or_configuration_names_another_image() -> None:
    assert report_matches_platform_image(TRIVY, OTHER, MANIFEST) == "names_another_image"
    other_configuration = PlatformManifest(MANIFEST.digest, MANIFEST.media_type, OTHER, MANIFEST.layer_count)
    assert report_matches_platform_image(TRIVY, MANIFEST.digest, other_configuration) == "names_another_image"


def test_an_image_pushed_as_a_single_manifest_is_its_own_platform_image() -> None:
    assert platform_images_of(OTHER, None) == [PlatformImage(OTHER, None)]


def _index(*manifests: dict[str, Any]) -> bytes:
    return json.dumps({"schemaVersion": 2, "manifests": list(manifests)}).encode("utf-8")


def _entry(digest: str, platform: dict[str, Any] | None) -> dict[str, Any]:
    entry: dict[str, Any] = {"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": digest, "size": 1}
    if platform is not None:
        entry["platform"] = platform
    return entry


ARM = "sha256:" + "2" * 64
AMD = "sha256:" + "3" * 64


def test_an_index_gives_its_platform_images_by_digest_with_their_platforms() -> None:
    index = _index(
        _entry(AMD, {"os": "linux", "architecture": "arm64", "variant": "v8"}),
        _entry(ARM, {"os": "linux", "architecture": "amd64"}),
        {
            **_entry("sha256:" + "4" * 64, {"os": "unknown", "architecture": "unknown"}),
            "annotations": {"vnd.docker.reference.type": "attestation-manifest", "vnd.docker.reference.digest": ARM},
        },
    )
    assert platform_images_of(OTHER, index) == [PlatformImage(ARM, "linux/amd64"), PlatformImage(AMD, "linux/arm64/v8")]


def test_an_index_entry_with_no_platform_has_none() -> None:
    assert platform_images_of(OTHER, _index(_entry(ARM, None))) == [PlatformImage(ARM, None)]


def test_an_index_naming_one_platform_image_with_two_platforms_is_refused() -> None:
    index = _index(
        _entry(ARM, {"os": "linux", "architecture": "amd64"}), _entry(ARM, {"os": "linux", "architecture": "arm"})
    )
    with pytest.raises(ValueError, match="names each platform image with one platform"):
        platform_images_of(OTHER, index)


@pytest.mark.parametrize(
    ("platform", "message"),
    [
        ({"os": "linux"}, "by its os and architecture"),
        ({"os": "linux", "architecture": ""}, "by its os and architecture"),
        ({"os": "linux", "architecture": "arm", "variant": 7}, "variant as text"),
    ],
)
def test_an_index_naming_a_platform_without_its_parts_is_refused(platform: dict[str, Any], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        platform_images_of(OTHER, _index(_entry(ARM, platform)))


@pytest.mark.parametrize(
    "platform",
    [
        {"os": "linux\n", "architecture": "arm"},
        {"os": "linux", "architecture": "ar‮m"},
        {"os": "linux", "architecture": "arm", "variant": "v\x00"},
        {"os": "l" * 64, "architecture": "a" * 64, "variant": "v"},
    ],
    ids=["a new line", "a direction override", "a null character", "a name over the bound"],
)
def test_an_index_naming_a_platform_that_is_not_plain_text_of_bounded_length_is_refused(
    platform: dict[str, Any],
) -> None:
    with pytest.raises(ValueError, match="control characters|at most 128 characters"):
        platform_images_of(OTHER, _index(_entry(ARM, platform)))


def test_an_index_naming_a_platform_of_exactly_the_longest_length_is_read() -> None:
    platform = {"os": "l" * 63, "architecture": "a" * 63}
    assert platform_images_of(OTHER, _index(_entry(ARM, platform))) == [PlatformImage(ARM, f"{'l' * 63}/{'a' * 63}")]


@pytest.mark.parametrize("document", [None, [], {}, {"manifests": None}, {"manifests": [1]}], ids=repr)
def test_a_document_that_is_not_an_image_index_is_refused_and_never_read_as_one_with_no_platform_image(
    document: object,
) -> None:
    with pytest.raises(ValueError, match="an image index lists its manifests"):
        platform_images_in_index(document)
