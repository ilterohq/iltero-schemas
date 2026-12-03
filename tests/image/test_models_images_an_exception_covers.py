"""The images an exception about findings covers: told apart by kind, an image repository matched exactly."""

from __future__ import annotations

import pytest
from pydantic import TypeAdapter, ValidationError

from iltero_schemas.models.common.git import GitRepository
from iltero_schemas.models.image.images_an_exception_covers import (
    BuildsOfASourceRepository,
    ExternalImagesOfAnImageRepository,
    ImagesAnExceptionCovers,
    images_key,
)
from iltero_schemas.models.image.vulnerability_exceptions import VULNERABILITY_FINDINGS_KIND, finding_scope_key

IMAGES: TypeAdapter[BuildsOfASourceRepository | ExternalImagesOfAnImageRepository] = TypeAdapter(
    ImagesAnExceptionCovers
)
SOURCE = GitRepository(host="github", instance="github.com", repository_id="7001")
BUILDS = BuildsOfASourceRepository(kind="builds", source_repository=SOURCE)
NGINX = ExternalImagesOfAnImageRepository(kind="external_images", image_repository="docker.io/library/nginx")


def test_the_kind_tells_the_images_apart() -> None:
    assert IMAGES.validate_python({"kind": "builds", "source_repository": SOURCE.model_dump()}) == BUILDS
    assert IMAGES.validate_python({"kind": "external_images", "image_repository": NGINX.image_repository}) == NGINX


def test_a_kind_other_than_builds_or_external_images_is_refused() -> None:
    with pytest.raises(ValidationError, match="does not match any of the expected tags"):
        IMAGES.validate_python({"kind": "snapshots", "image_repository": NGINX.image_repository})


@pytest.mark.parametrize(
    "repository", ["nginx", "index.docker.io/library/nginx", "docker.io/library/Nginx", "docker.io/library/nginx:1"]
)
def test_an_image_repository_not_in_its_one_spelling_is_refused(repository: str) -> None:
    with pytest.raises(ValidationError):
        IMAGES.validate_python({"kind": "external_images", "image_repository": repository})


def test_the_fields_of_the_other_kind_are_refused() -> None:
    with pytest.raises(ValidationError):
        IMAGES.validate_python({"kind": "builds", "image_repository": NGINX.image_repository})
    with pytest.raises(ValidationError):
        IMAGES.validate_python({"kind": "external_images", "source_repository": SOURCE.model_dump()})


def test_the_key_of_one_kind_never_equals_the_key_of_the_other() -> None:
    assert images_key(BUILDS) == ("builds", "github", "github.com", "7001")
    assert images_key(NGINX) == ("external_images", "docker.io/library/nginx")
    assert images_key(BUILDS) != images_key(NGINX)


def test_an_image_repository_that_only_starts_the_same_has_another_key() -> None:
    unprivileged = ExternalImagesOfAnImageRepository(
        kind="external_images", image_repository="docker.io/library/nginx-unprivileged"
    )
    assert images_key(NGINX) != images_key(unprivileged)


def test_the_scope_key_of_a_finding_holds_the_kind_of_images_before_the_finding() -> None:
    key = finding_scope_key(NGINX, "CVE-2026-5001", "pkg:apk/wolfi/libxml2", "2.13.1-r0")
    assert key == (
        VULNERABILITY_FINDINGS_KIND,
        ("external_images", "docker.io/library/nginx"),
        "CVE-2026-5001",
        "pkg:apk/wolfi/libxml2",
        "2.13.1-r0",
    )
    assert key != finding_scope_key(BUILDS, "CVE-2026-5001", "pkg:apk/wolfi/libxml2", "2.13.1-r0")
