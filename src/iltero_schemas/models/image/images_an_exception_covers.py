"""The images an exception about vulnerability findings covers: the builds of one source repository, or the external
images accepted from one image repository.

``ImagesAnExceptionCovers`` is told apart by ``kind``. ``builds`` names the git repository the server accepted a build
from (``AcceptedBuild.repository``). ``external_images`` names the image repository of an accepted external image
(``AcceptedExternalImage.repository``) and covers every accepted digest of it. An image repository is matched exactly
as written, in its one spelling (``ImageRepository``): ``docker.io/library/nginx`` does not cover
``docker.io/library/nginx-unprivileged``. An exception of one kind never covers an image of the other.

A reader takes the images a deploy is covered by only from what the server accepted
(``models.image.deploy.accepted_scans``), never from the repository the pipeline names.
"""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import Field

from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.git import GitRepository
from iltero_schemas.models.image.naming import ImageRepository

__all__ = ["BuildsOfASourceRepository", "ExternalImagesOfAnImageRepository", "ImagesAnExceptionCovers", "images_key"]


class BuildsOfASourceRepository(StrictModel):
    """The builds the server accepted from one source repository, whichever image each pushed."""

    kind: Literal["builds"]
    """Always ``builds``, which tells coverage of a source repository's builds apart from coverage of external
    images."""
    source_repository: GitRepository
    """The git repository whose accepted builds the exception covers, whichever image each build pushed."""


class ExternalImagesOfAnImageRepository(StrictModel):
    """The external images the server accepted from one image repository, whichever digest each has."""

    kind: Literal["external_images"]
    """Always ``external_images``, which tells coverage of an image repository's external images apart from coverage of
    builds."""
    image_repository: ImageRepository
    """The image repository whose accepted external images the exception covers, whatever their digest;
    written in full: its registry host, ``docker.io`` for Docker Hub, then its path, with Docker Hub's
    ``library/`` namespace for an official image, in lower case; matched exactly."""


ImagesAnExceptionCovers = Annotated[
    BuildsOfASourceRepository | ExternalImagesOfAnImageRepository, Field(discriminator="kind")
]


def images_key(images: BuildsOfASourceRepository | ExternalImagesOfAnImageRepository) -> tuple[str, ...]:
    """What tells one set of images from another: its kind, then its source repository's git host, the host's instance
    and its id there, or its image repository. A key of one kind never equals one of the other."""
    if isinstance(images, BuildsOfASourceRepository):
        source = images.source_repository
        return (images.kind, source.host, source.instance, source.repository_id)
    return (images.kind, images.image_repository)
