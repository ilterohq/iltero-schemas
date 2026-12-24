"""The raw index of an image built for several platforms, read strictly from its bytes.

An image index lists one platform image for each platform the image was built for, and the manifests of the build's
attestations. A stage keeps it byte for byte, as the pipeline gave it, since its digest is the image's own, so it cannot
be redacted: it is refused when the record's redaction policy would hide anything in it.
"""

from __future__ import annotations

from typing import Any

from iltero_schemas.models.common.sent_documents import (
    DEFAULT_REFUSAL_REASON,
    SentDocumentError,
    SentDocumentReason,
    read_given_sent_document,
    read_json_within,
)
from iltero_schemas.models.image.naming import platform_digests_in_index
from iltero_schemas.models.image.report_matches_platform import PlatformImage, platform_images_in_index
from iltero_schemas.models.image.sent_document_limits import IMAGE_INDEX_LIMITS
from iltero_schemas.redaction.common.policy import RedactionPolicy
from iltero_schemas.redaction.common.problems import redaction_problems

__all__ = ["ImageIndexError", "image_index_of", "read_image_index"]


class ImageIndexError(SentDocumentError):
    """Bytes that are not an image index, or an index the record's redaction policy would hide anything in. The message
    never repeats the file. ``platform_digests`` are the digests of the platform images the file lists, sorted, when the
    reader could read them (a redaction refusal, or a platform the reader refuses); otherwise empty, and always for a
    file that is not the one named or lies outside its limits, which is never parsed."""

    def __init__(
        self,
        message: str,
        reason: SentDocumentReason = DEFAULT_REFUSAL_REASON,
        platform_digests: tuple[str, ...] = (),
    ) -> None:
        super().__init__(message, reason)
        self.platform_digests = platform_digests


def _images_in(document: Any, policy: RedactionPolicy) -> list[PlatformImage]:
    """The platform images the parsed raw image index ``document`` lists, once the record's redaction ``policy`` is
    known to hide nothing in it."""
    try:
        digests = tuple(platform_digests_in_index(document))
    except SentDocumentError as error:
        raise ImageIndexError(str(error), error.reason) from None
    except ValueError as error:
        raise ImageIndexError(str(error)) from None
    if redaction_problems(policy, document, marks=[], anchors=[()], names=()).count:
        raise ImageIndexError(
            "an image index holds a value or a key the record's redaction policy would hide",
            "holds_a_redacted_value",
            digests,
        )
    try:
        return platform_images_in_index(document)
    except ValueError as error:
        raise ImageIndexError(str(error), platform_digests=digests) from None


def image_index_of(data: bytes, policy: RedactionPolicy) -> list[PlatformImage]:
    """The platform images the raw image index ``data`` lists, sorted by digest, each with the platform the index names
    for it (``platform_images_in_index``). Raises ``ImageIndexError`` for bytes that are not an image index, or an index
    the record's redaction ``policy`` would hide a value or a key in."""
    try:
        document = read_json_within(
            data, max_bytes=IMAGE_INDEX_LIMITS.max_bytes, max_values=IMAGE_INDEX_LIMITS.max_values
        )
    except SentDocumentError as error:
        raise ImageIndexError(str(error), error.reason) from None
    return _images_in(document, policy)


def read_image_index(
    data: bytes, *, size_bytes: int, named_digest: str, policy: RedactionPolicy
) -> list[PlatformImage]:
    """The platform images the raw image index in ``data`` lists, sent byte for byte as the register entry of
    ``size_bytes`` and ``named_digest``, read within ``IMAGE_INDEX_LIMITS``. Raises ``ImageIndexError`` otherwise
    (``read_given_sent_document``)."""
    try:
        document = read_given_sent_document(
            data, size_bytes=size_bytes, named_digest=named_digest, limits=IMAGE_INDEX_LIMITS
        )
    except SentDocumentError as error:
        raise ImageIndexError(str(error), error.reason) from None
    return _images_in(document, policy)
