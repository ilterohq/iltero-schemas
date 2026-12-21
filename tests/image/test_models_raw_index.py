"""A raw image index is read from its bytes as the pipeline gave them, within its limits, and refused when it is not an
index or holds anything the record's redaction policy would hide; a refusal keeps the platform images the file lists
when they could be read."""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import patch

import pytest

from iltero_schemas.canonical.common.encoding import digest
from iltero_schemas.models.common.strict_json import strict_json
from iltero_schemas.models.image.naming import MAX_INDEX_BYTES, MAX_PLATFORM_DIGESTS, MAX_PLATFORM_LENGTH
from iltero_schemas.models.image.raw_index import ImageIndexError, image_index_of, read_image_index
from iltero_schemas.models.image.sent_document_limits import IMAGE_INDEX_LIMITS
from iltero_schemas.redaction.common.policy import BUILT_IN_REDACTION_POLICY as POLICY
from tests.conftest import VECTORS

TWO_PLATFORMS = (VECTORS / "scanner_reports" / "image" / "given" / "two_platforms_index.json").read_bytes()
AMD = "sha256:" + "2" * 64
ARM = "sha256:" + "3" * 64
ATTESTATION = "sha256:" + "4" * 64
# The words of a key that names a credential, joined at run time so that no credential-shaped text is written here.
CREDENTIAL_KEY = "_".join(("db", "pass" + "word"))


def _read(data: bytes) -> list[tuple[str, str | None]]:
    found = read_image_index(data, size_bytes=len(data), named_digest=digest(data), policy=POLICY)
    return [(image.digest, image.platform) for image in found]


def _entry(image: str, platform: dict[str, str]) -> dict[str, Any]:
    return {
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "digest": image,
        "size": 1022,
        "platform": platform,
    }


def _buildx_index() -> bytes:
    """An index as a build with attestations writes it: two platform images, and for each a manifest of its attestation
    that names it by an annotation and has an unknown platform."""
    unknown = {"os": "unknown", "architecture": "unknown"}
    attestations = [
        {
            **_entry(ATTESTATION, unknown),
            "annotations": {"vnd.docker.reference.type": "attestation-manifest", "vnd.docker.reference.digest": image},
        }
        for image in (AMD, ARM)
    ]
    document = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [
            _entry(AMD, {"os": "linux", "architecture": "amd64"}),
            _entry(ARM, {"os": "linux", "architecture": "arm64"}),
            *attestations,
        ],
    }
    return json.dumps(document).encode()


def _with(document: dict[str, Any], **changed: Any) -> bytes:
    return json.dumps({**document, **changed}).encode()


def test_a_real_index_is_read_into_its_platform_images_with_their_platforms() -> None:
    assert _read(TWO_PLATFORMS) == [
        ("sha256:9db2934886712d877c932e07249c75a59e6ca27adfbccc05261987a17bef2d63", "linux/amd64"),
        ("sha256:e233f2058b0628266762f745a2c17e623b418e0090f47d223909d1f9a7d4367e", "linux/arm64/v8"),
    ]


def test_an_index_with_the_manifests_of_a_builds_attestations_is_not_refused() -> None:
    assert [image for image, _ in _read(_buildx_index())] == [AMD, ARM]


def test_the_index_limit_of_bytes_is_the_one_a_reader_refuses_an_index_above() -> None:
    assert IMAGE_INDEX_LIMITS.max_bytes == MAX_INDEX_BYTES


def test_an_index_within_its_value_limit_is_read_and_one_over_it_is_not() -> None:
    # A list of n zeros has n + 1 values: the list itself and each zero.
    at = b"[" + b",".join([b"0"] * (IMAGE_INDEX_LIMITS.max_values - 1)) + b"]"
    over = b"[" + b",".join([b"0"] * IMAGE_INDEX_LIMITS.max_values) + b"]"
    # Neither is an index, but only the one over the limit is refused for its size, before any of it is parsed.
    with pytest.raises(ImageIndexError, match="an image index lists its manifests"):
        _read(at)
    with pytest.raises(ImageIndexError, match="holds more values") as refused:
        _read(over)
    assert (refused.value.reason, refused.value.platform_digests) == ("over_its_limits", ())


def test_an_index_larger_than_its_byte_limit_is_refused_without_being_parsed() -> None:
    data = b" " * (IMAGE_INDEX_LIMITS.max_bytes + 1)
    with pytest.raises(ImageIndexError, match="larger than documents of its kind may be") as refused:
        _read(data)
    assert (refused.value.reason, refused.value.platform_digests) == ("over_its_limits", ())


def test_bytes_that_are_not_the_named_file_are_refused_without_being_parsed() -> None:
    with pytest.raises(ImageIndexError, match="not the file its register entry names") as refused:
        read_image_index(TWO_PLATFORMS, size_bytes=len(TWO_PLATFORMS), named_digest="sha256:" + "0" * 64, policy=POLICY)
    assert (refused.value.reason, refused.value.platform_digests) == ("not_the_named_file", ())
    with pytest.raises(ImageIndexError, match="not the file its register entry names"):
        read_image_index(TWO_PLATFORMS, size_bytes=1, named_digest=digest(TWO_PLATFORMS), policy=POLICY)


@pytest.mark.parametrize("data", [b"not json", b"[]", b'{"manifests": 1}'])
def test_bytes_that_are_not_an_index_are_a_document_not_of_their_kind_and_list_no_platform_images(data: bytes) -> None:
    with pytest.raises(ImageIndexError) as refused:
        _read(data)
    assert (refused.value.reason, refused.value.platform_digests) == ("not_a_document_of_its_kind", ())


def test_an_index_holding_a_credential_key_is_refused_and_still_lists_its_platform_images() -> None:
    document = json.loads(_buildx_index())
    with pytest.raises(ImageIndexError, match="redaction policy would hide") as refused:
        _read(_with(document, annotations={CREDENTIAL_KEY: "not a real value"}))
    assert (refused.value.reason, refused.value.platform_digests) == ("holds_a_redacted_value", (AMD, ARM))
    document["manifests"][0]["annotations"] = {CREDENTIAL_KEY: "not a real value"}
    with pytest.raises(ImageIndexError, match="redaction policy would hide") as refused:
        _read(json.dumps(document).encode())
    assert refused.value.reason == "holds_a_redacted_value"


def test_an_index_with_a_platform_the_reader_refuses_lists_its_platform_images() -> None:
    document = json.loads(_buildx_index())
    document["manifests"][0]["platform"]["os"] = "x" * (MAX_PLATFORM_LENGTH + 1)
    with pytest.raises(ImageIndexError, match="a platform name is at most") as refused:
        _read(json.dumps(document).encode())
    assert (refused.value.reason, refused.value.platform_digests) == ("not_a_document_of_its_kind", (AMD, ARM))


def test_the_message_of_a_refusal_repeats_nothing_from_the_file() -> None:
    document = json.loads(_buildx_index())
    document["annotations"] = {CREDENTIAL_KEY: "a value that must not be repeated"}
    with pytest.raises(ImageIndexError) as refused:
        _read(json.dumps(document).encode())
    assert CREDENTIAL_KEY not in str(refused.value) and "must not be repeated" not in str(refused.value)


def test_an_index_is_read_without_a_register_entry_by_the_form_the_cli_uses() -> None:
    assert [image.digest for image in image_index_of(_buildx_index(), POLICY)] == [AMD, ARM]
    with pytest.raises(ImageIndexError, match="redaction policy would hide"):
        image_index_of(_with(json.loads(_buildx_index()), annotations={CREDENTIAL_KEY: "x"}), POLICY)


def _with_an_attestation_describing(described: object) -> bytes:
    document = json.loads(_buildx_index())
    document["manifests"][2]["annotations"]["vnd.docker.reference.digest"] = described
    return json.dumps(document).encode()


@pytest.mark.parametrize("described", [[AMD], {"digest": AMD}], ids=["a list", "an object"])
def test_an_attestation_that_describes_no_digest_string_is_refused_as_an_index_and_never_raises_another_error(
    described: object,
) -> None:
    data = _with_an_attestation_describing(described)
    with pytest.raises(ImageIndexError, match="names a platform image the index lists") as refused:
        _read(data)
    assert (refused.value.reason, refused.value.platform_digests) == ("not_a_document_of_its_kind", ())
    with pytest.raises(ImageIndexError, match="names a platform image the index lists"):
        image_index_of(data, POLICY)


def test_an_index_at_exactly_its_byte_limit_is_read_and_one_byte_over_is_refused_for_its_size() -> None:
    padded = TWO_PLATFORMS.rstrip() + b" " * (IMAGE_INDEX_LIMITS.max_bytes - len(TWO_PLATFORMS.rstrip()))
    assert len(padded) == IMAGE_INDEX_LIMITS.max_bytes
    assert [image for image, _ in _read(padded)] == [image for image, _ in _read(TWO_PLATFORMS)]
    with pytest.raises(ImageIndexError, match="larger than documents of its kind may be") as refused:
        _read(padded + b" ")
    assert refused.value.reason == "over_its_limits"


def _index_of_platform_images(count: int) -> bytes:
    manifests = [_entry(f"sha256:{number:064x}", {"os": "linux", "architecture": "amd64"}) for number in range(count)]
    return json.dumps({"schemaVersion": 2, "manifests": manifests}).encode()


def test_an_index_of_the_most_platform_images_is_read_and_one_more_is_refused_as_over_its_limits() -> None:
    assert len(_read(_index_of_platform_images(MAX_PLATFORM_DIGESTS))) == MAX_PLATFORM_DIGESTS
    with pytest.raises(ImageIndexError, match="lists at most 64 platform images") as refused:
        _read(_index_of_platform_images(MAX_PLATFORM_DIGESTS + 1))
    assert (refused.value.reason, refused.value.platform_digests) == ("over_its_limits", ())


def test_a_platform_name_with_no_utf_8_form_is_refused_and_the_index_still_lists_its_platform_images() -> None:
    document = json.loads(_buildx_index())
    # Half of a surrogate pair, written as an escape: JSON allows it, text that is written out as UTF-8 does not.
    document["manifests"][0]["platform"]["os"] = "\ud800"
    with pytest.raises(ImageIndexError, match="a platform name is text that has a UTF-8 form") as refused:
        _read(json.dumps(document).encode())
    assert (refused.value.reason, refused.value.platform_digests) == ("not_a_document_of_its_kind", (AMD, ARM))


def test_an_index_is_parsed_once() -> None:
    with (
        patch("iltero_schemas.models.common.sent_documents.strict_json", wraps=strict_json) as parse,
        patch("iltero_schemas.models.image.naming.strict_json", wraps=strict_json) as parse_again,
    ):
        _read(TWO_PLATFORMS)
    assert parse.call_count + parse_again.call_count == 1
