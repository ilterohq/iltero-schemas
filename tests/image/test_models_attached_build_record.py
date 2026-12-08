"""A build's record attached to its image: the manifest of the artifact that refers to the image, read strictly."""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest

from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.models.common.sent_documents import RECORD_LIMITS
from iltero_schemas.models.image.attached_build_record import (
    ANOTHER_IMAGE,
    ATTACHED_BUILD_RECORD_ARTIFACT_TYPE,
    ATTACHED_BUILD_RECORD_LIMITS,
    BAD_ANNOTATIONS,
    BAD_DESCRIPTOR,
    EMPTY_CONFIG_BYTES,
    EMPTY_CONFIG_DIGEST,
    EMPTY_CONFIG_MEDIA_TYPE,
    LAYER_TOO_LARGE,
    MAX_ATTACHED_BUILD_RECORD_ANNOTATIONS,
    NOT_A_MANIFEST,
    NOT_EMPTY_CONFIG,
    NOT_WITHIN_LIMITS,
    RECORD_LAYER_MEDIA_TYPE,
    RUN_STATEMENT_LAYER_MEDIA_TYPE,
    UNKNOWN_FIELD,
    WRONG_ARTIFACT_TYPE,
    WRONG_LAYERS,
    AttachedBuildRecordError,
    read_attached_build_record,
)
from iltero_schemas.statement.envelope import MAX_RUN_STATEMENT_BYTES
from tests.conftest import VECTORS

VALID = VECTORS / "attached_build_records"
INVALID = VECTORS / "attached_build_records_invalid" / "cases.json"
VALID_CASES: list[dict[str, Any]] = json.loads((VALID / "cases.json").read_text(encoding="utf-8"))
INVALID_CASES: list[dict[str, Any]] = json.loads(INVALID.read_text(encoding="utf-8"))
RECORD = (VECTORS / "records" / "image" / "tracked_run_build.json").read_bytes()
STATEMENT = canonical_bytes(json.loads((VECTORS / "run_statements" / "image" / "tracked_run_build.json").read_bytes()))
INDEX = json.loads(RECORD)["change"]["image"]["digest"]
MANIFEST: dict[str, Any] = json.loads((VALID / "tracked_run_build.json").read_bytes())


def _refused(document: Any, image: str = INDEX) -> str:
    data = document if isinstance(document, bytes) else canonical_bytes(document)
    with pytest.raises(AttachedBuildRecordError) as refused:
        read_attached_build_record(data, image)
    return str(refused.value)


def _changed(**fields: Any) -> dict[str, Any]:
    document = copy.deepcopy(MANIFEST)
    document.update(fields)
    return document


def _layer(**fields: Any) -> dict[str, Any]:
    return {**MANIFEST["layers"][0], **fields}


def test_an_attached_build_record_is_read() -> None:
    read = read_attached_build_record((VALID / "tracked_run_build.json").read_bytes(), INDEX)
    assert read.subject_digest == INDEX
    assert (read.record.digest, read.record.size) == (digest(RECORD), len(RECORD))
    assert (read.run_statement.digest, read.run_statement.size) == (digest(STATEMENT), len(STATEMENT))


@pytest.mark.parametrize("case", VALID_CASES, ids=lambda case: case["manifest"])
def test_each_valid_manifest_vector_is_read_as_its_case_says(case: dict[str, Any]) -> None:
    read = read_attached_build_record((VALID / case["manifest"]).read_bytes(), case["image_digest"])
    assert {"digest": read.record.digest, "size": read.record.size} == case["record_layer"]
    assert {"digest": read.run_statement.digest, "size": read.run_statement.size} == case["run_statement_layer"]


def test_a_manifest_attached_to_a_platform_image_is_read_for_that_image_only() -> None:
    platform = json.loads(RECORD)["change"]["platform_digests"][0]
    data = (VALID / "tracked_run_build_on_one_platform.json").read_bytes()
    assert read_attached_build_record(data, platform).subject_digest == platform
    assert _refused(data, INDEX) == ANOTHER_IMAGE


@pytest.mark.parametrize("case", INVALID_CASES, ids=lambda case: case["name"])
def test_each_refused_manifest_vector_gives_its_message(case: dict[str, Any]) -> None:
    assert _refused(case["manifest"].encode("utf-8"), case["image_digest"]) == case["message"]


def test_the_refused_manifest_vectors_hold_each_message_of_the_reader() -> None:
    messages = {
        NOT_WITHIN_LIMITS,
        UNKNOWN_FIELD,
        NOT_A_MANIFEST,
        WRONG_ARTIFACT_TYPE,
        BAD_DESCRIPTOR,
        NOT_EMPTY_CONFIG,
        ANOTHER_IMAGE,
        WRONG_LAYERS,
        LAYER_TOO_LARGE,
        BAD_ANNOTATIONS,
    }
    assert {case["message"] for case in INVALID_CASES} == messages


def test_a_manifest_larger_than_one_may_be_or_not_strict_json_is_refused() -> None:
    assert _refused(b"x" * (ATTACHED_BUILD_RECORD_LIMITS.max_bytes + 1)) == NOT_WITHIN_LIMITS
    assert _refused(b'{"schemaVersion": 2,}') == NOT_WITHIN_LIMITS
    assert _refused(b'{"schemaVersion": 2, "schemaVersion": 2}') == NOT_WITHIN_LIMITS
    assert _refused(b"[" * 100 + b"]" * 100) == NOT_WITHIN_LIMITS


def test_a_manifest_holds_only_the_fields_of_an_image_manifest() -> None:
    assert _refused(_changed(urls=[])) == UNKNOWN_FIELD
    assert _refused(b"[]") == UNKNOWN_FIELD


def test_a_manifest_is_one_of_the_open_container_initiative_of_schema_version_2() -> None:
    assert _refused(_changed(schemaVersion=1)) == NOT_A_MANIFEST
    assert _refused(_changed(mediaType="application/vnd.oci.image.index.v1+json")) == NOT_A_MANIFEST


def test_a_manifest_names_the_artifact_type_of_a_builds_record() -> None:
    assert MANIFEST["artifactType"] == ATTACHED_BUILD_RECORD_ARTIFACT_TYPE
    assert _refused(_changed(artifactType="application/vnd.example.other+json")) == WRONG_ARTIFACT_TYPE


@pytest.mark.parametrize(
    "layer",
    [
        {"urls": ["https://example.com"]},
        {"data": "e30="},
        {"artifactType": "application/json"},
    ],
    ids=["urls", "data", "artifact type"],
)
def test_a_descriptor_with_another_key_is_refused(layer: dict[str, Any]) -> None:
    document = _changed(layers=[_layer(**layer), MANIFEST["layers"][1]])
    assert _refused(document) == BAD_DESCRIPTOR


@pytest.mark.parametrize(
    "layer",
    [
        _layer(size=True),
        _layer(size=-1),
        _layer(size="3"),
        _layer(digest="sha512:" + "0" * 128),
        _layer(digest="sha256:" + "A" * 64),
        _layer(mediaType=7),
        _layer(mediaType="a\u0007b"),
    ],
    ids=["boolean size", "negative size", "size as text", "another algorithm", "upper case digest", "type", "control"],
)
def test_a_descriptor_names_a_file_by_a_plain_type_a_sha256_digest_and_a_size_of_at_least_zero(
    layer: dict[str, Any],
) -> None:
    assert _refused(_changed(layers=[layer, MANIFEST["layers"][1]])) == BAD_DESCRIPTOR


def test_a_descriptor_missing_a_key_is_refused() -> None:
    for key in ("mediaType", "digest", "size"):
        layer = {name: value for name, value in MANIFEST["layers"][0].items() if name != key}
        assert _refused(_changed(layers=[layer, MANIFEST["layers"][1]])) == BAD_DESCRIPTOR


def test_the_empty_config_digest_is_the_digest_of_two_bytes() -> None:
    assert EMPTY_CONFIG_BYTES == b"{}"
    assert EMPTY_CONFIG_DIGEST == digest(b"{}")
    assert EMPTY_CONFIG_DIGEST == "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
    assert MANIFEST["config"] == {"mediaType": EMPTY_CONFIG_MEDIA_TYPE, "digest": EMPTY_CONFIG_DIGEST, "size": 2}


def test_the_configuration_is_the_empty_descriptor() -> None:
    for changed in ({"digest": "sha256:" + "0" * 64}, {"mediaType": "application/json"}, {"size": 3}):
        assert _refused(_changed(config={**MANIFEST["config"], **changed})) == NOT_EMPTY_CONFIG
    noted = _changed(config={**MANIFEST["config"], "annotations": {"note": "text"}})
    assert read_attached_build_record(canonical_bytes(noted), INDEX)


def test_the_subject_is_an_index_or_a_manifest_whose_digest_is_the_image_asked_about() -> None:
    assert _refused(_changed(subject={**MANIFEST["subject"], "mediaType": RECORD_LAYER_MEDIA_TYPE})) == ANOTHER_IMAGE
    assert _refused(MANIFEST, "sha256:" + "0" * 64) == ANOTHER_IMAGE
    for media_type in (
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    ):
        assert read_attached_build_record(
            canonical_bytes(_changed(subject={**MANIFEST["subject"], "mediaType": media_type})), INDEX
        )


def test_a_manifest_with_no_subject_is_refused() -> None:
    document = _changed()
    del document["subject"]
    assert _refused(document) == BAD_DESCRIPTOR


def test_a_manifest_holds_two_layers_the_record_then_its_run_statement() -> None:
    record, statement = MANIFEST["layers"]
    assert (record["mediaType"], statement["mediaType"]) == (RECORD_LAYER_MEDIA_TYPE, RUN_STATEMENT_LAYER_MEDIA_TYPE)
    for layers in ([record], [record, statement, statement], [statement, record], [record, record], []):
        assert _refused(_changed(layers=layers)) == WRONG_LAYERS
    assert _refused(_changed(layers="two")) == WRONG_LAYERS


def test_a_layer_larger_than_what_it_holds_may_be_is_refused() -> None:
    record, statement = MANIFEST["layers"]
    assert read_attached_build_record(
        canonical_bytes(_changed(layers=[{**record, "size": RECORD_LIMITS.max_bytes}, statement])), INDEX
    )
    for layers in (
        [{**record, "size": RECORD_LIMITS.max_bytes + 1}, statement],
        [record, {**statement, "size": MAX_RUN_STATEMENT_BYTES + 1}],
    ):
        assert _refused(_changed(layers=layers)) == LAYER_TOO_LARGE


def test_annotations_are_ignored() -> None:
    noted = _changed(annotations={"org.opencontainers.image.created": "2026-11-10T08:30:00Z"})
    noted["layers"][0]["annotations"] = {"note": "text"}
    assert read_attached_build_record(canonical_bytes(noted), INDEX) == read_attached_build_record(
        canonical_bytes(MANIFEST), INDEX
    )


def test_annotations_are_plain_text_within_the_bound() -> None:
    at_the_bound = {f"note{number}": "text" for number in range(MAX_ATTACHED_BUILD_RECORD_ANNOTATIONS)}
    assert read_attached_build_record(canonical_bytes(_changed(annotations=at_the_bound)), INDEX)
    for bad in (
        {**at_the_bound, "one more": "text"},
        ["text"],
        {"note": 3},
        {"note": "a\u0007b"},
        {"a\u0007b": "text"},
    ):
        assert _refused(_changed(annotations=bad)) == BAD_ANNOTATIONS
    noted = _changed()
    noted["layers"][1]["annotations"] = {"note": 3}
    assert _refused(noted) == BAD_ANNOTATIONS


def test_a_refusal_never_repeats_what_it_refused() -> None:
    canary = "a-canary-value-that-must-not-be-shown"
    messages = [
        _refused(_changed(**{canary: 1})),
        _refused(_changed(artifactType=canary)),
        _refused(_changed(annotations={"note": ["x", canary]})),
        _refused(_changed(subject={**MANIFEST["subject"], "digest": canary})),
    ]
    assert all(canary not in message for message in messages)
