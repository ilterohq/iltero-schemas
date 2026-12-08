"""The attached build record vectors: the manifest of a build's record attached to its image, and the manifests the
reader refuses.

``attached_build_records/`` holds, for the record ``records/image/tracked_run_build.json`` and its run statement, the
manifest attached to the image's index, the manifest attached to a platform image of the index, and the first with a
tool's creation annotation; its ``cases.json`` gives what reading each yields, and its ``digests.json`` the digest of
each file. ``attached_build_records_invalid/cases.json`` holds one manifest for each rule of the reader that refuses
one, as text (a manifest that is not JSON has no other form), with the message the reader gives.

``refresh_vectors.py`` writes the files from the record and the statement as they are on disk. The layers a manifest
names are the record's file and the canonical JSON (RFC 8785) of the statement's envelope.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.models.common.sent_documents import RECORD_LIMITS
from iltero_schemas.models.image.attached_build_record import (
    ATTACHED_BUILD_RECORD_ARTIFACT_TYPE,
    ATTACHED_BUILD_RECORD_LIMITS,
    EMPTY_CONFIG_BYTES,
    EMPTY_CONFIG_MEDIA_TYPE,
    MAX_ATTACHED_BUILD_RECORD_ANNOTATIONS,
    RECORD_LAYER_MEDIA_TYPE,
    RUN_STATEMENT_LAYER_MEDIA_TYPE,
    AttachedBuildRecordError,
    read_attached_build_record,
)
from iltero_schemas.models.image.naming import OCI_INDEX_MEDIA_TYPE
from iltero_schemas.models.image.platform_manifest import OCI_MANIFEST_MEDIA_TYPE
from iltero_schemas.statement.envelope import MAX_RUN_STATEMENT_BYTES

BUILD = "image/tracked_run_build.json"
# A creation time a tool adds, fixed so the vector is.
CREATED_ANNOTATION = {"org.opencontainers.image.created": "2026-11-10T08:30:00Z"}
MANIFEST_NAMES = (
    "tracked_run_build.json",
    "tracked_run_build_on_one_platform.json",
    "tracked_run_build_with_a_creation_annotation.json",
)


def descriptor(media_type: str, data: bytes) -> dict[str, Any]:
    """The descriptor of the file ``data`` of ``media_type``."""
    return {"mediaType": media_type, "digest": digest(data), "size": len(data)}


def manifest_document(
    subject: dict[str, Any], record: bytes, statement: bytes, annotations: dict[str, str] | None = None
) -> dict[str, Any]:
    """The manifest that attaches the record and the run statement (the envelope's bytes) to ``subject``, a descriptor
    of the image."""
    document: dict[str, Any] = {
        "schemaVersion": 2,
        "mediaType": OCI_MANIFEST_MEDIA_TYPE,
        "artifactType": ATTACHED_BUILD_RECORD_ARTIFACT_TYPE,
        "config": descriptor(EMPTY_CONFIG_MEDIA_TYPE, EMPTY_CONFIG_BYTES),
        "layers": [descriptor(RECORD_LAYER_MEDIA_TYPE, record), descriptor(RUN_STATEMENT_LAYER_MEDIA_TYPE, statement)],
        "subject": subject,
    }
    if annotations is not None:
        document["annotations"] = annotations
    return document


def subject_of(image_digest: str, media_type: str) -> dict[str, Any]:
    """The descriptor of an image of ``media_type`` whose digest is ``image_digest``; the size is that of a small
    manifest, which no rule reads."""
    return {"mediaType": media_type, "digest": image_digest, "size": 1024}


def _sources(vectors: Path) -> tuple[bytes, bytes, str, str]:
    record = (vectors / "records" / BUILD).read_bytes()
    statement = canonical_bytes(json.loads((vectors / "run_statements" / BUILD).read_bytes()))
    change = json.loads(record)["change"]
    return record, statement, change["image"]["digest"], change["platform_digests"][0]


def _refusals(valid: dict[str, Any]) -> list[tuple[str, str]]:
    """Each manifest the reader refuses, as text, with the name of its case: ``valid`` changed by one rule's break."""

    def changed(*steps: Any) -> str:
        document = copy.deepcopy(valid)
        for step in steps:
            step(document)
        return canonical_bytes(document).decode("utf-8")

    def put(where: str, value: Any) -> Any:
        def step(document: dict[str, Any]) -> None:
            target: Any = document
            *path, last = where.split(".")
            for part in path:
                target = target[int(part)] if part.isdigit() else target[part]
            target[int(last) if isinstance(target, list) else last] = value

        return step

    def drop(where: str) -> Any:
        def step(document: dict[str, Any]) -> None:
            target: Any = document
            *path, last = where.split(".")
            for part in path:
                target = target[int(part)] if part.isdigit() else target[part]
            del target[last]

        return step

    def three_layers(document: dict[str, Any]) -> None:
        document["layers"].append(document["layers"][0])

    def swapped(document: dict[str, Any]) -> None:
        document["layers"].reverse()

    def one_layer(document: dict[str, Any]) -> None:
        document["layers"].pop()

    too_many = {f"note{number}": "text" for number in range(MAX_ATTACHED_BUILD_RECORD_ANNOTATIONS + 1)}
    padded = changed(put("annotations", {"padding": "x" * ATTACHED_BUILD_RECORD_LIMITS.max_bytes}))
    return [
        ("a_manifest_larger_than_one_may_be", padded),
        ("a_manifest_that_is_not_json", '{"schemaVersion": 2,}'),
        ("a_manifest_with_a_key_twice", '{"schemaVersion":2,"schemaVersion":2}'),
        ("a_manifest_with_another_field", changed(put("urls", ["https://example.com"]))),
        ("a_manifest_that_is_not_an_object", "[]"),
        ("a_manifest_of_another_schema_version", changed(put("schemaVersion", 1))),
        ("a_manifest_of_another_media_type", changed(put("mediaType", OCI_INDEX_MEDIA_TYPE))),
        ("a_manifest_of_another_artifact_type", changed(put("artifactType", "application/vnd.example.other+json"))),
        ("a_manifest_with_no_artifact_type", changed(drop("artifactType"))),
        ("a_descriptor_with_another_key", changed(put("layers.0.urls", ["https://example.com"]))),
        ("a_descriptor_with_no_size", changed(drop("layers.0.size"))),
        ("a_descriptor_whose_size_is_a_boolean", changed(put("layers.0.size", True))),
        ("a_descriptor_whose_size_is_negative", changed(put("layers.0.size", -1))),
        ("a_descriptor_whose_digest_is_not_sha256", changed(put("layers.0.digest", "sha512:" + "0" * 128))),
        ("a_descriptor_whose_media_type_is_not_text", changed(put("layers.0.mediaType", 7))),
        ("a_configuration_of_another_digest", changed(put("config.digest", "sha256:" + "0" * 64))),
        ("a_configuration_of_another_media_type", changed(put("config.mediaType", "application/json"))),
        ("a_configuration_of_another_size", changed(put("config.size", 3))),
        ("a_subject_of_another_media_type", changed(put("subject.mediaType", RECORD_LAYER_MEDIA_TYPE))),
        ("a_subject_of_another_image", changed(put("subject.digest", "sha256:" + "0" * 64))),
        ("a_manifest_with_no_subject", changed(drop("subject"))),
        ("a_manifest_with_one_layer", changed(one_layer)),
        ("a_manifest_with_three_layers", changed(three_layers)),
        ("a_manifest_with_its_layers_swapped", changed(swapped)),
        ("a_record_layer_larger_than_a_record_may_be", changed(put("layers.0.size", RECORD_LIMITS.max_bytes + 1))),
        (
            "a_run_statement_layer_larger_than_a_statement_may_be",
            changed(put("layers.1.size", MAX_RUN_STATEMENT_BYTES + 1)),
        ),
        ("annotations_that_are_not_an_object", changed(put("annotations", ["a"]))),
        ("an_annotation_with_a_control_character", changed(put("annotations", {"note": "a\u0007b"}))),
        ("an_annotation_that_is_not_text", changed(put("annotations", {"note": 3}))),
        ("more_annotations_than_a_manifest_may_carry", changed(put("annotations", too_many))),
        ("a_descriptor_with_annotations_that_are_not_text", changed(put("layers.0.annotations", {"note": 3}))),
    ]


def attached_build_record_vectors(vectors: Path) -> dict[Path, bytes]:
    """The files of ``attached_build_records/`` and ``attached_build_records_invalid/``, from the record and run
    statement of ``BUILD`` as they are in ``vectors``."""
    record, statement, index, platform = _sources(vectors)
    manifests = {
        MANIFEST_NAMES[0]: (index, OCI_INDEX_MEDIA_TYPE, None),
        MANIFEST_NAMES[1]: (platform, OCI_MANIFEST_MEDIA_TYPE, None),
        MANIFEST_NAMES[2]: (index, OCI_INDEX_MEDIA_TYPE, CREATED_ANNOTATION),
    }
    folder = vectors / "attached_build_records"
    files: dict[Path, bytes] = {}
    cases = []
    for name, (image_digest, media_type, extra) in manifests.items():
        data = canonical_bytes(manifest_document(subject_of(image_digest, media_type), record, statement, extra))
        files[folder / name] = data
        read = read_attached_build_record(data, image_digest)
        cases.append(
            {
                "manifest": name,
                "image_digest": image_digest,
                "record_layer": {"digest": read.record.digest, "size": read.record.size},
                "run_statement_layer": {"digest": read.run_statement.digest, "size": read.run_statement.size},
            }
        )
    files[folder / "cases.json"] = _dump(cases)
    files[folder / "digests.json"] = _dump({name: digest(files[folder / name]) for name in manifests})
    valid = json.loads(files[folder / MANIFEST_NAMES[0]])
    invalid = []
    for name, text in _refusals(valid):
        try:
            read_attached_build_record(text.encode("utf-8"), index)
        except AttachedBuildRecordError as error:
            invalid.append({"name": name, "image_digest": index, "manifest": text, "message": str(error)})
        else:
            raise ValueError(f"the reader accepts the manifest of the case {name}")
    files[vectors / "attached_build_records_invalid" / "cases.json"] = _dump(invalid)
    return files


def _dump(document: object) -> bytes:
    return json.dumps(document, indent=2, ensure_ascii=False).encode("utf-8") + b"\n"
