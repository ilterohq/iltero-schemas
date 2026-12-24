"""The check of a file the plan stage of an image build sends with its record: each kind is read with its own reader,
and a refusal is a fixed sentence with a reason from a closed list."""

from __future__ import annotations

import base64
import json
from typing import Any

import pytest

from iltero_schemas.canonical.common.encoding import canonical_bytes, digest
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.document_names import DocumentName
from iltero_schemas.models.common.record_files import EvidenceRef
from iltero_schemas.models.common.sent_documents import SentDocumentError
from iltero_schemas.models.image.package_counts import PackageCountsError
from iltero_schemas.models.image.platform_manifest import PlatformManifestError
from iltero_schemas.models.image.raw_index import ImageIndexError
from iltero_schemas.models.image.scanner_reports.common import ReportError
from iltero_schemas.models.image.scanner_reports.readers import KeptReportAlreadyRead, read_kept_image_report
from iltero_schemas.models.image.sent_document_limits import sent_document_limits
from iltero_schemas.models.image.stage_files import sent_documents
from iltero_schemas.redaction.common.policy import policy_from_document
from iltero_schemas.redaction.image.sent_documents import check_sent_document
from tests.conftest import VECTORS
from tests.image.vulnerability_scan_records import COUNTS, GRYPE, INDEX, MANIFEST, TRIVY, scanned_build

KEPT = VECTORS / "scanner_reports" / "image" / "kept"
# Each kind of file, by the entry that names it, and the bytes the stage sends for it.
SENT: dict[str, tuple[DocumentName, bytes]] = {
    "plan/image-index.json": ("image_index", INDEX),
    "plan/scans/manifest.json": ("platform_manifest", MANIFEST),
    "plan/scans/packages.json": ("package_counts", COUNTS),
    "plan/scans/grype.json": ("image_scanner_report", GRYPE),
    "plan/scans/trivy.json": ("image_scanner_report", TRIVY),
}
KINDS: list[DocumentName] = sorted({kind for kind, _data in SENT.values()})
# The words of a key that names a credential, and the shape of an access key id, each joined at run time so that no
# credential-shaped text is written here.
CREDENTIAL_KEY = "_".join(("db", "pass" + "word"))
ACCESS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"


def _entry(car: CAR, ref_id: str) -> EvidenceRef:
    return next(ref for ref in car.evidence_refs if ref.ref_id == ref_id)


def _check(ref_id: str, data: bytes, *, sized_as: bytes | None = None) -> None:
    """Receive ``data`` as the entry ``ref_id``, whose register entry names ``sized_as`` (``data`` when None)."""
    car = scanned_build(tracked=True, index=True)
    named = data if sized_as is None else sized_as
    entry = _entry(car, ref_id).model_copy(update={"digest": digest(named), "size_bytes": len(named)})
    refs = [entry if ref.ref_id == ref_id else ref for ref in car.evidence_refs]
    changed = car.model_copy(update={"evidence_refs": refs})
    check_sent_document(changed, Stage.PLAN, entry, data)


def _first_of_kind(kind: DocumentName) -> str:
    return next(ref_id for ref_id, (name, _data) in SENT.items() if name == kind)


@pytest.mark.parametrize("ref_id", SENT)
def test_each_file_the_stage_sends_is_read_by_the_reader_of_its_kind(ref_id: str) -> None:
    _check(ref_id, SENT[ref_id][1])


def test_the_files_checked_are_every_file_the_stage_sends() -> None:
    car = scanned_build(tracked=True, index=True)
    assert {ref.ref_id for _name, ref in sent_documents(car, Stage.PLAN)} == set(SENT)


@pytest.mark.parametrize("kind", KINDS)
def test_bytes_that_are_not_the_file_the_entry_names_are_refused(kind: DocumentName) -> None:
    ref_id = _first_of_kind(kind)
    with pytest.raises(SentDocumentError, match="the document is not the file its register entry names") as refused:
        _check(ref_id, SENT[ref_id][1], sized_as=SENT[ref_id][1] + b" ")
    assert refused.value.reason == "not_the_named_file"


@pytest.mark.parametrize("kind", KINDS)
def test_a_file_over_the_limit_of_its_kind_is_refused_as_over_its_limits(kind: DocumentName) -> None:
    ref_id = _first_of_kind(kind)
    limit = sent_document_limits("image_build", Stage.PLAN).documents[kind]
    with pytest.raises(SentDocumentError, match="larger than documents of its kind may be") as refused:
        _check(ref_id, b" " * (limit.max_bytes + 1))
    assert refused.value.reason == "over_its_limits"
    crowded = b"[" + b",".join([b"0"] * limit.max_values) + b"]"
    assert len(crowded) <= limit.max_bytes
    with pytest.raises(SentDocumentError, match="holds more values") as refused:
        _check(ref_id, crowded)
    assert refused.value.reason == "over_its_limits"


@pytest.mark.parametrize("kind", KINDS)
def test_a_file_that_is_not_a_document_of_its_kind_is_refused_as_such(kind: DocumentName) -> None:
    ref_id = _first_of_kind(kind)
    for data in (b"not json", b"{}"):
        with pytest.raises(SentDocumentError) as refused:
            _check(ref_id, data)
        assert refused.value.reason == "not_a_document_of_its_kind"


@pytest.mark.parametrize("kind", KINDS)
def test_an_entry_the_stage_does_not_send_is_refused(kind: DocumentName) -> None:
    car = scanned_build(tracked=True, index=True)
    other = _entry(car, "plan/scans/packages.json").model_copy(update={"ref_id": "plan/not-sent.json"})
    with pytest.raises(SentDocumentError, match="the document is not one the stage sends with its record") as refused:
        check_sent_document(car, Stage.PLAN, other, b"{}")
    assert refused.value.reason == "not_a_file_the_stage_sends"


def _index_with_a_credential_key() -> bytes:
    return json.dumps({**json.loads(INDEX), "annotations": {CREDENTIAL_KEY: "not a real value"}}).encode()


def _manifest_with_a_credential_key() -> bytes:
    return json.dumps({**json.loads(MANIFEST), "annotations": {CREDENTIAL_KEY: "not a real value"}}).encode()


def _counts_with_a_credential_key() -> bytes:
    return canonical_bytes({**json.loads(COUNTS), CREDENTIAL_KEY: "not a real value"})


def _kept_report_with_a_credential_key() -> bytes:
    document = json.loads((KEPT / "alpine310_trivy.json").read_bytes())
    return canonical_bytes({**document, CREDENTIAL_KEY: "not a real value"})


def _kept_report_with_a_credential_value() -> bytes:
    document = json.loads((KEPT / "alpine310_trivy.json").read_bytes())
    document["findings"][0]["package_name"] = ACCESS_KEY
    return canonical_bytes(document)


def _kept_grype_report_embedding_a_manifest_with_a_credential_key() -> bytes:
    document = json.loads((KEPT / "osrelease_only_grype.json").read_bytes())
    manifest = {
        **json.loads(base64.b64decode(document["manifest"])),
        "annotations": {CREDENTIAL_KEY: "not a real value"},
    }
    raw = json.dumps(manifest).encode()
    document.update(manifest=base64.b64encode(raw).decode(), manifest_digest=digest(raw))
    return canonical_bytes(document)


@pytest.mark.parametrize(
    ("ref_id", "build"),
    [
        ("plan/image-index.json", _index_with_a_credential_key),
        ("plan/scans/manifest.json", _manifest_with_a_credential_key),
        ("plan/scans/packages.json", _counts_with_a_credential_key),
        ("plan/scans/trivy.json", _kept_report_with_a_credential_value),
        ("plan/scans/trivy.json", _kept_report_with_a_credential_key),
        ("plan/scans/grype.json", _kept_grype_report_embedding_a_manifest_with_a_credential_key),
    ],
    ids=[
        "index",
        "manifest",
        "package counts",
        "kept report",
        "kept report with a key the model does not have",
        "manifest a kept Grype report embeds",
    ],
)
def test_a_file_the_redaction_policy_would_hide_something_in_is_refused_for_that(ref_id: str, build: Any) -> None:
    with pytest.raises(SentDocumentError, match="redaction policy would hide") as refused:
        _check(ref_id, build())
    assert refused.value.reason == "holds_a_redacted_value"
    assert CREDENTIAL_KEY not in str(refused.value) and ACCESS_KEY not in str(refused.value)


def test_a_refused_index_names_the_platform_images_it_lists_when_they_could_be_read() -> None:
    with pytest.raises(ImageIndexError) as refused:
        _check("plan/image-index.json", _index_with_a_credential_key())
    assert refused.value.platform_digests == tuple(json.loads(INDEX)["manifests"][i]["digest"] for i in (0,))
    with pytest.raises(ImageIndexError) as not_read:
        _check("plan/image-index.json", b"{}")
    assert not_read.value.platform_digests == ()


# A key no document of the contract holds, joined at run time.
MARKER_KEY = "_".join(("marker", "key", "zq"))


def _with_a_field(data: bytes, where: str | None) -> bytes:
    """``data``, a canonical document, with the key ``MARKER_KEY`` added at ``where``, a top-level key that names an
    object, or at the top when None."""
    document = json.loads(data)
    (document if where is None else document[where])[MARKER_KEY] = 1
    return canonical_bytes(document)


@pytest.mark.parametrize(
    ("ref_id", "where"),
    [
        ("plan/scans/packages.json", None),
        ("plan/scans/packages.json", "operating_system"),
        ("plan/scans/trivy.json", None),
        ("plan/scans/trivy.json", "platform"),
        ("plan/scans/grype.json", None),
        ("plan/scans/grype.json", "platform"),
    ],
)
def test_a_field_the_model_does_not_have_is_refused_without_repeating_its_name(ref_id: str, where: str | None) -> None:
    with pytest.raises(SentDocumentError, match="holds a field that a") as refused:
        _check(ref_id, _with_a_field(SENT[ref_id][1], where))
    assert refused.value.reason == "not_a_document_of_its_kind"
    assert MARKER_KEY not in str(refused.value)
    if where is not None:
        assert where in str(refused.value)


@pytest.mark.parametrize("described", [["a"], {"a": 1}], ids=["a list", "an object"])
def test_an_index_whose_attestation_describes_no_digest_string_is_refused_as_an_index_and_never_raises_another_error(
    described: object,
) -> None:
    document = json.loads(INDEX)
    document["manifests"].append(
        {
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "digest": "sha256:" + "4" * 64,
            "size": 1022,
            "platform": {"os": "unknown", "architecture": "unknown"},
            "annotations": {
                "vnd.docker.reference.type": "attestation-manifest",
                "vnd.docker.reference.digest": described,
            },
        }
    )
    with pytest.raises(ImageIndexError, match="names a platform image the index lists") as refused:
        _check("plan/image-index.json", canonical_bytes(document))
    assert (refused.value.reason, refused.value.platform_digests) == ("not_a_document_of_its_kind", ())


@pytest.mark.parametrize(
    ("ref_id", "error"),
    [
        ("plan/image-index.json", ImageIndexError),
        ("plan/scans/manifest.json", PlatformManifestError),
        ("plan/scans/packages.json", PackageCountsError),
        ("plan/scans/grype.json", ReportError),
        ("plan/scans/trivy.json", ReportError),
    ],
)
def test_a_refusal_of_a_file_is_a_sent_document_error_of_the_reader_of_its_kind(
    ref_id: str, error: type[SentDocumentError]
) -> None:
    with pytest.raises(SentDocumentError) as refused:
        _check(ref_id, b"{}")
    assert type(refused.value) is error


# Values of the kinds a type may be written as by mistake: none is a name, and none can be looked up in a set.
NOT_A_NAME: list[Any] = [[], ["a"], [[]], [{}], {}, {"a": 1}]


def _manifest_with_a_media_type(media_type: Any) -> bytes:
    return json.dumps({**json.loads(MANIFEST), "mediaType": media_type}).encode()


def _kept_grype_report_read_from(source: Any) -> bytes:
    document = json.loads(GRYPE)
    document["configuration"]["from"] = source
    return canonical_bytes(document)


def _kept_grype_report_embedding_a_manifest_with_a_media_type(media_type: Any) -> bytes:
    document = json.loads(GRYPE)
    raw = _manifest_with_a_media_type(media_type)
    document.update(manifest=base64.b64encode(raw).decode(), manifest_digest=digest(raw))
    return canonical_bytes(document)


@pytest.mark.parametrize("value", NOT_A_NAME, ids=repr)
@pytest.mark.parametrize(
    ("ref_id", "build", "sentence"),
    [
        (
            "plan/scans/manifest.json",
            _manifest_with_a_media_type,
            "is not an image manifest of a type this reader reads",
        ),
        (
            "plan/scans/grype.json",
            _kept_grype_report_read_from,
            "is not of an image read from an image layout, an archive of one or a registry",
        ),
        (
            "plan/scans/grype.json",
            _kept_grype_report_embedding_a_manifest_with_a_media_type,
            "is not an image manifest of a type this reader reads",
        ),
    ],
    ids=["manifest type", "source of a kept Grype report", "type of the manifest a kept Grype report holds"],
)
def test_a_value_that_is_not_a_name_where_a_name_is_looked_up_is_refused_with_a_sentence_and_never_raises_another_error(
    ref_id: str, build: Any, sentence: str, value: Any
) -> None:
    with pytest.raises(SentDocumentError, match=sentence) as refused:
        _check(ref_id, build(value))
    assert refused.value.reason == "not_a_document_of_its_kind"


def _received(ref_id: str) -> KeptReportAlreadyRead | None:
    car = scanned_build(tracked=True, index=True)
    return check_sent_document(car, Stage.PLAN, _entry(car, ref_id), SENT[ref_id][1])


@pytest.mark.parametrize("ref_id", [ref_id for ref_id, (kind, _) in SENT.items() if kind == "image_scanner_report"])
def test_a_kept_report_is_given_back_as_the_report_read_with_its_entry_and_policy(ref_id: str) -> None:
    car = scanned_build(tracked=True, index=True)
    entry = _entry(car, ref_id)
    data = SENT[ref_id][1]
    policy = policy_from_document(car.redaction_policy)
    assert _received(ref_id) == KeptReportAlreadyRead(
        read_kept_image_report(data, size_bytes=entry.size_bytes, named_digest=entry.digest, policy=policy),
        entry.digest,
        entry.size_bytes,
        policy,
    )


@pytest.mark.parametrize("ref_id", [ref_id for ref_id, (kind, _) in SENT.items() if kind != "image_scanner_report"])
def test_the_other_kinds_of_sent_document_give_nothing_back(ref_id: str) -> None:
    assert _received(ref_id) is None
