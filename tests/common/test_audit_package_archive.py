"""An audit package's archive is read as a stream: its statement first, then only the plain files the statement lists,
each with the digest and size listed, and nothing after its end. A refusal is final."""

from __future__ import annotations

import base64
import io
import json
import tarfile
import zlib
from typing import Any

import pytest

from iltero_schemas.audit_package import (
    ARCHIVE_REFUSALS,
    MAX_AUDIT_PACKAGE_ARCHIVE_BYTES,
    MAX_AUDIT_PACKAGE_COMPRESSED_BYTES,
    MAX_AUDIT_PACKAGE_FILES,
    MAX_AUDIT_PACKAGE_STATEMENT_BYTES,
    MAX_AUDIT_PACKAGE_UNPACKED_BYTES,
    STATEMENT_FILE_NAME,
    ArchiveIncompleteError,
    AuditPackageError,
    audit_package_payload,
    read_audit_package,
    verify_audit_package_statement,
)
from iltero_schemas.audit_package.unpacking import OUTPUT_CHUNK_BYTES
from iltero_schemas.audit_package.ustar import RECORD_BYTES
from iltero_schemas.canonical import digest
from iltero_schemas.models.common.audit_package import AuditPackagePredicate, PackageFile
from iltero_schemas.vectors.audit_package_archive_writer import (
    BLOCK,
    archive,
    gzipped,
    header,
    member,
)
from iltero_schemas.vectors.vector_trust_sets import AUDIT_PACKAGE_TRUST_SETS, vector_trust_sets
from tests.conftest import VECTORS
from tests.server_runs import verify_es256
from tests.statements import Signer

SAMPLE = VECTORS / "audit_packages"
FILES = {
    path.relative_to(SAMPLE / "files").as_posix(): path.read_bytes()
    for path in sorted((SAMPLE / "files").rglob("*"))
    if path.is_file()
}
STATEMENT = (SAMPLE / "statements" / "valid.json").read_bytes()
KEYS = vector_trust_sets(AUDIT_PACKAGE_TRUST_SETS)["development"]
FIRST, SECOND = sorted(path for path in FILES if "/other-records/" not in path)[:2]
SERVER_FILE = "server-file-1.json"
CASES = json.loads((VECTORS / "audit_package_archives" / "cases.json").read_text(encoding="utf-8"))


def _statement() -> bytes:
    return member(STATEMENT_FILE_NAME, STATEMENT)


def _listed(skip: tuple[str, ...] = ()) -> list[bytes]:
    return [member(path, data) for path, data in FILES.items() if path not in skip]


def _whole() -> bytes:
    return archive([_statement(), *_listed()])


def _read(data: bytes) -> dict[str, bytes]:
    """Read ``data`` to its end: each file's bytes."""
    opened = read_audit_package(io.BytesIO(data), KEYS, verify_es256)
    return {file.path: b"".join(file.chunks) for file in opened.files()}


def _refusal(data: bytes) -> AuditPackageError:
    with pytest.raises(AuditPackageError) as refused:
        _read(data)
    return refused.value


def test_a_valid_archive_gives_the_statement_and_every_listed_file_with_its_bytes() -> None:
    opened = read_audit_package(io.BytesIO(gzipped(_whole())), KEYS, verify_es256)
    assert opened.package.verified == verify_audit_package_statement(STATEMENT, KEYS, verify_es256)
    assert not opened.complete
    assert {file.path: b"".join(file.chunks) for file in opened.files()} == FILES
    assert opened.complete


def test_each_file_names_its_listed_digest_and_size() -> None:
    opened = read_audit_package(io.BytesIO(gzipped(_whole())), KEYS, verify_es256)
    for file in opened.files():
        assert (file.size, file.digest) == (len(FILES[file.path]), digest(FILES[file.path]))
        b"".join(file.chunks)


def test_the_archive_is_read_by_reading_only_and_a_large_file_is_given_in_bounded_chunks() -> None:
    class ReadOnly(io.BytesIO):
        def seek(self, *_: Any) -> int:
            raise AssertionError("the reader never seeks")

        def tell(self) -> int:
            raise AssertionError("the reader never asks where it is")

        def getvalue(self) -> bytes:
            raise AssertionError("the reader never takes the whole input")

    opened = read_audit_package(ReadOnly(gzipped(_whole())), KEYS, verify_es256)
    chunks = {file.path: list(file.chunks) for file in opened.files()}
    assert {path: b"".join(each) for path, each in chunks.items()} == FILES
    assert max(len(chunk) for each in chunks.values() for chunk in each) == OUTPUT_CHUNK_BYTES


def test_the_files_may_come_in_any_order() -> None:
    assert _read(gzipped(archive([_statement(), *reversed(_listed())]))) == FILES


def test_the_statement_is_verified_before_any_file_is_given() -> None:
    other = vector_trust_sets(AUDIT_PACKAGE_TRUST_SETS)["audit_package_key_not_held"]
    with pytest.raises(AuditPackageError) as refused:
        read_audit_package(io.BytesIO(gzipped(_whole())), other, verify_es256)
    assert refused.value.reason == "key_not_trusted"


def test_a_first_file_that_is_not_the_statement_is_refused() -> None:
    error = _refusal(gzipped(archive([_listed()[0], _statement(), *_listed()[1:]])))
    assert (error.reason, str(error)) == (
        "first_file_not_the_statement",
        "the archive's first file is not the audit package's statement",
    )


def test_an_archive_with_no_file_at_all_is_refused_for_its_first_file() -> None:
    assert _refusal(gzipped(archive([]))).reason == "first_file_not_the_statement"


def test_a_statement_larger_than_its_cap_is_refused_at_its_header() -> None:
    error = _refusal(gzipped(archive([header(STATEMENT_FILE_NAME, MAX_AUDIT_PACKAGE_STATEMENT_BYTES + 1)])))
    assert error.reason == "statement_file_too_large"
    assert str(MAX_AUDIT_PACKAGE_STATEMENT_BYTES) in str(error)


@pytest.mark.parametrize("flag", [b"1", b"2", b"3", b"4", b"5", b"6", b"7", b"S", b"x", b"g", b"L", b"K"])
def test_anything_but_a_plain_file_is_refused_at_its_header(flag: bytes) -> None:
    error = _refusal(gzipped(archive([_statement(), member(FIRST, b"body", typeflag=flag)])))
    assert (error.reason, str(error)) == ("not_a_plain_file", "the archive holds something other than a plain file")


def test_a_plain_file_may_be_typed_with_a_nul_byte() -> None:
    nul = [member(path, data, typeflag=b"\x00") for path, data in FILES.items()]
    assert _read(gzipped(archive([_statement(), *nul]))) == FILES


def test_an_extended_header_body_is_never_read() -> None:
    # The body of a PAX header would rename the next file; it is refused at its header, whatever its body holds.
    body = b"30 path=" + FIRST.encode() + b"\n"
    assert _refusal(gzipped(archive([_statement(), member("pax", body, typeflag=b"x")]))).reason == "not_a_plain_file"


def test_an_unlisted_file_is_refused_at_its_header() -> None:
    error = _refusal(gzipped(archive([_statement(), member("extra.txt", b"x")])))
    assert (error.reason, str(error)) == ("file_not_listed", "the archive holds a file the audit package does not list")


def test_the_statement_given_again_is_an_unlisted_file() -> None:
    assert _refusal(gzipped(archive([_statement(), _statement()]))).reason == "file_not_listed"


@pytest.mark.parametrize(
    "path",
    [
        "/" + SERVER_FILE,
        "runs/../" + SERVER_FILE,
        "Server-File-1.json",
        "runs",
        "con",
        "server-file-3.",
        "./" + SERVER_FILE,
    ],
)
def test_a_path_the_statement_can_never_list_is_an_unlisted_file(path: str) -> None:
    assert _refusal(gzipped(archive([_statement(), member(path, b"x")]))).reason == "file_not_listed"


def test_a_path_seen_twice_is_refused() -> None:
    error = _refusal(gzipped(archive([_statement(), *_listed()[:1], *_listed()[:1]])))
    assert (error.reason, str(error)) == ("path_twice", "the archive holds a path twice")


def test_a_header_size_other_than_the_listed_size_is_refused_before_any_byte_is_given() -> None:
    data = gzipped(archive([_statement(), member(FIRST, FILES[FIRST] + b"x")]))
    opened = read_audit_package(io.BytesIO(data), KEYS, verify_es256)
    given: list[bytes] = []
    with pytest.raises(AuditPackageError) as refused:
        for file in opened.files():
            given.extend(file.chunks)
    assert given == []
    assert (refused.value.reason, str(refused.value)) == (
        "file_size_differs",
        "a file in the archive is not the size the audit package lists",
    )


def test_a_header_claiming_a_size_far_past_every_cap_is_refused_at_its_header() -> None:
    data = gzipped(archive([_statement(), header(FIRST, 8**11 - 1)], ends=False))
    assert _refusal(data).reason == "file_size_differs"


def _with_other_bytes() -> bytes:
    other = FILES[FIRST][:-1] + bytes([FILES[FIRST][-1] ^ 1])
    return gzipped(archive([_statement(), member(FIRST, other), *_listed()[1:]]))


def test_a_digest_that_differs_is_refused_after_the_last_chunk_of_its_file() -> None:
    opened = read_audit_package(io.BytesIO(_with_other_bytes()), KEYS, verify_es256)
    file = next(opened.files())
    chunks: list[bytes] = []
    with pytest.raises(AuditPackageError) as refused:
        for chunk in file.chunks:
            chunks.append(chunk)
    assert b"".join(chunks) != FILES[FIRST] and len(b"".join(chunks)) == len(FILES[FIRST])
    assert (refused.value.reason, str(refused.value)) == (
        "file_digest_differs",
        "a file in the archive is not the one the audit package lists",
    )


def test_a_caller_that_skips_a_files_chunks_still_gets_the_digest_refusal() -> None:
    opened = read_audit_package(io.BytesIO(_with_other_bytes()), KEYS, verify_es256)
    with pytest.raises(AuditPackageError) as refused:
        for _ in opened.files():
            pass
    assert refused.value.reason == "file_digest_differs"


def test_a_caller_that_reads_part_of_a_file_leaves_the_rest_to_the_reader() -> None:
    opened = read_audit_package(io.BytesIO(_with_other_bytes()), KEYS, verify_es256)
    with pytest.raises(AuditPackageError) as refused:
        for file in opened.files():
            next(file.chunks)
    assert refused.value.reason == "file_digest_differs"


def test_a_caller_that_skips_every_chunk_of_a_valid_archive_reads_to_its_end() -> None:
    opened = read_audit_package(io.BytesIO(gzipped(_whole())), KEYS, verify_es256)
    assert [file.path for file in opened.files()] == list(FILES)
    assert opened.complete


def test_a_refusal_is_final_when_the_caller_goes_on_to_the_next_file() -> None:
    opened = read_audit_package(io.BytesIO(_with_other_bytes()), KEYS, verify_es256)
    files = opened.files()
    with pytest.raises(AuditPackageError) as refused:
        b"".join(next(files).chunks)
    with pytest.raises(AuditPackageError) as again:
        next(files)
    assert again.value is refused.value
    with pytest.raises(AuditPackageError) as asked_again:
        opened.files()
    assert asked_again.value is refused.value
    assert not opened.complete


def test_a_refusal_in_a_header_is_raised_again_by_every_later_step() -> None:
    opened = read_audit_package(io.BytesIO(gzipped(archive([_statement(), member("x.txt", b"x")]))), KEYS, verify_es256)
    files = opened.files()
    with pytest.raises(AuditPackageError) as refused:
        next(files)
    with pytest.raises(AuditPackageError) as again:
        next(files)
    assert again.value is refused.value and not opened.complete


def test_a_refusal_in_the_padding_is_final() -> None:
    padded = bytearray(member(SERVER_FILE, FILES[SERVER_FILE]))
    padded[-1] = 1
    opened = read_audit_package(io.BytesIO(gzipped(archive([_statement(), bytes(padded)]))), KEYS, verify_es256)
    files = opened.files()
    with pytest.raises(AuditPackageError) as refused:
        b"".join(next(files).chunks)
    assert refused.value.reason == "padding_not_zero"
    with pytest.raises(AuditPackageError):
        next(files)
    assert not opened.complete


def test_a_refusal_at_the_end_is_final() -> None:
    opened = read_audit_package(io.BytesIO(gzipped(_whole() + b"data")), KEYS, verify_es256)
    files = opened.files()
    with pytest.raises(AuditPackageError) as refused:
        list(files)
    with pytest.raises(AuditPackageError) as again:
        next(files)
    assert again.value is refused.value and not opened.complete


def test_padding_that_is_not_zero_is_refused() -> None:
    padded = bytearray(member(SERVER_FILE, FILES[SERVER_FILE]))
    padded[-1] = 1
    error = _refusal(gzipped(archive([_statement(), bytes(padded)])))
    assert (error.reason, str(error)) == (
        "padding_not_zero",
        "the archive holds data between a file and the next header",
    )


def _after_the_end_blocks() -> dict[str, bytes]:
    whole = _whole()
    return {
        "bytes": gzipped(whole + b"data"),
        "a header": gzipped(whole + member(FIRST, FILES[FIRST])),
        "one zero block and a file": gzipped(
            archive([_statement(), *_listed(), bytes(BLOCK), _listed()[0]], ends=False)
        ),
        "a second gzip member": gzipped(whole) + gzipped(b"more"),
        "bytes after the gzip stream": gzipped(whole) + b"garbage",
        "zero bytes after the gzip stream": gzipped(whole) + bytes(8),
        "zeros past the last record": gzipped(whole + bytes(RECORD_BYTES)),
    }


@pytest.mark.parametrize("name", list(_after_the_end_blocks()))
def test_anything_after_the_end_of_the_archive_is_refused(name: str) -> None:
    error = _refusal(_after_the_end_blocks()[name])
    assert (error.reason, str(error)) == ("data_after_the_end", "the archive holds data after its end")


def test_zeros_up_to_the_end_of_the_last_record_are_padding() -> None:
    body = archive([_statement(), *_listed()], ends=False)
    fill = -(len(body) + 2 * BLOCK) % RECORD_BYTES
    assert fill > 0
    assert _read(gzipped(body + bytes(2 * BLOCK + fill))) == FILES
    assert _read(gzipped(body + bytes(2 * BLOCK))) == FILES
    assert _refusal(gzipped(body + bytes(2 * BLOCK + fill + 1))).reason == "data_after_the_end"


def test_a_stream_that_ends_early_is_refused() -> None:
    cut = archive([_statement(), *_listed()], ends=False)
    for data in (
        gzipped(cut),
        gzipped(cut[: -BLOCK - 5]),
        gzipped(cut + bytes(BLOCK)),
        gzipped(_whole())[:-10],
        gzipped(_whole())[:-1],
        b"",
    ):
        error = _refusal(data)
        assert (error.reason, str(error)) == ("archive_ends_early", "the archive ends early")


def test_input_that_is_not_gzip_or_is_corrupt_is_refused() -> None:
    corrupt = bytearray(gzipped(_whole()))
    corrupt[-6] ^= 1
    for data in (_whole(), zlib.compress(_whole()), bytes(corrupt)):
        error = _refusal(data)
        assert (error.reason, str(error)) == (
            "archive_not_gzip",
            "the archive is not a gzip stream, or its gzip data is corrupt",
        )


def test_a_listed_file_the_archive_lacks_is_refused_at_the_end_with_its_path_digest_and_size() -> None:
    opened = read_audit_package(
        io.BytesIO(gzipped(archive([_statement(), *_listed((SERVER_FILE,))]))), KEYS, verify_es256
    )
    with pytest.raises(ArchiveIncompleteError) as refused:
        for _ in opened.files():
            pass
    assert (refused.value.reason, str(refused.value)) == (
        "listed_file_missing",
        "the audit package lists a file the archive does not hold",
    )
    assert [(each.path, each.digest, each.size) for each in refused.value.missing] == [
        (SERVER_FILE, digest(FILES[SERVER_FILE]), len(FILES[SERVER_FILE]))
    ]
    assert not opened.complete


def test_a_plain_loop_over_the_files_cannot_accept_a_partial_package() -> None:
    opened = read_audit_package(io.BytesIO(gzipped(archive([_statement()]))), KEYS, verify_es256)
    with pytest.raises(ArchiveIncompleteError) as refused:
        list(opened.files())
    assert [each.path for each in refused.value.missing] == list(FILES)


def test_the_files_can_be_asked_for_once() -> None:
    opened = read_audit_package(io.BytesIO(gzipped(_whole())), KEYS, verify_es256)
    list(opened.files())
    with pytest.raises(RuntimeError, match="can be read once"):
        opened.files()


def test_the_chunks_of_a_file_read_after_the_next_file_was_asked_for_raise_a_misuse_error() -> None:
    opened = read_audit_package(io.BytesIO(gzipped(_whole())), KEYS, verify_es256)
    kept = list(opened.files())
    assert opened.complete
    with pytest.raises(RuntimeError, match="read each file's chunks before asking for the next file"):
        next(kept[0].chunks)


def test_the_chunks_of_a_file_read_before_the_next_file_are_given_whole() -> None:
    opened = read_audit_package(io.BytesIO(gzipped(_whole())), KEYS, verify_es256)
    files = opened.files()
    first = next(files)
    assert b"".join(first.chunks) == FILES[first.path]
    next(files)
    with pytest.raises(RuntimeError):
        next(first.chunks)


def test_the_archive_cap_is_derived_from_the_caps_on_what_an_archive_holds() -> None:
    statement_member = 512 + -(-MAX_AUDIT_PACKAGE_STATEMENT_BYTES // 512) * 512
    listed_headers_and_padding = MAX_AUDIT_PACKAGE_FILES * (512 + 511)
    assert MAX_AUDIT_PACKAGE_ARCHIVE_BYTES == (
        statement_member + listed_headers_and_padding + MAX_AUDIT_PACKAGE_UNPACKED_BYTES + 2 * 512 + 10240
    )
    assert (MAX_AUDIT_PACKAGE_STATEMENT_BYTES, MAX_AUDIT_PACKAGE_ARCHIVE_BYTES) == (31_121_540, 2_239_997_344)


def test_a_record_is_twenty_blocks() -> None:
    assert RECORD_BYTES == 20 * BLOCK == 10_240


def test_the_longest_gzip_stream_of_a_valid_archive_fits_the_compressed_cap() -> None:
    stored_blocks = -(-MAX_AUDIT_PACKAGE_ARCHIVE_BYTES // 65_535)
    assert MAX_AUDIT_PACKAGE_COMPRESSED_BYTES == MAX_AUDIT_PACKAGE_ARCHIVE_BYTES + 10 + 8 + 5 * (stored_blocks + 1)
    assert len(gzipped(_whole())) <= len(_whole()) + 18 + 5 * (-(-len(_whole()) // 65_535) + 1)


def test_every_reason_the_archive_gives_is_in_the_archive_refusals() -> None:
    given = {case["refused"]["reason"] for case in CASES if "refused" in case}
    assert given <= ARCHIVE_REFUSALS
    # The unsigned archive vectors give the two refusals of an archive of the other kind.
    assert ARCHIVE_REFUSALS - given == {
        "archive_unpacks_too_large",
        "archive_too_large",
        "package_is_signed",
        "package_not_signed",
    }


def _view(data: bytes, trust_set: str) -> dict[str, Any]:
    keys = vector_trust_sets(AUDIT_PACKAGE_TRUST_SETS)[trust_set]
    try:
        opened = read_audit_package(io.BytesIO(data), keys, verify_es256)
        files = [{"path": file.path, "size": sum(map(len, file.chunks))} for file in opened.files()]
    except ArchiveIncompleteError as error:
        files_missing = [{"path": m.path, "digest": m.digest, "size": m.size} for m in error.missing]
        return {"refused": {"reason": error.reason, "message": str(error)}, "missing": {"files": files_missing}}
    except AuditPackageError as error:
        return {"refused": {"reason": error.reason, "message": str(error)}}
    verified = opened.package.verified
    return {"statement_digest": verified.digest, "key_id": verified.key.key_id, "files": files}


@pytest.mark.parametrize("case", CASES, ids=lambda case: case["name"])
def test_each_archive_vector_gives_what_its_case_names(case: dict[str, Any]) -> None:
    data = (VECTORS / "audit_package_archives" / case["archive"]).read_bytes()
    expected = {
        key: value
        for key, value in case.items()
        if key in {"files", "missing", "refused", "statement_digest", "key_id"}
    }
    assert _view(data, case["trust_set"]) == expected


def test_each_valid_vector_names_the_statement_it_holds() -> None:
    for case in CASES:
        if "files" in case:
            folder = VECTORS / case["statement_folder"] if "statement_folder" in case else SAMPLE / "statements"
            payload = json.loads((folder / f"{case['statement']}.json").read_bytes())
            assert case["statement_digest"] == digest(base64.b64decode(payload["payload"]))


def test_the_archive_of_the_package_with_every_cited_file_holds_each_file_its_statement_lists() -> None:
    (case,) = [case for case in CASES if case["name"] == "a_package_with_every_file_its_record_cites"]
    assert "runs/0b9f3c52-6c1e-4d3a-9f0e-2a7d5b1c8e43/run-statement.json" in [file["path"] for file in case["files"]]
    assert len(case["files"]) == 71 and "refused" not in case


def test_the_vector_archives_are_each_one_gzip_stream_with_no_time_and_no_name() -> None:
    for case in CASES:
        data = (VECTORS / "audit_package_archives" / case["archive"]).read_bytes()
        if data[:2] == b"\x1f\x8b":
            assert data[2:10] == b"\x08\x00\x00\x00\x00\x00\x04\xff", case["name"]


def test_every_archive_file_of_the_folder_has_a_case_and_the_reverse() -> None:
    folder = VECTORS / "audit_package_archives"
    assert {path.name for path in folder.glob("*.tar.gz")} == {case["archive"] for case in CASES}


def test_the_vector_files_in_reverse_order_prefix_split_and_nul_typed_are_valid_cases() -> None:
    valid = {case["name"] for case in CASES if "files" in case}
    assert {
        "the_files_in_reverse_order",
        "a_path_split_into_prefix_and_name",
        "plain_files_typed_with_a_nul_byte",
    } <= valid


def test_an_archive_written_by_the_standard_library_is_read_to_its_end() -> None:
    long_path = "server-files/" + "a" * 60 + "/" + "b" * 60 + ".json"
    assert len(long_path) > 100
    content = {**FILES, long_path: b'{"note": "a file with a long path"}'}
    signer = Signer()
    key_id = "dev-audit-package-archive-test"
    files = [
        PackageFile.model_validate(
            {
                "name": path,
                "digest": {"sha256": digest(data).removeprefix("sha256:")},
                "annotations": {"size": len(data)},
            }
        )
        for path, data in sorted(content.items())
    ]
    predicate = AuditPackagePredicate.model_validate(
        {
            "package_id": "6e0a1f52-9b3d-4c7e-8a41-5d2c7f9e0b13",
            "server": "development",
            "organization_id": "c4b2a9e1-3f58-4d6a-b7c0-1e8d5a2f9c46",
            "period_start": "2026-10-01T00:00:00Z",
            "period_end": "2026-11-01T00:00:00Z",
            "issued_at": "2026-11-02T00:00:00Z",
            "replaces": None,
        }
    )
    statement = signer.envelope(audit_package_payload(files, predicate).payload, key_id=key_id)
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz", format=tarfile.USTAR_FORMAT, compresslevel=9) as written:
        for path, data in [(STATEMENT_FILE_NAME, statement), *content.items()]:
            info = tarfile.TarInfo(path)
            info.size, info.mode = len(data), 0o644
            written.addfile(info, io.BytesIO(data))
    keys = {key_id: signer.key(key_id=key_id, purpose="audit_package")}
    opened = read_audit_package(io.BytesIO(buffer.getvalue()), keys, verify_es256)
    assert {file.path: b"".join(file.chunks) for file in opened.files()} == content
    assert opened.complete
