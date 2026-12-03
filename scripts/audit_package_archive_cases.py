"""The archives of ``vectors/audit_package_archives`` and what ``read_audit_package`` gives each.

The archive of the package that holds every file its record cites is built from its statement
(``vectors/audit_package_with_cited_files/statement.json``) and the files that package lists. Each other archive is
built from the sample package's files (``vectors/audit_packages/files/``) and its signed statements
(``vectors/audit_packages/statements/``): the valid ones, and one hand-made fault in each of the others. The archive
writer (``iltero_schemas.vectors.audit_package_archive_writer``) makes every byte the same on every run, and writes the
headers a standard tar library will not write. ``cases.json`` names each archive, the trust set its statement verifies
under, and either the files read (and the listed files missing) or the refusal's reason and sentence.
"""

from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any

from audit_package_vector_builders import content_with_cited_files
from es256 import verify_es256

from iltero_schemas.audit_package import (
    MAX_AUDIT_PACKAGE_STATEMENT_BYTES,
    STATEMENT_FILE_NAME,
    ArchiveIncompleteError,
    AuditPackageError,
    read_audit_package,
)
from iltero_schemas.models.common.archive_names import USTAR_NAME_BYTES
from iltero_schemas.vectors.audit_package_archive_writer import (
    BLOCK,
    GNU_MAGIC,
    RECORD,
    archive,
    gzipped,
    header,
    member,
)
from iltero_schemas.vectors.vector_trust_sets import AUDIT_PACKAGE_TRUST_SETS, vector_trust_sets

FIRST_FILE = "runs/0b9f3c52-6c1e-4d3a-9f0e-2a7d5b1c8e43/run-statement.json"
RECORD_FILE = "runs/0b9f3c52-6c1e-4d3a-9f0e-2a7d5b1c8e43/units/root/car.json"
SERVER_FILE_1, SERVER_FILE_2 = "server-file-1.json", "server-file-2.bin"
# The trust set each statement of the sample verifies under.
TRUST_SETS = {
    "valid": "development",
    "reissued_rebuilt": "development",
    "reissued_signing_key_revoked": "audit_package_key_revoked",
}
# The name of the valid case of each statement of the sample.
VALID_CASES = {
    "valid": "a_package_with_its_files",
    "reissued_rebuilt": "a_package_made_again_with_its_files",
    "reissued_signing_key_revoked": "a_package_issued_again_for_a_revoked_key_with_its_files",
}
# The statement of each other valid case: the sample's own, with its files written another way.
OTHER_VALID_CASES = {
    "the_files_in_reverse_order": "valid",
    "a_path_split_into_prefix_and_name": "valid",
    "plain_files_typed_with_a_nul_byte": "valid",
}
# The valid case of the package that holds every file its record cites, its statement's folder under the vectors, and
# the trust set it verifies under.
CITED_FILES_CASE = "a_package_with_every_file_its_record_cites"
CITED_FILES_FOLDER = "audit_package_with_cited_files"
# The statement each valid case's archive holds.
VALID_STATEMENTS = {case: statement for statement, case in VALID_CASES.items()} | OTHER_VALID_CASES
# The largest size a ustar header can give: eleven octal digits.
LARGEST_HEADER_SIZE = 8**11 - 1
# A size in the base-256 form some writers use for a size that does not fit octal digits.
BASE_256_SIZE = b"\x80" + bytes(10) + b"\x10"
# Types the reader refuses at the header: name and a body for the extended headers, which are never read.
OTHER_TYPES: dict[str, tuple[bytes, bytes]] = {
    "hard_link": (b"1", b""),
    "symbolic_link": (b"2", b""),
    "character_device": (b"3", b""),
    "block_device": (b"4", b""),
    "directory": (b"5", b""),
    "named_pipe": (b"6", b""),
    "contiguous_file": (b"7", b"contiguous"),
    "sparse_file": (b"S", b"sparse"),
    "pax_extended_header": (b"x", b"30 path=server-file-1.json\n"),
    "pax_global_header": (b"g", b"30 comment=a global header\n"),
    "gnu_long_name_header": (b"L", b"a-very-long-file-name\x00"),
    "gnu_long_link_header": (b"K", b"a-very-long-link-name\x00"),
}
# Paths the statement can never list, each given to the reader as a file of the archive.
UNLISTABLE_PATHS = {
    "an_absolute_path": "/server-file-1.json",
    "a_path_with_dot_dot": "runs/../server-file-1.json",
    "a_path_differing_only_by_letter_case": "Server-File-1.json",
    "the_folder_of_another_path": "runs",
    "a_reserved_device_name": "con",
    "a_part_ending_in_a_dot": "server-file-3.",
}


def _ustar_member(path: str, data: bytes) -> bytes:
    """A plain file at ``path``; a path longer than a ustar name is split at the first ``/`` that leaves a name that
    fits, as a ustar header holds it."""
    if len(path.encode()) <= USTAR_NAME_BYTES:
        return member(path, data)
    prefix, _, name = next(
        (path[:i], "/", path[i + 1 :])
        for i, char in enumerate(path)
        if char == "/" and len(path[i + 1 :].encode()) <= USTAR_NAME_BYTES
    )
    return member(name, data, prefix=prefix)


def _reader_view(data: bytes, keys: Any) -> dict[str, Any]:
    """What reading the archive ``data`` to its end gives: the files read with the statement's digest and key; or the
    refusal, with the files missing when that is the refusal."""
    try:
        opened = read_audit_package(io.BytesIO(data), keys, verify_es256)
        files = [{"path": file.path, "size": sum(len(chunk) for chunk in file.chunks)} for file in opened.files()]
    except ArchiveIncompleteError as error:
        return {
            "refused": {"reason": error.reason, "message": str(error)},
            "missing": {"files": [{"path": m.path, "digest": m.digest, "size": m.size} for m in error.missing]},
        }
    except AuditPackageError as error:
        return {"refused": {"reason": error.reason, "message": str(error)}}
    verified = opened.verified_statement
    return {"statement_digest": verified.digest, "key_id": verified.key.key_id, "files": files}


def _cases(folder: Path) -> list[tuple[str, bytes, str, str | None]]:
    """Each case as its name, its gzip archive, its trust set and the reason it is expected to give: the reason it is
    refused with, or None for a valid one."""
    files = {
        path.relative_to(folder / "files").as_posix(): path.read_bytes()
        for path in sorted((folder / "files").rglob("*"))
        if path.is_file()
    }
    statements = {name: (folder / "statements" / f"{name}.json").read_bytes() for name in TRUST_SETS}
    statement = statements["valid"]
    first = member(STATEMENT_FILE_NAME, statement)

    def all_files(**changes: bytes) -> list[bytes]:
        return [member(path, changes.get(path, data)) for path, data in files.items()]

    def without(*left_out: str) -> list[bytes]:
        return [member(path, data) for path, data in files.items() if path not in left_out]

    def after_statement(*others: bytes) -> bytes:
        return gzipped(archive([first, *others]))

    whole = archive([first, *all_files()])
    other_bytes = files[RECORD_FILE][:-1] + bytes([files[RECORD_FILE][-1] ^ 1])
    padding_broken = bytearray(member(SERVER_FILE_1, files[SERVER_FILE_1]))
    padding_broken[-1] = 1
    folder_of_record, record_name = RECORD_FILE.rsplit("/", 1)
    other_ways: list[tuple[str, bytes]] = [
        ("the_files_in_reverse_order", gzipped(archive([first, *reversed(all_files())]))),
        (
            "a_path_split_into_prefix_and_name",
            gzipped(
                archive(
                    [
                        first,
                        *[
                            member(record_name, data, prefix=folder_of_record)
                            if path == RECORD_FILE
                            else member(path, data)
                            for path, data in files.items()
                        ],
                    ]
                )
            ),
        ),
        (
            "plain_files_typed_with_a_nul_byte",
            gzipped(archive([first, *[member(path, data, typeflag=b"\x00") for path, data in files.items()]])),
        ),
    ]
    cases: list[tuple[str, bytes, str, str | None]] = [
        (
            VALID_CASES[name],
            gzipped(archive([member(STATEMENT_FILE_NAME, data), *all_files()])),
            TRUST_SETS[name],
            None,
        )
        for name, data in statements.items()
    ]
    cases += [(name, data, TRUST_SETS["valid"], None) for name, data in other_ways]
    cited = content_with_cited_files(files)
    cited_statement = (folder.parent / CITED_FILES_FOLDER / "statement.json").read_bytes()
    cases.append(
        (
            CITED_FILES_CASE,
            gzipped(
                archive(
                    [
                        member(STATEMENT_FILE_NAME, cited_statement),
                        *[_ustar_member(path, data) for path, data in sorted(cited.items())],
                    ]
                )
            ),
            TRUST_SETS["valid"],
            None,
        )
    )
    default = TRUST_SETS["valid"]
    refused: list[tuple[str, bytes, str | None]] = [
        (
            "first_file_is_not_the_statement",
            gzipped(archive([all_files()[0], first, *all_files()[1:]])),
            "first_file_not_the_statement",
        ),
        ("first_file_is_a_zero_block", gzipped(archive([])), "first_file_not_the_statement"),
        (
            "statement_larger_than_its_cap",
            gzipped(archive([header(STATEMENT_FILE_NAME, MAX_AUDIT_PACKAGE_STATEMENT_BYTES + 1)])),
            "statement_file_too_large",
        ),
        (
            "file_with_other_bytes_than_listed",
            after_statement(*all_files(**{RECORD_FILE: other_bytes})),
            "file_digest_differs",
        ),
        ("a_listed_file_is_left_out", after_statement(*without(SERVER_FILE_2)), "listed_file_missing"),
        (
            "two_listed_files_are_left_out",
            after_statement(*without(SERVER_FILE_1, SERVER_FILE_2)),
            "listed_file_missing",
        ),
        ("an_unlisted_file", after_statement(member("extra-file.txt", b"unlisted"), *all_files()), "file_not_listed"),
        ("a_path_twice", after_statement(all_files()[0], all_files()[0], *all_files()[1:]), "path_twice"),
        (
            "a_file_one_byte_larger_than_listed",
            after_statement(member(SERVER_FILE_1, files[SERVER_FILE_1] + b"x")),
            "file_size_differs",
        ),
        (
            "a_file_size_far_past_the_cap",
            gzipped(archive([first, header(SERVER_FILE_1, LARGEST_HEADER_SIZE)])),
            "file_size_differs",
        ),
        ("gnu_magic", after_statement(member(FIRST_FILE, files[FIRST_FILE], magic=GNU_MAGIC)), "header_not_ustar"),
        (
            "a_wrong_checksum",
            after_statement(member(FIRST_FILE, files[FIRST_FILE], checksum_offset=1)),
            "header_checksum_wrong",
        ),
        (
            "a_size_in_base_256",
            after_statement(member(FIRST_FILE, files[FIRST_FILE], size_field=BASE_256_SIZE)),
            "header_unreadable",
        ),
        ("a_name_that_is_not_utf_8", after_statement(member("x", b"", name_bytes=b"\xff\xfe")), "header_unreadable"),
        ("padding_that_is_not_zero", after_statement(bytes(padding_broken), *all_files()[1:]), "padding_not_zero"),
        ("data_after_the_end_blocks", gzipped(whole + b"data"), "data_after_the_end"),
        (
            "one_zero_block_then_a_file",
            gzipped(archive([first, bytes(BLOCK), *all_files()], ends=False)),
            "data_after_the_end",
        ),
        ("a_second_gzip_member", gzipped(whole) + gzipped(b"more"), "data_after_the_end"),
        ("garbage_after_the_gzip_stream", gzipped(whole) + b"garbage", "data_after_the_end"),
        ("zero_bytes_after_the_gzip_stream", gzipped(whole) + bytes(8), "data_after_the_end"),
        ("no_end_blocks", gzipped(archive([first, *all_files()], ends=False)), "archive_ends_early"),
        ("a_file_cut_short", gzipped(archive([first, *all_files()], ends=False)[: -BLOCK - 5]), "archive_ends_early"),
        ("a_gzip_stream_cut_short", gzipped(whole)[:-10], "archive_ends_early"),
        ("an_empty_input", b"", "archive_ends_early"),
        ("input_that_is_not_gzip", b"not a gzip stream, though long enough to read a header", "archive_not_gzip"),
        ("zeros_past_the_last_record", gzipped(whole + bytes(RECORD)), "data_after_the_end"),
        (
            "bytes_after_the_end_of_a_name",
            after_statement(member(FIRST_FILE, files[FIRST_FILE], name_bytes=FIRST_FILE.encode() + b"\x00x")),
            "header_unreadable",
        ),
        (
            "a_link_target_on_a_plain_file",
            after_statement(member(FIRST_FILE, files[FIRST_FILE], linkname=b"target")),
            "header_unreadable",
        ),
    ]
    refused += [
        (name, after_statement(member(FIRST_FILE, body, typeflag=flag)), "not_a_plain_file")
        for name, (flag, body) in OTHER_TYPES.items()
    ]
    refused += [
        (f"{name}_as_a_file", after_statement(member(path, b"unlisted")), "file_not_listed")
        for name, path in UNLISTABLE_PATHS.items()
    ]
    return cases + [(name, data, default, reason) for name, data, reason in refused]


def audit_package_archive_vectors(folder: Path, vectors: Path) -> dict[Path, bytes]:
    """Every archive of ``vectors`` (``vectors/audit_package_archives``), by its path, and its ``cases.json``, built
    from the sample package in ``folder`` (``vectors/audit_packages``). Raises ``ValueError`` when a case does not give
    the result it is meant to."""
    trust_sets = vector_trust_sets(AUDIT_PACKAGE_TRUST_SETS)
    written: dict[Path, bytes] = {}
    described = []
    for name, data, trust_set, expected in _cases(folder):
        view = _reader_view(data, trust_sets[trust_set])
        given = view["refused"]["reason"] if "refused" in view else None
        if given != expected:
            raise ValueError(f"the archive {name} gives {given}, not {expected}")
        written[vectors / f"{name}.tar.gz"] = data
        named = {}
        if "files" in view:
            named = (
                {"statement": "statement", "statement_folder": CITED_FILES_FOLDER}
                if name == CITED_FILES_CASE
                else {"statement": VALID_STATEMENTS[name]}
            )
        described.append({"name": name, "archive": f"{name}.tar.gz", "trust_set": trust_set, **named, **view})
    written[vectors / "cases.json"] = json.dumps(described, indent=2).encode("utf-8") + b"\n"
    return written
