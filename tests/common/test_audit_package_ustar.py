"""A ustar header is read only when its checksum, magic, type, size, name, prefix and link name are all as a plain
file's are, so a path has one way to be written."""

from __future__ import annotations

import pytest

from iltero_schemas.audit_package import AuditPackageError
from iltero_schemas.audit_package.ustar import is_zero_block, parse_header
from iltero_schemas.vectors.audit_package_archive_writer import BLOCK, GNU_MAGIC, header, member


def _refusal(block: bytes) -> AuditPackageError:
    with pytest.raises(AuditPackageError) as refused:
        parse_header(block)
    return refused.value


def test_a_name_joins_its_prefix_with_a_slash_when_the_prefix_is_set() -> None:
    block = header("units/root/car.json", 7, prefix="runs/0b9f3c52")
    assert (parse_header(block).name, parse_header(block).size) == ("runs/0b9f3c52/units/root/car.json", 7)
    assert parse_header(header("plain.json", 0)).name == "plain.json"


def test_a_name_may_fill_its_whole_field_and_a_prefix_its_whole_field() -> None:
    assert parse_header(header("n" * 100, 0, prefix="p" * 155)).name == "p" * 155 + "/" + "n" * 100


def test_a_size_ended_by_a_space_is_read() -> None:
    assert parse_header(header("a", 0, size_field=b"00000000012 ")).size == 10


@pytest.mark.parametrize(
    "size_field", [b"\x80" + bytes(10) + b"\x10", b"0000000001 2", b"", b" 0000000012\x00", b"0000000008\x00\x00"]
)
def test_a_size_that_is_not_octal_digits_ended_by_nul_or_space_is_refused(size_field: bytes) -> None:
    assert _refusal(header("a", 0, size_field=size_field)).reason == "header_unreadable"


def test_a_name_that_is_not_utf_8_is_refused() -> None:
    error = _refusal(header("x", 0, name_bytes=b"\xff\xfe"))
    assert (error.reason, str(error)) == (
        "header_unreadable",
        "a file header in the archive names a file in bytes that are not UTF-8",
    )


def test_bytes_after_the_end_of_a_name_are_refused() -> None:
    error = _refusal(header("x", 0, name_bytes=b"a\x00b"))
    assert (error.reason, str(error)) == (
        "header_unreadable",
        "a file header in the archive holds bytes after the end of its name or its prefix",
    )


def test_bytes_after_the_end_of_a_prefix_are_refused() -> None:
    assert _refusal(header("x", 0, prefix="a\x00b")).reason == "header_unreadable"


def test_a_link_name_on_a_plain_file_is_refused() -> None:
    error = _refusal(header("x", 0, linkname=b"target"))
    assert (error.reason, str(error)) == (
        "header_unreadable",
        "a file header in the archive names a link target for a plain file",
    )


def test_a_wrong_checksum_is_refused() -> None:
    error = _refusal(header("x", 0, checksum_offset=1))
    assert (error.reason, str(error)) == ("header_checksum_wrong", "a file header in the archive has a wrong checksum")


def test_gnus_magic_is_refused() -> None:
    error = _refusal(header("x", 0, magic=GNU_MAGIC))
    assert (error.reason, str(error)) == (
        "header_not_ustar",
        "a file header in the archive is not a POSIX ustar header",
    )


def test_a_type_other_than_a_plain_file_is_refused_after_its_magic_is_checked() -> None:
    assert _refusal(header("x", 0, typeflag=b"2")).reason == "not_a_plain_file"
    assert _refusal(header("x", 0, typeflag=b"2", magic=GNU_MAGIC)).reason == "header_not_ustar"


def test_only_a_block_of_zeros_is_a_zero_block() -> None:
    assert is_zero_block(bytes(BLOCK))
    assert not is_zero_block(header("x", 0))


def test_a_path_that_fits_no_split_into_a_prefix_and_a_name_is_a_runtime_error() -> None:
    with pytest.raises(RuntimeError, match="has no split into a prefix and a name"):
        member("a" * 120 + "/" + "b" * 120, b"")
