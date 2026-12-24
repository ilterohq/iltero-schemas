"""Reading one POSIX ustar file header: 512 bytes that name a file and give its size.

Only what an audit package's archive holds is read. A header is refused unless its checksum is right, its magic is
exactly ``ustar`` and NUL with version ``00`` (GNU's ``ustar`` and two spaces is refused), its size is octal digits
ended by NUL or space (the base-256 form is refused), and its name, joined to its prefix by a "/" when the prefix is
set, is strict UTF-8, with nothing but NULs after the name or prefix ends and a link name that is all NULs, so a path
has one way to be written. Only a plain file (type ``0`` or NUL) is read: every other type, among them the extended
headers of PAX and GNU that carry a name or a size in their body, is refused at its header, so no such body is ever
read.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

from iltero_schemas.audit_package.reasons import (
    HEADER_CHECKSUM_WRONG,
    HEADER_NOT_USTAR,
    HEADER_UNREADABLE,
    NOT_A_PLAIN_FILE,
    AuditPackageError,
)
from iltero_schemas.models.common.archive_names import USTAR_NAME_BYTES, USTAR_PREFIX_BYTES

__all__ = [
    "BLOCK_BYTES",
    "CHECKSUM_FIELD",
    "END_BLOCKS",
    "FIELD_FILLER",
    "LINK_NAME_FIELD",
    "MAGIC_AND_VERSION_FIELD",
    "MAX_PADDING_BYTES",
    "NAME_FIELD",
    "OCTAL_DIGITS",
    "PLAIN_FILE_TYPES",
    "PREFIX_FIELD",
    "RECORD_BYTES",
    "SIZE_FIELD",
    "TYPE_FLAG_FIELD",
    "USTAR_MAGIC_AND_VERSION",
    "UstarHeader",
    "is_zero_block",
    "parse_header",
]

# A ustar archive is written in blocks of this many bytes: a header is one block, and a file is padded with zeros to a
# whole number of blocks.
BLOCK_BYTES: Final = 512
# The most bytes of padding a file can need.
MAX_PADDING_BYTES: Final = BLOCK_BYTES - 1
# The archive ends with this many zero blocks.
END_BLOCKS: Final = 2
# A tar writer fills the last record of its output with zeros: 20 blocks, the POSIX default.
RECORD_BYTES: Final = 20 * BLOCK_BYTES

# Where each field of a header sits: its name, its size, its checksum, its type, its link name, its magic and version,
# and its prefix.
NAME_FIELD: Final = slice(0, USTAR_NAME_BYTES)
SIZE_FIELD: Final = slice(124, 136)
CHECKSUM_FIELD: Final = slice(148, 156)
TYPE_FLAG_FIELD: Final = slice(156, 157)
LINK_NAME_FIELD: Final = slice(157, 257)
MAGIC_AND_VERSION_FIELD: Final = slice(257, 265)
PREFIX_FIELD: Final = slice(345, 345 + USTAR_PREFIX_BYTES)
# The magic and version of a POSIX ustar header, the only ones read.
USTAR_MAGIC_AND_VERSION: Final = b"ustar\x0000"
# The type a plain file has, written "0" or, by older writers, NUL.
PLAIN_FILE_TYPES: Final = frozenset({b"0", b"\x00"})
OCTAL_DIGITS: Final = frozenset(b"01234567")
# The bytes that end an octal number, and fill the rest of its field.
FIELD_FILLER: Final = b"\x00 "


@dataclass(frozen=True)
class UstarHeader:
    """The name and size of a plain file."""

    name: str
    size: int


def is_zero_block(block: bytes) -> bool:
    """Whether ``block`` holds only zeros: an end block, or padding."""
    return not block.strip(b"\x00")


def _octal(field: bytes) -> int | None:
    """The number in ``field``: octal digits followed only by NULs and spaces; None for anything else."""
    digits = field.rstrip(FIELD_FILLER)
    if not digits or not set(digits) <= OCTAL_DIGITS:
        return None
    return int(digits, 8)


def _checksum(block: bytes) -> int:
    """The sum of the block's bytes with its checksum field counted as spaces."""
    before, after = block[: CHECKSUM_FIELD.start], block[CHECKSUM_FIELD.stop :]
    return sum(before) + 32 * (CHECKSUM_FIELD.stop - CHECKSUM_FIELD.start) + sum(after)


def _text(field: bytes) -> str:
    """The strict UTF-8 text of ``field``, up to its first NUL, with only NULs after it, so a name has one way to be
    written."""
    text, _, rest = field.partition(b"\x00")
    if rest.strip(b"\x00"):
        raise AuditPackageError(
            HEADER_UNREADABLE, "a file header in the archive holds bytes after the end of its name or its prefix"
        )
    try:
        return text.decode("utf-8")
    except UnicodeDecodeError:
        raise AuditPackageError(
            HEADER_UNREADABLE, "a file header in the archive names a file in bytes that are not UTF-8"
        ) from None


def parse_header(block: bytes) -> UstarHeader:
    """The plain file the non-zero ``block`` names. Raises ``AuditPackageError`` for a header with a wrong checksum
    (``header_checksum_wrong``), a magic or version other than ustar's (``header_not_ustar``), a type other than a plain
    file (``not_a_plain_file``), or a size, name, prefix or link name that cannot be read (``header_unreadable``)."""
    if _octal(block[CHECKSUM_FIELD]) != _checksum(block):
        raise AuditPackageError(HEADER_CHECKSUM_WRONG, "a file header in the archive has a wrong checksum")
    if block[MAGIC_AND_VERSION_FIELD] != USTAR_MAGIC_AND_VERSION:
        raise AuditPackageError(HEADER_NOT_USTAR, "a file header in the archive is not a POSIX ustar header")
    if block[TYPE_FLAG_FIELD] not in PLAIN_FILE_TYPES:
        raise AuditPackageError(NOT_A_PLAIN_FILE, "the archive holds something other than a plain file")
    size = _octal(block[SIZE_FIELD])
    if size is None:
        raise AuditPackageError(
            HEADER_UNREADABLE,
            "a file header in the archive gives a size that is not octal digits ended by NUL or space",
        )
    name, prefix = _text(block[NAME_FIELD]), _text(block[PREFIX_FIELD])
    if block[LINK_NAME_FIELD].strip(b"\x00"):
        raise AuditPackageError(HEADER_UNREADABLE, "a file header in the archive names a link target for a plain file")
    return UstarHeader(f"{prefix}/{name}" if prefix else name, size)
