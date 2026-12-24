"""Writing the archives of the audit package archive vectors, byte for byte the same on every run.

An archive is POSIX ustar blocks inside one gzip stream. ``member`` writes a file with its header; its keyword arguments
write the headers a reader must refuse, such as another type, GNU's magic, a wrong checksum or a size that is not octal.
``gzipped`` writes stored (uncompressed) deflate blocks with no time, no file name and an unknown operating system, so
the bytes do not depend on the Python or zlib that wrote them.
"""

from __future__ import annotations

import zlib
from typing import Final

from iltero_schemas.models.common.archive_names import USTAR_NAME_BYTES, USTAR_PREFIX_BYTES

BLOCK: Final = 512
RECORD: Final = 20 * BLOCK
POSIX_MAGIC: Final = b"ustar\x0000"
GNU_MAGIC: Final = b"ustar  \x00"
# A gzip header with no flags, time 0, the slowest compression's flag and the operating system "unknown" (RFC 1952).
_GZIP_HEADER: Final = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x04\xff"
# The checksum field written while the checksum is computed.
_SPACES: Final = b" " * 8


def header(
    name: str,
    size: int,
    *,
    typeflag: bytes = b"0",
    magic: bytes = POSIX_MAGIC,
    prefix: str = "",
    name_bytes: bytes | None = None,
    size_field: bytes | None = None,
    checksum_offset: int = 0,
    linkname: bytes = b"",
) -> bytes:
    """The 512-byte header of a file ``name`` of ``size`` bytes. ``name_bytes`` and ``size_field`` replace the name and
    the size field as written, and a ``checksum_offset`` other than 0 makes the checksum wrong by that much;
    ``linkname`` fills the link name."""
    block = bytearray(BLOCK)
    given = name.encode("utf-8") if name_bytes is None else name_bytes
    block[: len(given)] = given
    block[100:108] = b"0000644\x00"
    block[108:116] = b"0000000\x00"
    block[116:124] = b"0000000\x00"
    block[124:136] = f"{size:011o}\x00".encode("ascii") if size_field is None else size_field
    block[136:148] = b"00000000000\x00"
    block[148:156] = _SPACES
    block[157 : 157 + len(linkname)] = linkname
    block[156:157] = typeflag
    block[257:265] = magic
    block[329:337] = b"0000000\x00"
    block[337:345] = b"0000000\x00"
    block[345 : 345 + len(prefix)] = prefix.encode("utf-8")
    block[148:156] = f"{sum(block) + checksum_offset:06o}\x00 ".encode("ascii")
    return bytes(block)


def _padded(data: bytes) -> bytes:
    """``data`` filled with zeros to a whole number of blocks."""
    return data + bytes(-len(data) % BLOCK)


def member(
    name: str,
    data: bytes,
    *,
    typeflag: bytes = b"0",
    magic: bytes = POSIX_MAGIC,
    prefix: str = "",
    name_bytes: bytes | None = None,
    size_field: bytes | None = None,
    checksum_offset: int = 0,
    linkname: bytes = b"",
) -> bytes:
    """A plain file: its header (see ``header``) and its bytes, _padded. A name longer than a ustar name, with no
    prefix given, is split at the first "/" that leaves a name that fits, as a ustar header holds it."""
    if not prefix and name_bytes is None and len(name.encode()) > USTAR_NAME_BYTES:
        whole = name
        prefix, _, name = next(
            (
                (name[:i], "/", name[i + 1 :])
                for i, char in enumerate(name)
                if char == "/"
                and len(name[:i].encode()) <= USTAR_PREFIX_BYTES
                and len(name[i + 1 :].encode()) <= USTAR_NAME_BYTES
            ),
            ("", "", ""),
        )
        if not name:
            raise RuntimeError(f"the path {whole!r} has no split into a prefix and a name that a ustar header holds")
    head = header(
        name,
        len(data),
        typeflag=typeflag,
        magic=magic,
        prefix=prefix,
        name_bytes=name_bytes,
        size_field=size_field,
        checksum_offset=checksum_offset,
        linkname=linkname,
    )
    return head + _padded(data)


def archive(members: list[bytes], *, ends: bool = True) -> bytes:
    """The ``members``, then, unless ``ends`` is false, the two end blocks and zeros to a whole record."""
    body = b"".join(members)
    if not ends:
        return body
    return body + bytes(-(-(len(body) + 2 * BLOCK) // RECORD) * RECORD - len(body))


def gzipped(data: bytes) -> bytes:
    """``data`` as one gzip stream of stored blocks, with time 0, no name and an unknown operating system."""
    stored = zlib.compressobj(0, zlib.DEFLATED, -zlib.MAX_WBITS)
    body = stored.compress(data) + stored.flush()
    trailer = zlib.crc32(data).to_bytes(4, "little") + (len(data) & 0xFFFFFFFF).to_bytes(4, "little")
    return _GZIP_HEADER + body + trailer


__all__ = ["BLOCK", "GNU_MAGIC", "POSIX_MAGIC", "RECORD", "archive", "gzipped", "header", "member"]
