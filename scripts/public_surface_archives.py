"""Unpack the tracked gzip archives, so the public-surface gate checks what is inside them.

Compressed bytes hide the text they hold, and can match a short pattern by chance. This program writes the content of
every tracked archive, and of every archive inside it, to numbered files for the gate to search.

Each file in an archive is written alone, and the bytes around the files (names, owners, link targets, padding, anything
after the end) are written together. An archive that is cut short, has other data after it, or carries a file name or
comment in its gzip header is also kept in the list of files to search as it is. An archive is refused when part of it
would stay compressed: damaged compression, or gzip data anywhere this program does not open it.

Usage: public_surface_archives.py TRACKED OUTPUT SEARCHED REFUSED
  TRACKED   a file of NUL-separated paths
  OUTPUT    an existing folder; gets one file "N" per unpacked piece and its name, for messages, in "N.name"
  SEARCHED  written: the NUL-separated paths to search, with each archive replaced by its unpacked pieces
  REFUSED   written: the NUL-separated paths of the archives that cannot be checked whole
"""

from __future__ import annotations

import io
import sys
import tarfile
import zlib
from pathlib import Path

GZIP_MAGIC = b"\x1f\x8b"
# The bytes every gzip header starts with: the two above, then the one compression method in use.
GZIP_START = b"\x1f\x8b\x08"
# The gzip header's flags byte: any bit set means the header has optional parts, such as a file name.
GZIP_FLAGS_BYTE = 3
# Far above any sample: these only stop an archive made to exhaust memory or disk.
MAX_UNPACKED_BYTES = 32 * 1024 * 1024  # for one tracked archive, the archives inside it included
MAX_DEPTH = 4


class ArchiveNotCheckedError(Exception):
    """Part of the archive would not be searched: it is too large, too deeply nested, damaged, or holds gzip data where
    this program does not open it."""


class Unpacker:
    """Writes the pieces of one tracked archive."""

    def __init__(self, output: Path, first_number: int) -> None:
        self._output = output
        self._next_number = first_number
        self._bytes_left = MAX_UNPACKED_BYTES
        self.pieces: list[Path] = []

    def unpack(self, name: str, data: bytes, depth: int = 1) -> bool:
        """Write what the archive holds; False when its compressed bytes must be searched too."""
        if depth > MAX_DEPTH:
            raise ArchiveNotCheckedError
        content, complete = self._gunzip(data)
        if content.startswith(GZIP_MAGIC):
            self._write_or_unpack(f"{name}!(compressed twice)", content, depth)
            return complete
        members = _members(content)
        around: list[bytes] = [_text_of(member) for member in members]
        position = 0
        for member in members:
            start = max(position, min(member.offset_data, len(content)))
            end = max(start, min(member.offset_data + member.size, len(content))) if member.isreg() else start
            around.append(content[position:start])
            position = end
            self._write_or_unpack(f"{name}!{member.name}", content[start:end], depth)
        around.append(content[position:])
        self._write_or_unpack(f"{name}!(outside its files)", b"".join(around), depth)
        return complete

    def _write_or_unpack(self, name: str, content: bytes, depth: int) -> None:
        if content.startswith(GZIP_MAGIC):
            if not self.unpack(name, content, depth + 1):
                self._write(name, content)
            return
        if GZIP_START in content:
            raise ArchiveNotCheckedError
        self._write(name, content)

    def _gunzip(self, data: bytes) -> tuple[bytes, bool]:
        """The content of every gzip part, and whether the data holds nothing else to search."""
        content = b""
        complete = True
        while data.startswith(GZIP_MAGIC):
            if data[GZIP_FLAGS_BYTE : GZIP_FLAGS_BYTE + 1] != b"\0":
                complete = False
            stream = zlib.decompressobj(wbits=zlib.MAX_WBITS | 16)
            try:
                part = stream.decompress(data, self._bytes_left + 1)
            except zlib.error:
                raise ArchiveNotCheckedError from None
            if len(part) > self._bytes_left:
                raise ArchiveNotCheckedError
            self._bytes_left -= len(part)
            content += part
            if not stream.eof:
                return content, False
            data = stream.unused_data.lstrip(b"\0")
        if GZIP_START in data:
            raise ArchiveNotCheckedError
        return content, complete and not data

    def _write(self, name: str, content: bytes) -> None:
        if not content:
            return
        piece = self._output / str(self._next_number)
        self._next_number += 1
        piece.write_bytes(content)
        printable = "".join(character if character.isprintable() else "?" for character in name)
        piece.with_name(f"{piece.name}.name").write_text(printable, encoding="utf-8")
        self.pieces.append(piece)


def _members(content: bytes) -> list[tarfile.TarInfo]:
    """The members of the tar archive, up to the first it cannot read; none when the content is no tar archive."""
    members: list[tarfile.TarInfo] = []
    try:
        with tarfile.open(fileobj=io.BytesIO(content), mode="r:") as archive:
            members.extend(archive)
    except (tarfile.TarError, ValueError, OverflowError):
        pass  # What was not read as a member is searched with the bytes around the files.
    return members


def _text_of(member: tarfile.TarInfo) -> bytes:
    """The member's name and link target, whole: a tar header may split a long name into two fields."""
    return f"{member.name}\n{member.linkname}\n".encode("utf-8", "surrogateescape")


def main(tracked: Path, output: Path, searched: Path, refused: Path) -> None:
    """Unpack every archive in the tracked list and write the two lists of paths."""
    to_search: list[bytes] = []
    not_checked: list[bytes] = []
    pieces_written = 0
    for path in tracked.read_bytes().split(b"\0"):
        if not path:
            continue
        file = Path(path.decode("utf-8", "surrogateescape"))
        data = _archive_bytes(file)
        if data is None:
            to_search.append(path)
            continue
        unpacker = Unpacker(output, pieces_written)
        try:
            complete = unpacker.unpack(str(file), data)
        except ArchiveNotCheckedError:
            not_checked.append(path)
            complete = False
        if not complete:
            to_search.append(path)
        to_search.extend(str(piece).encode("utf-8", "surrogateescape") for piece in unpacker.pieces)
        pieces_written += len(unpacker.pieces)
    searched.write_bytes(b"".join(path + b"\0" for path in to_search))
    refused.write_bytes(b"".join(path + b"\0" for path in not_checked))


def _archive_bytes(file: Path) -> bytes | None:
    """The file's bytes when it is a gzip archive. A link is never followed; the gate reports an unreadable file."""
    if file.is_symlink() or not file.is_file():
        return None
    try:
        with file.open("rb") as handle:
            if handle.read(len(GZIP_MAGIC)) != GZIP_MAGIC:
                return None
        return file.read_bytes()
    except OSError:
        return None


if __name__ == "__main__":
    main(*(Path(argument) for argument in sys.argv[1:]))
