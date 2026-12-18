"""Reading the archive of an audit package as a stream, checking each file against the signed statement.

An audit package is one gzip stream holding a POSIX ustar archive whose records are 20 blocks (10,240 bytes). Its first
file is the statement (``STATEMENT_FILE_NAME``); every other file is one the statement lists, in any order.
``read_audit_package`` reads the archive in order and never seeks, and holds no whole file in memory but the statement:

1. the gzip stream is read a piece at a time, and the archive is refused once it is larger than
   ``MAX_AUDIT_PACKAGE_COMPRESSED_BYTES`` or unpacks to more than ``MAX_AUDIT_PACKAGE_ARCHIVE_BYTES``;
2. the first file must be the statement, no larger than ``MAX_AUDIT_PACKAGE_STATEMENT_BYTES``; it is verified with
   ``verify_audit_package_statement`` before any other file is given;
3. each next file is refused at its header, before any of its bytes are given, unless it is a plain file the statement
   lists, not read before, whose header size is the listed size;
4. while a file's bytes are given they are hashed, and a digest other than the listed one is refused when the file
   ends. A file whose bytes the caller does not read is read and hashed by the reader before the next header, so no
   file escapes the digest check;
5. the archive ends with two zero blocks. After them only the zeros that fill the last record may follow, up to the end
   of the gzip stream, and nothing after it;
6. every listed file must have been read: ``files()`` ends with ``ArchiveIncompleteError`` otherwise.

An archive is accepted only when ``files()`` ends without an error. After any ``AuditPackageError`` the caller discards
everything it wrote from the archive. Files given before a refusal each matched the statement, but the package was not
read whole. A refusal is final: the first one is raised again by every later step, and the archive never reads as
complete.

The reader checks only that each file is the one the statement lists, by path, size and digest. It reads nothing a file
holds: no run statement, record or cited file is verified here. It compares the statement's organization and period
with nothing: the caller checks that they are the audit it asked for. Each run statement's organization is compared
with the package's in ``runs.run_problems``.

PAX or GNU extended headers, links, devices and directories are refused at their header, and their bodies are never
read.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Collection, Iterator, Mapping
from dataclasses import dataclass
from typing import BinaryIO, Final, Generic

from iltero_schemas.audit_package.envelope import MAX_AUDIT_PACKAGE_STATEMENT_BYTES
from iltero_schemas.audit_package.layout import STATEMENT_FILE_NAME
from iltero_schemas.audit_package.reasons import (
    DATA_AFTER_THE_END,
    FILE_DIGEST_DIFFERS,
    FILE_NOT_LISTED,
    FILE_SIZE_DIFFERS,
    FIRST_FILE_NOT_THE_STATEMENT,
    LISTED_FILE_MISSING,
    PADDING_NOT_ZERO,
    PATH_TWICE,
    STATEMENT_FILE_TOO_LARGE,
    AuditPackageError,
)
from iltero_schemas.audit_package.unpacking import OUTPUT_CHUNK_BYTES, UnpackedStream
from iltero_schemas.audit_package.ustar import (
    BLOCK_BYTES,
    END_BLOCKS,
    MAX_PADDING_BYTES,
    RECORD_BYTES,
    UstarHeader,
    is_zero_block,
    parse_header,
)
from iltero_schemas.audit_package.verify import Key, VerifiedAuditPackageStatement, verify_audit_package_statement
from iltero_schemas.models.common.audit_package import (
    MAX_AUDIT_PACKAGE_FILES,
    MAX_AUDIT_PACKAGE_UNPACKED_BYTES,
    PackageFile,
)
from iltero_schemas.trust import SignatureCheck

__all__ = [
    "ArchiveChunks",
    "ArchiveFile",
    "ArchiveFiles",
    "ArchiveIncompleteError",
    "AuditPackageArchive",
    "GZIP_HEADER_BYTES",
    "GZIP_TRAILER_BYTES",
    "MAX_AUDIT_PACKAGE_ARCHIVE_BYTES",
    "MAX_AUDIT_PACKAGE_COMPRESSED_BYTES",
    "MISSING_FILE_SENTENCE",
    "MissingFile",
    "STORED_BLOCK_BYTES",
    "STORED_BLOCK_OVERHEAD_BYTES",
    "read_audit_package",
]


def _blocks(size: int) -> int:
    """``size`` bytes rounded up to a whole number of blocks."""
    return -(-size // BLOCK_BYTES) * BLOCK_BYTES


# The most bytes a valid archive unpacks to, from the caps on what it holds, so it is never chosen by hand: the
# statement (its header and its bytes up to ``MAX_AUDIT_PACKAGE_STATEMENT_BYTES``, padded to a whole block), each of
# at most ``MAX_AUDIT_PACKAGE_FILES`` listed files' header and up to ``MAX_PADDING_BYTES`` of padding, the listed
# files' bytes (at most ``MAX_AUDIT_PACKAGE_UNPACKED_BYTES``), the two end blocks, and the zeros a tar writer adds to
# fill its last record (``RECORD_BYTES``).
MAX_AUDIT_PACKAGE_ARCHIVE_BYTES: Final = (
    BLOCK_BYTES
    + _blocks(MAX_AUDIT_PACKAGE_STATEMENT_BYTES)
    + MAX_AUDIT_PACKAGE_FILES * (BLOCK_BYTES + MAX_PADDING_BYTES)
    + MAX_AUDIT_PACKAGE_UNPACKED_BYTES
    + END_BLOCKS * BLOCK_BYTES
    + RECORD_BYTES
)
# What gzip adds to the bytes it holds: a header without optional fields (10 bytes), a trailer (8 bytes: checksum and
# length), and, at worst, every 65,535 bytes stored uncompressed in a block with 5 bytes of its own, and one last
# empty block that ends the stream.
GZIP_HEADER_BYTES: Final = 10
GZIP_TRAILER_BYTES: Final = 8
STORED_BLOCK_BYTES: Final = 65_535
STORED_BLOCK_OVERHEAD_BYTES: Final = 5
# The most bytes a gzip stream of a valid archive has: the archive stored uncompressed, which no compressor exceeds
# by more than the overhead above.
MAX_AUDIT_PACKAGE_COMPRESSED_BYTES: Final = (
    MAX_AUDIT_PACKAGE_ARCHIVE_BYTES
    + GZIP_HEADER_BYTES
    + GZIP_TRAILER_BYTES
    + (-(-MAX_AUDIT_PACKAGE_ARCHIVE_BYTES // STORED_BLOCK_BYTES) + 1) * STORED_BLOCK_OVERHEAD_BYTES
)

MISSING_FILE_SENTENCE: Final = "the audit package lists a file the archive does not hold"


@dataclass(frozen=True)
class MissingFile:
    """A file the statement lists and the archive does not hold: its path, its listed sha256 digest and its size."""

    path: str
    digest: str
    size: int


class ArchiveIncompleteError(AuditPackageError):
    """The archive ended without a file the statement lists: ``missing`` names each, in the statement's order."""

    def __init__(self, missing: list[MissingFile]) -> None:
        super().__init__(LISTED_FILE_MISSING, MISSING_FILE_SENTENCE)
        self.missing = missing


class ArchiveChunks:
    """The bytes of one file in chunks. Reading them to their end checks the file's digest, and raises
    ``AuditPackageError`` (``file_digest_differs``) after the last chunk when it is not the one the statement lists.
    The chunks of a file are read before the next file is asked for: later, ``RuntimeError``."""

    def __init__(self, chunks: Iterator[bytes]) -> None:
        self._chunks = chunks
        self._moved_past = False

    def __iter__(self) -> ArchiveChunks:
        return self

    def __next__(self) -> bytes:
        if self._moved_past:
            raise RuntimeError("read each file's chunks before asking for the next file")
        return next(self._chunks)

    def finish(self) -> None:
        """Read what the caller left unread, which checks the digest, and close the chunks to the caller."""
        try:
            for _ in self._chunks:
                pass
        finally:
            self._moved_past = True


@dataclass(frozen=True)
class ArchiveFile:
    """A file of the archive: its path, its size, its listed sha256 digest, and its bytes in chunks."""

    path: str
    size: int
    digest: str
    chunks: ArchiveChunks


def _missing(seen: Collection[str], verified: VerifiedAuditPackageStatement[Key]) -> list[MissingFile]:
    """Each file the statement lists that is not in ``seen``, in the statement's order."""
    return [
        MissingFile(file.name, file.prefixed_digest, file.size)
        for file in verified.statement.subject
        if file.name not in seen
    ]


class ArchiveFiles:
    """The files of an archive, as an iterator that raises the archive's refusal again once it has refused."""

    def __init__(self, files: Iterator[ArchiveFile], raise_if_refused: Callable[[], None]) -> None:
        self._files = files
        self._raise_if_refused = raise_if_refused

    def __iter__(self) -> ArchiveFiles:
        return self

    def __next__(self) -> ArchiveFile:
        self._raise_if_refused()
        return next(self._files)


class AuditPackageArchive(Generic[Key]):
    """An audit package's archive whose statement is verified, read through ``files()``. Only ``read_audit_package``
    builds one."""

    def __init__(self, source: UnpackedStream, verified: VerifiedAuditPackageStatement[Key]) -> None:
        self.verified_statement = verified
        self._source = source
        self._listing: Mapping[str, PackageFile] = {file.name: file for file in verified.statement.subject}
        self._seen: set[str] = set()
        self._started = False
        self._finished = False
        self._refusal: AuditPackageError | None = None

    @property
    def complete(self) -> bool:
        """Whether ``files()`` has ended without an error: the archive held exactly the listed files."""
        return self._finished and self._refusal is None

    def files(self) -> ArchiveFiles:
        """The files of the archive after the statement, in the order the archive holds them, once. Read each file's
        chunks before asking for the next, or leave them for the reader to read and hash. The archive is accepted only
        when the iterator ends without an error: it raises ``AuditPackageError`` for the first rule the archive breaks
        (``ArchiveIncompleteError`` when a listed file is missing), and the same error again for every later step.
        After an error the caller discards everything it wrote from the archive. Raises ``RuntimeError`` when called
        twice."""
        self._raise_if_refused()
        if self._started:
            raise RuntimeError("the archive's files can be read once")
        self._started = True
        return ArchiveFiles(self._read_files(), self._raise_if_refused)

    def _raise_if_refused(self) -> None:
        if self._refusal is not None:
            raise self._refusal

    def _remember(self, error: AuditPackageError) -> None:
        if self._refusal is None:
            self._refusal = error

    def _read_files(self) -> Iterator[ArchiveFile]:
        while True:
            self._raise_if_refused()
            try:
                block = self._source.read(BLOCK_BYTES)
                if is_zero_block(block):
                    self._finish()
                    return
                header = parse_header(block)
                listed = self._listed(header)
                self._seen.add(header.name)
                chunks = ArchiveChunks(self._chunks(listed))
            except AuditPackageError as error:
                self._remember(error)
                raise
            yield ArchiveFile(header.name, header.size, listed.prefixed_digest, chunks)
            try:
                chunks.finish()
            except AuditPackageError as error:
                self._remember(error)
                raise

    def _listed(self, header: UstarHeader) -> PackageFile:
        listed = self._listing.get(header.name)
        if listed is None:
            raise AuditPackageError(FILE_NOT_LISTED, "the archive holds a file the audit package does not list")
        if header.name in self._seen:
            raise AuditPackageError(PATH_TWICE, "the archive holds a path twice")
        if header.size != listed.size:
            raise AuditPackageError(FILE_SIZE_DIFFERS, "a file in the archive is not the size the audit package lists")
        return listed

    def _chunks(self, listed: PackageFile) -> Iterator[bytes]:
        try:
            self._raise_if_refused()
            hasher = hashlib.sha256()
            remaining = listed.size
            while remaining:
                chunk = self._source.read(min(OUTPUT_CHUNK_BYTES, remaining))
                remaining -= len(chunk)
                hasher.update(chunk)
                yield chunk
            _read_padding(self._source, listed.size)
            if hasher.hexdigest() != listed.digest.sha256:
                raise AuditPackageError(
                    FILE_DIGEST_DIFFERS, "a file in the archive is not the one the audit package lists"
                )
        except AuditPackageError as error:
            self._remember(error)
            raise

    def _finish(self) -> None:
        if not is_zero_block(self._source.read(BLOCK_BYTES)):
            raise AuditPackageError(DATA_AFTER_THE_END, "the archive holds data after its end")
        self._source.check_only_zeros_remain()
        missing = _missing(self._seen, self.verified_statement)
        if missing:
            raise ArchiveIncompleteError(missing)
        self._finished = True


def _read_padding(source: UnpackedStream, size: int) -> None:
    """Read the zeros that fill a file of ``size`` bytes to a whole block."""
    padding = _blocks(size) - size
    if padding and not is_zero_block(source.read(padding)):
        raise AuditPackageError(PADDING_NOT_ZERO, "the archive holds data between a file and the next header")


def _read_statement(source: UnpackedStream) -> bytes:
    """The archive's first file, which must be the statement, read whole."""
    block = source.read(BLOCK_BYTES)
    header = None if is_zero_block(block) else parse_header(block)
    if header is None or header.name != STATEMENT_FILE_NAME:
        raise AuditPackageError(
            FIRST_FILE_NOT_THE_STATEMENT, "the archive's first file is not the audit package's statement"
        )
    if header.size > MAX_AUDIT_PACKAGE_STATEMENT_BYTES:
        raise AuditPackageError(
            STATEMENT_FILE_TOO_LARGE,
            f"the archive's first file is larger than the {MAX_AUDIT_PACKAGE_STATEMENT_BYTES} bytes "
            "an audit package's statement can be",
        )
    parts: list[bytes] = []
    remaining = header.size
    while remaining:
        part = source.read(min(OUTPUT_CHUNK_BYTES, remaining))
        remaining -= len(part)
        parts.append(part)
    _read_padding(source, header.size)
    return b"".join(parts)


def read_audit_package(
    stream: BinaryIO, keys: Mapping[str, Key], signature_check: SignatureCheck
) -> AuditPackageArchive[Key]:
    """Open the audit package archive in ``stream``: read its gzip stream, read its first file, which must be the
    statement, and verify it against the trust set ``keys`` with ``signature_check``
    (``verify_audit_package_statement``). Read the other files with ``files()`` (see the module's description for when
    the archive is accepted).

    Raises ``AuditPackageError`` for the first rule the archive's start breaks."""
    source = UnpackedStream(stream, MAX_AUDIT_PACKAGE_ARCHIVE_BYTES, MAX_AUDIT_PACKAGE_COMPRESSED_BYTES)
    verified = verify_audit_package_statement(_read_statement(source), keys, signature_check)
    return AuditPackageArchive(source, verified)
