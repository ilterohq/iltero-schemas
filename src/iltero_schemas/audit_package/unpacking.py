"""Unpacking the gzip stream of an audit package's archive a piece at a time.

``UnpackedStream`` reads the compressed input in bounded chunks and decompresses each with a bound on its output, so
no input can make it hold more than one chunk's output, and it never seeks. It counts every compressed byte it reads and
every decompressed byte it produces, and refuses a stream that passes either limit, before the rest is read. It reads
gzip only.
"""

from __future__ import annotations

import zlib
from typing import BinaryIO, Final

from iltero_schemas.audit_package.reasons import (
    ARCHIVE_ENDS_EARLY,
    ARCHIVE_NOT_GZIP,
    ARCHIVE_TOO_LARGE,
    ARCHIVE_UNPACKS_TOO_LARGE,
    DATA_AFTER_THE_END,
    AuditPackageError,
)
from iltero_schemas.audit_package.ustar import RECORD_BYTES

__all__ = ["GZIP_ONLY", "INPUT_CHUNK_BYTES", "OUTPUT_CHUNK_BYTES", "UnpackedStream"]

# The most compressed bytes read at a time, and the most decompressed bytes one step gives.
INPUT_CHUNK_BYTES: Final = 64 * 1024
OUTPUT_CHUNK_BYTES: Final = 64 * 1024
# The window bits that make zlib read a gzip stream, and nothing else.
GZIP_ONLY: Final = 31


class UnpackedStream:
    """The decompressed bytes of the gzip stream ``stream``, read in order. ``limit`` is the most decompressed bytes it
    gives; one more is refused (``archive_unpacks_too_large``). ``compressed_limit`` is the most bytes it reads from
    ``stream``; one more is refused (``archive_too_large``)."""

    def __init__(self, stream: BinaryIO, limit: int, compressed_limit: int) -> None:
        self._stream = stream
        self._limit = limit
        self._compressed_limit = compressed_limit
        self._compressed = 0
        self._consumed = 0
        self._decompressor = zlib.decompressobj(wbits=GZIP_ONLY)
        self._pending = bytearray()
        self._unpacked = 0

    @property
    def unpacked_bytes(self) -> int:
        """How many decompressed bytes have been produced so far."""
        return self._unpacked

    def _unpack_more(self) -> None:
        """Decompress one more piece into the pending bytes, or raise when the stream is not gzip, is cut short or
        unpacks past the limit."""
        data = self._decompressor.unconsumed_tail or self._stream.read(INPUT_CHUNK_BYTES)
        if not data:
            raise AuditPackageError(ARCHIVE_ENDS_EARLY, "the archive ends early")
        if not self._decompressor.unconsumed_tail:
            self._compressed += len(data)
            if self._compressed > self._compressed_limit:
                raise AuditPackageError(ARCHIVE_TOO_LARGE, f"the archive is larger than {self._compressed_limit} bytes")
        try:
            piece = self._decompressor.decompress(data, OUTPUT_CHUNK_BYTES)
        except zlib.error:
            raise AuditPackageError(
                ARCHIVE_NOT_GZIP, "the archive is not a gzip stream, or its gzip data is corrupt"
            ) from None
        self._unpacked += len(piece)
        if self._unpacked > self._limit:
            raise AuditPackageError(ARCHIVE_UNPACKS_TOO_LARGE, f"the archive unpacks to more than {self._limit} bytes")
        self._pending += piece

    def read(self, size: int) -> bytes:
        """The next ``size`` decompressed bytes. Raises ``AuditPackageError`` when the gzip stream ends before them."""
        while len(self._pending) < size:
            if self._decompressor.eof:
                raise AuditPackageError(ARCHIVE_ENDS_EARLY, "the archive ends early")
            self._unpack_more()
        piece = bytes(self._pending[:size])
        del self._pending[:size]
        self._consumed += size
        return piece

    def check_only_zeros_remain(self) -> None:
        """Read the rest of the stream, which must be at most the zeros that fill the archive's last record
        (``RECORD_BYTES``) and then the end of the gzip stream, with nothing after it: no other gzip member and no other
        byte. Raises ``AuditPackageError`` (``data_after_the_end``) otherwise."""
        allowed = -self._consumed % RECORD_BYTES
        zeros = 0
        while True:
            zeros += len(self._pending)
            if self._pending.strip(b"\x00") or zeros > allowed:
                raise AuditPackageError(DATA_AFTER_THE_END, "the archive holds data after its end")
            self._pending.clear()
            if self._decompressor.eof:
                break
            self._unpack_more()
        if self._decompressor.unused_data or self._stream.read(1):
            raise AuditPackageError(DATA_AFTER_THE_END, "the archive holds data after its end")
