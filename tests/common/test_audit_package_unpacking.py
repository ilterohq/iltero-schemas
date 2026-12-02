"""The gzip stream of an archive is read in bounded pieces, and refused once it is larger than its cap or unpacks to
more than its cap."""

from __future__ import annotations

import io
import zlib

import pytest

from iltero_schemas.audit_package import AuditPackageError
from iltero_schemas.audit_package.unpacking import INPUT_CHUNK_BYTES, OUTPUT_CHUNK_BYTES, UnpackedStream

MEGABYTE = 1024 * 1024
UNLIMITED = 10**12


def test_the_decompressed_counter_refuses_a_gzip_bomb_without_unpacking_it_all() -> None:
    compressor = zlib.compressobj(9, zlib.DEFLATED, 31)
    bomb = b"".join(compressor.compress(bytes(MEGABYTE)) for _ in range(256)) + compressor.flush()
    assert len(bomb) < MEGABYTE
    stream = io.BytesIO(bomb)
    unpacked = UnpackedStream(stream, MEGABYTE, UNLIMITED)
    with pytest.raises(AuditPackageError) as refused:
        while True:
            unpacked.read(OUTPUT_CHUNK_BYTES)
    assert (refused.value.reason, str(refused.value)) == (
        "archive_unpacks_too_large",
        f"the archive unpacks to more than {MEGABYTE} bytes",
    )
    assert MEGABYTE < unpacked.unpacked_bytes <= MEGABYTE + OUTPUT_CHUNK_BYTES
    assert stream.tell() <= INPUT_CHUNK_BYTES


def test_a_gzip_header_that_goes_on_and_gives_no_output_is_refused_by_the_compressed_cap() -> None:
    # A header with a comment field of bytes that never ends produces no output, so only the compressed cap stops it.
    header = b"\x1f\x8b\x08\x10" + bytes(4) + b"\x00\xff"
    stream = io.BytesIO(header + b"c" * (4 * MEGABYTE))
    unpacked = UnpackedStream(stream, UNLIMITED, MEGABYTE)
    with pytest.raises(AuditPackageError) as refused:
        unpacked.read(1)
    assert (refused.value.reason, str(refused.value)) == (
        "archive_too_large",
        f"the archive is larger than {MEGABYTE} bytes",
    )
    assert stream.tell() <= MEGABYTE + INPUT_CHUNK_BYTES
    assert unpacked.unpacked_bytes == 0


def test_a_stream_within_both_caps_is_read_to_its_end() -> None:
    data = b"abc" * 1000
    compressed = zlib.compress(data, 9, wbits=31)
    unpacked = UnpackedStream(io.BytesIO(compressed), len(data), len(compressed))
    assert unpacked.read(len(data)) == data
    unpacked.check_only_zeros_remain()


def test_input_that_ends_inside_a_gzip_header_is_refused_as_ending_early() -> None:
    with pytest.raises(AuditPackageError) as refused:
        UnpackedStream(io.BytesIO(b"\x1f\x8b\x08"), UNLIMITED, UNLIMITED).read(1)
    assert refused.value.reason == "archive_ends_early"
