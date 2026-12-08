"""Assertion bundle tarballs: a tarball that is not the signed bundle of the sources, or that breaks the rules of
what a bundle tarball may hold, is refused."""

from __future__ import annotations

import base64
import gzip
import io
import json
import tarfile

import pytest

from iltero_schemas.bundle import BundleError, check_descriptor, signing_input
from iltero_schemas.bundle.build import MANIFEST, SIGNATURES, signatures_file
from iltero_schemas.bundle.check import MAX_MEMBERS, MAX_UNPACKED_BYTES, read_tarball
from iltero_schemas.canonical import canonical_bytes
from tests.bundles import (
    BUNDLE,
    SIGNATURE,
    SIGNED,
    bundle_keys,
    changed_module,
    high_s_signature,
    serving,
    signed_files,
)

_TOKEN = json.loads(signatures_file(SIGNED, SIGNATURE))["signatures"][0]
# The same token with its signature's s replaced by order - s.
_HIGH_S_TOKEN = SIGNED.decode() + "." + base64.urlsafe_b64encode(high_s_signature(SIGNATURE)).decode().rstrip("=")


def _signatures(raw: bytes) -> dict[str, bytes]:
    return {**BUNDLE.files, SIGNATURES: raw}


@pytest.mark.parametrize(
    ("files", "message"),
    [
        (changed_module(), "is not what this package builds"),
        ({**signed_files(), MANIFEST: BUNDLE.files[MANIFEST] + b" "}, "is not what this package builds"),
        ({**signed_files(), "extra.rego": b"package x\n"}, "nothing else"),
        (dict(BUNDLE.files), "nothing else"),
        (
            _signatures(signatures_file(signing_input(BUNDLE, key_id="other"), SIGNATURE)),
            "does not cover exactly this bundle",
        ),
        (_signatures(b'{"signatures":[]}'), "exactly one signature"),
        (_signatures(json.dumps({"signatures": [_TOKEN, _TOKEN]}).encode()), "exactly one signature"),
        (_signatures(json.dumps({"signatures": [_TOKEN], "plugin": "x"}).encode()), "not written the one way"),
        (_signatures(json.dumps({"signatures": [_TOKEN]}, indent=2).encode()), "not written the one way"),
        (_signatures(json.dumps({"signatures": [_TOKEN + "=="]}).encode()), "not written the one way"),
        (_signatures(json.dumps({"signatures": [_TOKEN.rsplit(".", 1)[0] + ".AAAA"]}).encode()), "64-byte"),
        (
            _signatures(('{"signatures":["' + _TOKEN + '"],"signatures":["' + _TOKEN + '"]}').encode()),
            "names a field twice",
        ),
        (_signatures(json.dumps({"signatures": ["é" + _TOKEN]}).encode()), "exactly one signature"),
        (_signatures(b"[" * 100_000 + b"]" * 100_000), "exactly one signature"),
        (_signatures(canonical_bytes({"signatures": [_HIGH_S_TOKEN]})), "low-S form"),
    ],
    ids=[
        "a changed module",
        "a changed manifest",
        "an extra file",
        "no signature",
        "signed under another key id",
        "an empty signature list",
        "two signatures",
        "an extra field",
        "written another way",
        "a padded signature",
        "a short signature",
        "a field twice",
        "a header not ASCII",
        "nested too deep",
        "a high-S signature",
    ],
)
def test_a_tarball_that_is_not_the_bundle_of_the_sources_is_refused(files: dict[str, bytes], message: str) -> None:
    with pytest.raises(BundleError, match=message):
        check_descriptor(serving(files), bundle_keys())


# --- reading a tarball ------------------------------------------------------------


def _raw_tar(entries: list[tarfile.TarInfo], payloads: dict[str, bytes] | None = None) -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for entry in entries:
            data = (payloads or {}).get(entry.name, b"")
            entry.size = len(data) if entry.isreg() else 0
            archive.addfile(entry, io.BytesIO(data) if entry.isreg() else None)
    return gzip.compress(raw.getvalue(), mtime=0)


def _entry(name: str, kind: bytes = tarfile.REGTYPE) -> tarfile.TarInfo:
    entry = tarfile.TarInfo(name)
    entry.type = kind
    if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
        entry.linkname = "/etc/passwd"
    return entry


def _pax_path(name: str, path: str) -> tarfile.TarInfo:
    """An entry whose header says ``name`` but whose extended (PAX) header replaces the name with ``path``."""
    entry = tarfile.TarInfo(name)
    entry.pax_headers = {"path": path}
    return entry


def _sparse_tar(real_size: int) -> bytes:
    """One GNU sparse member that stores 512 bytes but declares ``real_size``: the rest would read as zeros."""
    header = bytearray(512)
    header[0:6] = b"a.rego"
    header[100:108] = b"0000644\0"
    header[108:116] = b"0000000\0"
    header[116:124] = b"0000000\0"
    header[124:136] = b"%011o\0" % 512
    header[136:148] = b"00000000000\0"
    header[156:157] = tarfile.GNUTYPE_SPARSE
    header[257:265] = b"ustar  \0"
    header[386:398] = b"%011o\0" % (real_size - 512)
    header[398:410] = b"%011o\0" % 512
    header[483:495] = b"%011o\0" % real_size
    header[148:156] = b" " * 8
    header[148:156] = b"%06o\0 " % sum(header)
    return gzip.compress(bytes(header) + b"x" * 512 + b"\0" * 1024, mtime=0)


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (_raw_tar([_entry("link.rego", tarfile.SYMTYPE)]), "other than a plain top-level file"),
        (_raw_tar([_entry("hard.rego", tarfile.LNKTYPE)]), "other than a plain top-level file"),
        (_raw_tar([_pax_path("a.rego", "../evil.rego")]), "other than a plain top-level file"),
        (_raw_tar([_entry("dir", tarfile.DIRTYPE)]), "other than a plain top-level file"),
        (_raw_tar([_entry("a.rego", tarfile.CONTTYPE)]), "other than a plain top-level file"),
        (_raw_tar([_entry("lib/x.rego")]), "other than a plain top-level file"),
        (_raw_tar([_entry("/.manifest")]), "other than a plain top-level file"),
        (_raw_tar([_entry("..")]), "other than a plain top-level file"),
        (_sparse_tar(10**9), "other than a plain top-level file"),
        (_raw_tar([_entry("a.rego"), _entry("a.rego")]), "twice"),
        (_raw_tar([_entry(f"m{index}.rego") for index in range(MAX_MEMBERS + 1)]), "more than"),
        (gzip.compress(b"\0" * (MAX_UNPACKED_BYTES + 1), mtime=0), "unpacks to more than"),
        (b"not gzip", "not gzip-compressed"),
        (gzip.compress(b"x", mtime=0)[:-4], "one complete gzip stream"),
        (_raw_tar([_entry("a.rego")]) + b"trailing", "one complete gzip stream"),
        (_raw_tar([_entry("a.rego")]) + _raw_tar([_entry("b.rego")]), "one complete gzip stream"),
        (gzip.compress(b"not a tar archive at all" * 40, mtime=0), "cannot be read"),
    ],
    ids=[
        "a symbolic link",
        "a hard link",
        "a name replaced by an extended header",
        "a directory",
        "a contiguous file",
        "a nested path",
        "a leading slash",
        "a parent-directory name",
        "a sparse file",
        "a file twice",
        "too many files",
        "unpacks too large",
        "not gzip",
        "truncated gzip",
        "bytes after the gzip stream",
        "two gzip streams",
        "not a tar",
    ],
)
def test_a_tarball_outside_the_rules_is_refused(data: bytes, message: str) -> None:
    with pytest.raises(BundleError, match=message):
        read_tarball(data)
