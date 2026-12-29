"""Reading a run's pinned bundle back, under any status of the key that signed it, without compiling it.

A run pins the bundle it was served by the digest of its tarball and the key that signed it. Long after, that key may be
retired or revoked, and a reader still shows the run's bundle. ``read_bundle_contents`` makes every check that needs no
key: the tarball is the pinned one, it holds its manifest and assertion modules and nothing else, the manifest's
revision is the digest of its metadata, and the signed bytes cover exactly the tarball's files under the pinned key id.
``read_signed_bundle`` makes those checks first, then checks that the trust set holds the pinned key,
so a changed tarball is never taken for a missing key. It does not look at the key's status and
compiles nothing, so its result is for showing a run's bundle only: the caller still verifies the signature
with the key's public key, and a bundle is evaluated only through ``check.check_descriptor``.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType

from iltero_schemas.bundle.build import MANIFEST, SIGNATURES, BundleError, files_signing_input
from iltero_schemas.bundle.check import read_tarball, signature_in
from iltero_schemas.canonical.common.encoding import digest, digest_of
from iltero_schemas.models.common.strict_json import strict_json
from iltero_schemas.trust import KeyNotHeldError, SigningKey, held_key

__all__ = [
    "BundleContents",
    "KEY_NEVER_HELD",
    "NOT_THE_PINNED_TARBALL",
    "REVISION_NOT_ITS_METADATA",
    "ReadBackBundle",
    "SIGNATURE_DOES_NOT_COVER",
    "read_bundle_contents",
    "read_signed_bundle",
]

# Why ``read_signed_bundle`` refuses a tarball, for the rules a caller tells apart.
NOT_THE_PINNED_TARBALL = "the tarball is not the one the run pinned"
KEY_NEVER_HELD = "the pinned key_id names a key the trust set never held"
SIGNATURE_DOES_NOT_COVER = "the signature does not cover exactly this tarball's files under the pinned key_id"
REVISION_NOT_ITS_METADATA = f"the revision {MANIFEST} names is not the digest of its metadata"


@dataclass(frozen=True)
class BundleContents:
    """What a run's pinned tarball holds, read with no key: the signed bytes and the signature over them, still to
    verify, the tarball's files, and the content digest its manifest gives. It does not show who signed it, and
    nothing in it may be evaluated."""

    signed: bytes
    signature: bytes
    files: Mapping[str, bytes]
    content_digest: str


@dataclass(frozen=True)
class ReadBackBundle(BundleContents):
    """A run's pinned bundle as read back, for showing it only: its contents and the key the trust set holds for it,
    whatever its status. Nothing in it may be evaluated, even once its signature verifies."""

    key: SigningKey


def read_bundle_contents(tarball: bytes, *, tarball_digest: str, key_id: str) -> BundleContents:
    """What ``tarball``, which a run pinned by ``tarball_digest`` and ``key_id``, holds, once every rule that needs no
    key holds: it is the pinned one, it holds its manifest and modules only, its revision is the digest of its metadata,
    and its signed bytes cover exactly its files under ``key_id``. Raises ``BundleError`` naming the first that
    fails."""
    if digest(tarball) != tarball_digest:
        raise BundleError(NOT_THE_PINNED_TARBALL)
    files = read_tarball(tarball)
    signed, signature = signature_in(files)
    signed_files = {name: data for name, data in files.items() if name != SIGNATURES}
    if MANIFEST not in signed_files or any(
        name != MANIFEST and not (name.endswith(".rego") and len(name) > len(".rego")) for name in signed_files
    ):
        raise BundleError(f"the tarball must hold {MANIFEST}, {SIGNATURES} and assertion modules, nothing else")
    try:
        manifest = strict_json(signed_files[MANIFEST], MANIFEST)
        revision = manifest["revision"]
        metadata = manifest["metadata"]["iltero"]
        revision_holds = isinstance(revision, str) and digest_of(metadata) == revision
    except (ValueError, KeyError, TypeError, RecursionError):
        revision_holds = False
    if not revision_holds:
        raise BundleError(REVISION_NOT_ITS_METADATA)
    if signed != files_signing_input(signed_files, key_id=key_id):
        raise BundleError(SIGNATURE_DOES_NOT_COVER)
    return BundleContents(signed, signature, MappingProxyType(files), revision)


def read_signed_bundle(
    tarball: bytes, *, tarball_digest: str, key_id: str, keys: Mapping[str, SigningKey]
) -> ReadBackBundle:
    """The bundle in ``tarball``, read back as the one a run pinned by ``tarball_digest`` and ``key_id``, against the
    trust set ``keys``: its contents (``read_bundle_contents``) first, then its key. Raises ``BundleError`` naming the
    first rule that fails."""
    contents = read_bundle_contents(tarball, tarball_digest=tarball_digest, key_id=key_id)
    try:
        key = held_key(keys, key_id)
    except KeyNotHeldError:
        raise BundleError(KEY_NEVER_HELD) from None
    return ReadBackBundle(contents.signed, contents.signature, contents.files, contents.content_digest, key)
