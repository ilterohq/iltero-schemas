"""The pinned scanner releases: the only scanners the Iltero CLI runs itself.

In a run the server opens, the Iltero CLI runs each scanner a stage requires itself, and only the release
``SCANNER_PIN`` names. A scanner shipped as one signed program, such as Trivy, is a ``SignedProgramRelease``: for each
platform the pin gives the release archive, the program inside it, and the SHA-256 digest and size of each, and the
release's checksums file is signed by its release workflow. A scanner installed as Python packages, such as Checkov,
is a ``PythonPackageRelease`` (``python_packages``): for each platform, wheel platform and Python version the pin gives
a hash lock, a requirements file that names one wheel and its digest for every package. A consumer verifies what it
downloads against these digests, and what it runs before every run, and refuses on a mismatch. The digest an
evaluation names is the program's for a signed program and the lock file's for a Python package.

The pin is data, reviewed like code: ``PIN.json`` and the files beside it are the only place it is written, and
``scripts/refresh_scanner_pin.py`` writes them from the upstream releases. Each signed program's checksums file and its
Sigstore signature bundle are kept beside the pin, so a reviewer can check the signature again; the loader checks each
archive's digest against the kept checksums. Every signed program records the same closed set of values about the
certificate that signed its checksums file (``ReleaseSignature``): no field is read for one program and not another.
Platforms are named in the policy evaluator's words (``opa.platform_key``).

What the pin does not show: a valid signature shows that the release workflow named by the certificate published the
release, not that the release is safe, and it does not guard against a compromise of that workflow; the digest an
evaluation names covers neither the Python interpreter, the operating system nor the Iltero CLI itself.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from importlib import resources
from types import MappingProxyType
from typing import Any

from iltero_schemas import pin_values
from iltero_schemas.models.common.scanners import INSTALLED_AS_PYTHON_PACKAGES, SCANNER_TOOLS
from iltero_schemas.models.common.strict_json import strict_json
from iltero_schemas.scanners.common.python_packages import PythonPackageRelease, parse_python_package_release

__all__ = [
    "ARCHIVE_FORMATS",
    "ReleaseSignature",
    "SCANNER_PIN",
    "ScannerPin",
    "SignedProgram",
    "SignedProgramRelease",
    "parse_scanner_pin",
]

_COMMIT = re.compile(r"[0-9a-f]{40}")
_NUMERIC_ID = re.compile(r"[1-9][0-9]*")
# The archive formats a signed program's release ships its programs in.
ARCHIVE_FORMATS = frozenset({"tar.gz", "zip"})
# The keys of ``PIN.json``: the signed programs and the scanners installed as Python packages.
_PROGRAMS = "programs"
_PYTHON_PACKAGES = "python_packages"
_RELEASE_KEYS = frozenset(
    {
        "version",
        "release_tag",
        "release_commit",
        "published_at",
        "pinned_at",
        "pinned_early_reason",
        "download_url",
        "checksums_file",
        "signature",
        "platforms",
    }
)
_SIGNATURE_KEYS = frozenset(
    {
        "bundle_file",
        "certificate_identity",
        "certificate_oidc_issuer",
        "source_repository",
        "source_repository_id",
        "source_repository_owner_id",
        "source_repository_ref",
        "source_commit",
        "build_signer_digest",
        "workflow_trigger",
        "runner_environment",
        "token_subject",
        "transparency_log_index",
    }
)
_PLATFORM_KEYS = frozenset(
    {"archive", "archive_format", "archive_sha256", "archive_size_bytes", "program", "program_sha256",
     "program_size_bytes"}
)  # fmt: skip


@dataclass(frozen=True)
class SignedProgram:
    """One platform's release archive of a signed program and the program inside it."""

    platform: str
    archive: str
    archive_format: str
    archive_sha256: str
    archive_size_bytes: int
    program: str
    program_sha256: str
    program_size_bytes: int


@dataclass(frozen=True)
class ReleaseSignature:
    """The Sigstore bundle that signs a release's checksums file, and what the signing certificate states.

    Each field is a value a verifier requires of the certificate, never a pattern: the exact identity of the workflow
    that signed (``certificate_identity``) and the token issuer (``certificate_oidc_issuer``); the source repository by
    its URL and by the numeric ids of the repository and its owner, which survive a rename; the ref and commit the
    workflow ran on, the commit always the one the release tag names; the digest of the workflow file that signed
    (``build_signer_digest``), the same commit; the event that started it; where it ran; the subject of its token; and
    the bundle's entry in the transparency log.
    """

    bundle_file: str
    certificate_identity: str
    certificate_oidc_issuer: str
    source_repository: str
    source_repository_id: str
    source_repository_owner_id: str
    source_repository_ref: str
    source_commit: str
    build_signer_digest: str
    workflow_trigger: str
    runner_environment: str
    token_subject: str
    transparency_log_index: int


@dataclass(frozen=True)
class SignedProgramRelease:
    """The pinned release of a scanner shipped as one signed program: where its files are, the signature of its
    checksums file, and each platform's program.

    ``pinned_at`` is when the pin was written; ``pinned_early_reason`` is null, or the reason a maintainer pinned the
    release before ``WAITING_PERIOD`` had passed since ``published_at``.
    """

    version: str
    release_tag: str
    release_commit: str
    published_at: str
    pinned_at: str
    pinned_early_reason: str | None
    download_url: str
    checksums_file: str
    signature: ReleaseSignature
    platforms: Mapping[str, SignedProgram]

    def digests(self, platform: str, python_version: str | None) -> frozenset[str]:
        """The program's digest on ``platform``, or none for a platform the release does not cover."""
        program = self.platforms.get(platform)
        return frozenset() if program is None else frozenset({program.program_sha256})


@dataclass(frozen=True)
class ScannerPin:
    """The pinned release of each scanner the Iltero CLI runs itself: the signed programs and the Python packages, each
    by scanner."""

    programs: Mapping[str, SignedProgramRelease]
    python_packages: Mapping[str, PythonPackageRelease]

    @property
    def tools(self) -> frozenset[str]:
        """Every scanner the pin holds a release of."""
        return frozenset({*self.programs, *self.python_packages})

    def _release(self, tool: str) -> SignedProgramRelease | PythonPackageRelease:
        releases: dict[str, SignedProgramRelease | PythonPackageRelease] = {**self.programs, **self.python_packages}
        release = releases.get(tool)
        if release is None:
            raise KeyError(f"no release of {tool} is pinned")
        return release

    def digests(self, tool: str, platform: str, python_version: str | None) -> frozenset[str]:
        """The SHA-256 digests the pin allows an evaluation of ``tool`` on ``platform`` to name: the program's for a
        signed program, and each lock's for a Python package at ``python_version``."""
        return self._release(tool).digests(platform, python_version)

    def version(self, tool: str) -> str:
        """The pinned release of ``tool``."""
        return self._release(tool).version


def _file(name: str) -> bytes:
    return resources.files("iltero_schemas.scanners.common").joinpath(name).read_bytes()


def _checksums(data: bytes, name: str) -> dict[str, str]:
    signed: dict[str, str] = {}
    for line in data.decode("utf-8").splitlines():
        digest_hex, separator, file = line.partition("  ")
        if not separator or not pin_values.SHA256_HEX.fullmatch(digest_hex) or not file or file in signed:
            raise ValueError(f"{name}: each line is a digest, two spaces and a file named once")
        signed[file] = digest_hex
    return signed


def _signature(raw: Any, release_commit: str, read: Callable[[str], bytes], where: str) -> ReleaseSignature:
    raw = pin_values.require_exact_keys(raw, _SIGNATURE_KEYS, where)
    texts = {
        key: pin_values.require_text(raw[key], f"{where}.{key}") for key in _SIGNATURE_KEYS - {"transparency_log_index"}
    }
    for key in ("source_repository_id", "source_repository_owner_id"):
        if not _NUMERIC_ID.fullmatch(texts[key]):
            raise ValueError(f"PIN.json: {where}.{key} is the numeric id the certificate states")
    if texts["source_commit"] != release_commit or texts["build_signer_digest"] != release_commit:
        raise ValueError(
            f"PIN.json: {where}: the source commit and the signing workflow's digest are the commit the release tag "
            "names"
        )
    identity = texts["certificate_identity"]
    if not identity.startswith(texts["source_repository"] + "/") or not identity.endswith(
        "@" + texts["source_repository_ref"]
    ):
        raise ValueError(
            f"PIN.json: {where}: the certificate identity is a workflow of the source repository at the source ref"
        )
    log_index = pin_values.require_count(raw["transparency_log_index"], f"{where}.transparency_log_index")
    try:
        bundle = strict_json(read(texts["bundle_file"]), texts["bundle_file"])
        bundle_log_index = int(bundle["verificationMaterial"]["tlogEntries"][0]["logIndex"])
    except (KeyError, IndexError, TypeError, ValueError):
        raise ValueError(
            f"PIN.json: {where}.bundle_file is not a Sigstore bundle with a transparency log entry"
        ) from None
    if bundle_log_index != log_index:
        raise ValueError(f"PIN.json: {where}.transparency_log_index is not the one the kept bundle gives")
    return ReleaseSignature(**texts, transparency_log_index=log_index)


def _signed_program_release(tool: str, raw: Any, read: Callable[[str], bytes]) -> SignedProgramRelease:
    where = f"programs.{tool}"
    raw = pin_values.require_exact_keys(raw, _RELEASE_KEYS, where)
    release_commit = raw["release_commit"]
    if not isinstance(release_commit, str) or not _COMMIT.fullmatch(release_commit):
        raise ValueError(f"PIN.json: {where}.release_commit is a commit id, 40 lowercase hex characters")
    signed = _checksums(
        read(pin_values.require_text(raw["checksums_file"], f"{where}.checksums_file")), raw["checksums_file"]
    )
    if not isinstance(raw["platforms"], dict) or not raw["platforms"]:
        raise ValueError(f"PIN.json: {where}.platforms names the program of at least one platform")
    platforms = {}
    for platform, entry in raw["platforms"].items():
        at = f"{where}.platforms.{platform}"
        entry = pin_values.require_exact_keys(entry, _PLATFORM_KEYS, at)
        if entry["archive_format"] not in ARCHIVE_FORMATS:
            raise ValueError(f"PIN.json: {at}.archive_format is not one of {sorted(ARCHIVE_FORMATS)}")
        if signed.get(entry["archive"]) != entry["archive_sha256"]:
            raise ValueError(f"PIN.json: {at}.archive_sha256 is not the digest the signed checksums file gives")
        platforms[platform] = SignedProgram(
            platform=platform,
            archive=entry["archive"],
            archive_format=entry["archive_format"],
            archive_sha256=pin_values.require_sha256(entry["archive_sha256"], f"{at}.archive_sha256"),
            archive_size_bytes=pin_values.require_count(entry["archive_size_bytes"], f"{at}.archive_size_bytes"),
            program=pin_values.require_text(entry["program"], f"{at}.program"),
            program_sha256=pin_values.require_sha256(entry["program_sha256"], f"{at}.program_sha256"),
            program_size_bytes=pin_values.require_count(entry["program_size_bytes"], f"{at}.program_size_bytes"),
        )
    reason = raw["pinned_early_reason"]
    if reason is not None:
        reason = pin_values.require_text(reason, f"{where}.pinned_early_reason")
    pinned_at = pin_values.pin_time(raw["pinned_at"], f"{where}.pinned_at")
    pin_values.check_waiting_period(raw["published_at"], pinned_at, reason, f"{where}.published_at")
    return SignedProgramRelease(
        version=pin_values.require_text(raw["version"], f"{where}.version"),
        release_tag=pin_values.require_text(raw["release_tag"], f"{where}.release_tag"),
        release_commit=release_commit,
        published_at=raw["published_at"],
        pinned_at=raw["pinned_at"],
        pinned_early_reason=reason,
        download_url=pin_values.require_text(raw["download_url"], f"{where}.download_url"),
        checksums_file=raw["checksums_file"],
        signature=_signature(raw["signature"], release_commit, read, f"{where}.signature"),
        platforms=MappingProxyType(platforms),
    )


def parse_scanner_pin(raw: Any, read: Callable[[str], bytes]) -> ScannerPin:
    """The pin ``raw`` holds, as ``PIN.json`` does, reading the files it names with ``read``; ``ValueError`` when it is
    not one.

    The pin may hold a release of any scanner some change type may name (``models.common.scanners.SCANNER_TOOLS``)
    and of no other; which scanners it must hold is the scanner pin's coverage (``models.common.pinned_scanner``).
    """
    raw = pin_values.require_exact_keys(raw, frozenset({_PROGRAMS, _PYTHON_PACKAGES}), "the pin")
    for key in (_PROGRAMS, _PYTHON_PACKAGES):
        if not isinstance(raw[key], dict):
            raise ValueError(f"PIN.json: {key} holds one release by scanner")
        unknown = set(raw[key]) - set(SCANNER_TOOLS)
        if unknown:
            raise ValueError(
                f"PIN.json pins only scanners some change type may name, {list(SCANNER_TOOLS)}, not {sorted(unknown)}"
            )
    if set(raw[_PYTHON_PACKAGES]) - INSTALLED_AS_PYTHON_PACKAGES or set(raw[_PROGRAMS]) & INSTALLED_AS_PYTHON_PACKAGES:
        raise ValueError(
            "PIN.json: python_packages holds the scanners installed as Python packages, "
            f"{sorted(INSTALLED_AS_PYTHON_PACKAGES)}, and programs holds none of them"
        )
    programs = {tool: _signed_program_release(tool, entry, read) for tool, entry in sorted(raw[_PROGRAMS].items())}
    packages = {
        tool: parse_python_package_release(tool, entry, read) for tool, entry in sorted(raw[_PYTHON_PACKAGES].items())
    }
    return ScannerPin(
        programs=MappingProxyType(programs),
        python_packages=MappingProxyType(packages),
    )


SCANNER_PIN: ScannerPin = parse_scanner_pin(strict_json(_file("PIN.json"), "PIN.json"), _file)
