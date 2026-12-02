"""The pinned scanner releases: the only scanners the Iltero CLI runs itself.

In a run the server opens, the Iltero CLI runs each scanner a stage requires itself, and only the release
``SCANNER_PIN`` names. A scanner shipped as one signed program, such as Trivy, is a ``SignedProgramRelease``: for each
platform the pin gives the release archive, the program inside it, and the SHA-256 digest and size of each, and the
release's checksums file is signed by its release workflow. Checkov is installed as Python packages: for each
platform, wheel platform and Python version the pin gives a hash lock, a requirements file that names one wheel and
its digest for every package. A consumer verifies what it downloads against these digests, and what it runs before
every run, and refuses on a mismatch. The digest an evaluation names is the program's for a signed program and the lock
file's for Checkov.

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

import hashlib
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from importlib import resources
from types import MappingProxyType
from typing import Any

from iltero_schemas.models.common.scanners import INTERPRETER_TAG_PATTERN, SCANNER_TOOLS
from iltero_schemas.models.common.strict_json import strict_json

_SHA256_HEX = re.compile(r"[0-9a-f]{64}")
_COMMIT = re.compile(r"[0-9a-f]{40}")
_NUMERIC_ID = re.compile(r"[1-9][0-9]*")
# The interpreter tag a lock was made for, as a scanner report names it (``ScannerReport.python_version``).
_INTERPRETER_TAG = re.compile(INTERPRETER_TAG_PATTERN)
# The architecture a wheel platform name ends in, by the policy evaluator's word for it.
_WHEEL_ARCHITECTURES = {"aarch64": ("aarch64", "arm64"), "x86_64": ("x86_64", "amd64")}
# One line of a hash lock: the package, its exact version, the digest of the one wheel to install, and that wheel's
# file name.
_LOCK_LINE = re.compile(r"[a-z0-9]+(?:[._-][a-z0-9]+)*==[A-Za-z0-9.+!_-]+ --hash=sha256:[0-9a-f]{64}  # \S+\.whl")
# The archive formats a signed program's release ships its programs in.
ARCHIVE_FORMATS = frozenset({"tar.gz", "zip"})
# How long a release must have been published before it is pinned, to the second: a release that is broken or
# compromised has time to be found first. A signed program's release pinned sooner records the reason
# (``pinned_early_reason``); Checkov's release and the cut-off its packages were resolved before never are.
WAITING_PERIOD = timedelta(days=14)
# A time the pin records: UTC, such as ``2026-11-19T14:59:52Z``, with the fraction of a second PyPI gives, if any.
_PIN_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z")
# The key of the Checkov release in ``PIN.json``, beside ``programs``: the one scanner installed as Python packages.
CHECKOV = "checkov"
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
class CheckovLock:
    """One hash lock of Checkov's packages: the platform it runs on, the wheel platform it was resolved for, the
    Python version as the interpreter tag it was locked for (``cp312``), its file and that file's digest."""

    platform: str
    wheel_platform: str
    python_version: str
    file: str
    sha256: str


@dataclass(frozen=True)
class CheckovRelease:
    """The pinned Checkov release: the wheel, the publisher its PyPI provenance names (the repository checked against
    the signed attestation, the workflow and environment as PyPI states them), the cut-off its packages were resolved
    before, when the pin was written (``pinned_at``), and its hash locks."""

    version: str
    published_at: str
    pinned_at: str
    index_url: str
    resolved_before: str
    wheel_file: str
    wheel_sha256: str
    publisher_repository: str
    publisher_workflow: str
    publisher_environment: str
    locks: tuple[CheckovLock, ...]

    def digests(self, platform: str, python_version: str | None) -> frozenset[str]:
        """The digest of each lock for ``platform`` and ``python_version`` (glibc and musl share a platform word)."""
        return frozenset(
            lock.sha256 for lock in self.locks if lock.platform == platform and lock.python_version == python_version
        )


@dataclass(frozen=True)
class ScannerPin:
    """The pinned release of each scanner the Iltero CLI runs itself: the signed programs by scanner, and Checkov."""

    programs: Mapping[str, SignedProgramRelease]
    checkov: CheckovRelease

    @property
    def tools(self) -> frozenset[str]:
        """Every scanner the pin holds a release of."""
        return frozenset({*self.programs, CHECKOV})

    def _release(self, tool: str) -> SignedProgramRelease | CheckovRelease:
        releases: dict[str, SignedProgramRelease | CheckovRelease] = {**self.programs, CHECKOV: self.checkov}
        release = releases.get(tool)
        if release is None:
            raise KeyError(f"no release of {tool} is pinned")
        return release

    def digests(self, tool: str, platform: str, python_version: str | None) -> frozenset[str]:
        """The SHA-256 digests the pin allows an evaluation of ``tool`` on ``platform`` to name: the program's for a
        signed program, and each lock's for Checkov at ``python_version``."""
        return self._release(tool).digests(platform, python_version)

    def version(self, tool: str) -> str:
        """The pinned release of ``tool``."""
        return self._release(tool).version


def _keys(raw: Any, expected: frozenset[str], where: str) -> dict[str, Any]:
    if not isinstance(raw, dict) or set(raw) != expected:
        raise ValueError(f"PIN.json: {where} holds exactly {sorted(expected)}")
    return raw


def _sha256(value: str, where: str) -> str:
    if not isinstance(value, str) or not _SHA256_HEX.fullmatch(value):
        raise ValueError(f"PIN.json: {where} is not 64 lowercase hex characters")
    return value


def _text(value: Any, where: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"PIN.json: {where} is a string, not empty")
    return value


def _count(value: Any, where: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"PIN.json: {where} is a whole number, not negative")
    return value


def _file(name: str) -> bytes:
    return resources.files("iltero_schemas.scanners.common").joinpath(name).read_bytes()


def _checksums(data: bytes, name: str) -> dict[str, str]:
    signed: dict[str, str] = {}
    for line in data.decode("utf-8").splitlines():
        digest_hex, separator, file = line.partition("  ")
        if not separator or not _SHA256_HEX.fullmatch(digest_hex) or not file or file in signed:
            raise ValueError(f"{name}: each line is a digest, two spaces and a file named once")
        signed[file] = digest_hex
    return signed


def _signature(raw: Any, release_commit: str, read: Callable[[str], bytes], where: str) -> ReleaseSignature:
    raw = _keys(raw, _SIGNATURE_KEYS, where)
    texts = {key: _text(raw[key], f"{where}.{key}") for key in _SIGNATURE_KEYS - {"transparency_log_index"}}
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
    log_index = _count(raw["transparency_log_index"], f"{where}.transparency_log_index")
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


def _time(value: Any, where: str) -> datetime:
    if not isinstance(value, str) or not _PIN_TIME.fullmatch(value):
        raise ValueError(f"PIN.json: {where} is a UTC time, such as 2026-11-19T14:59:52Z")
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _waited(earliest: Any, pinned_at: datetime, reason: str | None, where: str) -> None:
    """Refuse a time ``earliest`` less than ``WAITING_PERIOD`` before ``pinned_at``, unless a reason is recorded."""
    if reason is None and _time(earliest, where) + WAITING_PERIOD > pinned_at:
        raise ValueError(
            f"PIN.json: {where} is less than {WAITING_PERIOD.days} days before pinned_at, and no reason is recorded"
        )


def _signed_program_release(tool: str, raw: Any, read: Callable[[str], bytes]) -> SignedProgramRelease:
    where = f"programs.{tool}"
    raw = _keys(raw, _RELEASE_KEYS, where)
    release_commit = raw["release_commit"]
    if not isinstance(release_commit, str) or not _COMMIT.fullmatch(release_commit):
        raise ValueError(f"PIN.json: {where}.release_commit is a commit id, 40 lowercase hex characters")
    signed = _checksums(read(_text(raw["checksums_file"], f"{where}.checksums_file")), raw["checksums_file"])
    if not isinstance(raw["platforms"], dict) or not raw["platforms"]:
        raise ValueError(f"PIN.json: {where}.platforms names the program of at least one platform")
    platforms = {}
    for platform, entry in raw["platforms"].items():
        at = f"{where}.platforms.{platform}"
        entry = _keys(entry, _PLATFORM_KEYS, at)
        if entry["archive_format"] not in ARCHIVE_FORMATS:
            raise ValueError(f"PIN.json: {at}.archive_format is not one of {sorted(ARCHIVE_FORMATS)}")
        if signed.get(entry["archive"]) != entry["archive_sha256"]:
            raise ValueError(f"PIN.json: {at}.archive_sha256 is not the digest the signed checksums file gives")
        platforms[platform] = SignedProgram(
            platform=platform,
            archive=entry["archive"],
            archive_format=entry["archive_format"],
            archive_sha256=_sha256(entry["archive_sha256"], f"{at}.archive_sha256"),
            archive_size_bytes=_count(entry["archive_size_bytes"], f"{at}.archive_size_bytes"),
            program=_text(entry["program"], f"{at}.program"),
            program_sha256=_sha256(entry["program_sha256"], f"{at}.program_sha256"),
            program_size_bytes=_count(entry["program_size_bytes"], f"{at}.program_size_bytes"),
        )
    reason = raw["pinned_early_reason"]
    if reason is not None:
        reason = _text(reason, f"{where}.pinned_early_reason")
    pinned_at = _time(raw["pinned_at"], f"{where}.pinned_at")
    _waited(raw["published_at"], pinned_at, reason, f"{where}.published_at")
    return SignedProgramRelease(
        version=_text(raw["version"], f"{where}.version"),
        release_tag=_text(raw["release_tag"], f"{where}.release_tag"),
        release_commit=release_commit,
        published_at=raw["published_at"],
        pinned_at=raw["pinned_at"],
        pinned_early_reason=reason,
        download_url=_text(raw["download_url"], f"{where}.download_url"),
        checksums_file=raw["checksums_file"],
        signature=_signature(raw["signature"], release_commit, read, f"{where}.signature"),
        platforms=MappingProxyType(platforms),
    )


def _lock(entry: dict[str, Any], version: str, read: Callable[[str], bytes]) -> CheckovLock:
    where = f"checkov.locks {entry['file']}"
    platform, wheel_platform, python_version = entry["platform"], entry["wheel_platform"], entry["python_version"]
    if entry["file"] != f"locks/checkov-{version}-{wheel_platform}-{python_version}.txt":
        raise ValueError(f"PIN.json: {where}: the file is named for its release, wheel platform and Python version")
    if not _INTERPRETER_TAG.fullmatch(python_version):
        raise ValueError(f"PIN.json: {where}: python_version is an interpreter tag, such as cp312")
    architecture = platform.rpartition("-")[2]
    if architecture not in _WHEEL_ARCHITECTURES or not wheel_platform.endswith(_WHEEL_ARCHITECTURES[architecture]):
        raise ValueError(f"PIN.json: {where}: the wheel platform is not one of its platform's architecture")
    data = read(entry["file"])
    if hashlib.sha256(data).hexdigest() != _sha256(entry["sha256"], f"{where} sha256"):
        raise ValueError(f"PIN.json: {where}: the file's digest is not the one the pin gives")
    lines = data.decode("utf-8").splitlines()
    if not lines or any(not _LOCK_LINE.fullmatch(line) for line in lines) or lines != sorted(lines):
        raise ValueError(f"PIN.json: {where}: a lock names one wheel per package, a line each, sorted")
    return CheckovLock(
        platform=platform,
        wheel_platform=wheel_platform,
        python_version=python_version,
        file=entry["file"],
        sha256=entry["sha256"],
    )


def _checkov(raw: dict[str, Any], read: Callable[[str], bytes]) -> CheckovRelease:
    locks = tuple(_lock(entry, raw["version"], read) for entry in raw["locks"])
    targets = [(lock.platform, lock.wheel_platform, lock.python_version) for lock in locks]
    if len(set(targets)) != len(targets):
        raise ValueError("PIN.json: checkov.locks names each platform, wheel platform and Python version once")
    wheel = raw["wheel"]
    pinned_at = _time(raw["pinned_at"], "checkov.pinned_at")
    _waited(raw["published_at"], pinned_at, None, "checkov.published_at")
    _waited(raw["resolved_before"], pinned_at, None, "checkov.resolved_before")
    return CheckovRelease(
        version=raw["version"],
        published_at=raw["published_at"],
        pinned_at=raw["pinned_at"],
        index_url=raw["index_url"],
        resolved_before=raw["resolved_before"],
        wheel_file=wheel["file"],
        wheel_sha256=_sha256(wheel["sha256"], "checkov.wheel.sha256"),
        publisher_repository=wheel["publisher"]["repository"],
        publisher_workflow=wheel["publisher"]["workflow"],
        publisher_environment=wheel["publisher"]["environment"],
        locks=locks,
    )


def parse_scanner_pin(raw: Any, read: Callable[[str], bytes]) -> ScannerPin:
    """The pin ``raw`` holds, as ``PIN.json`` does, reading the files it names with ``read``; ``ValueError`` when it is
    not one.

    The pin may hold a release of any scanner some change type may name (``models.common.scanners.SCANNER_TOOLS``)
    and of no other; which scanners it must hold is the scanner pin's coverage (``models.common.pinned_scanner``).
    """
    raw = _keys(raw, frozenset({"programs", CHECKOV}), "the pin")
    if not isinstance(raw["programs"], dict) or CHECKOV in raw["programs"]:
        raise ValueError("PIN.json: programs holds the signed programs by scanner; Checkov is pinned beside it")
    unknown = set(raw["programs"]) - set(SCANNER_TOOLS)
    if unknown:
        raise ValueError(
            f"PIN.json pins only scanners some change type may name, {list(SCANNER_TOOLS)}, not {sorted(unknown)}"
        )
    programs = {tool: _signed_program_release(tool, entry, read) for tool, entry in sorted(raw["programs"].items())}
    return ScannerPin(programs=MappingProxyType(programs), checkov=_checkov(raw[CHECKOV], read))


SCANNER_PIN: ScannerPin = parse_scanner_pin(strict_json(_file("PIN.json"), "PIN.json"), _file)
