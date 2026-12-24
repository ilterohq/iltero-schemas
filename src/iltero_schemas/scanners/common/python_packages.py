"""The pinned release of a scanner installed as Python packages, such as Checkov: the wheel, the publisher its PyPI
provenance names, and a hash lock for each platform, wheel platform and Python version.

A hash lock is a requirements file that names one wheel and its digest for every package, the scanner's own wheel
among them: a lock that does not name ``<tool>==<version>`` with the release wheel's SHA-256 digest is refused. A
consumer verifies what it downloads against these digests and refuses on a mismatch. The digest an evaluation names is
the lock file's. Like every part of the pin, the locks are written by ``scripts/refresh_scanner_pin.py``.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from iltero_schemas import pin_values
from iltero_schemas.models.common.scanners import INTERPRETER_TAG_PATTERN

__all__ = ["PythonPackageLock", "PythonPackageRelease", "parse_python_package_release"]

# The interpreter tag a lock was made for, as a scanner report names it (``ScannerReport.python_version``).
_INTERPRETER_TAG = re.compile(INTERPRETER_TAG_PATTERN)
# The architecture a wheel platform name ends in, by the policy evaluator's word for it.
_WHEEL_ARCHITECTURES = {"aarch64": ("aarch64", "arm64"), "x86_64": ("x86_64", "amd64")}
# One line of a hash lock: the package, its exact version, the digest of the one wheel to install, and that wheel's
# file name.
_LOCK_LINE = re.compile(r"[a-z0-9]+(?:[._-][a-z0-9]+)*==[A-Za-z0-9.+!_-]+ --hash=sha256:[0-9a-f]{64}  # \S+\.whl")
_RELEASE_KEYS = frozenset({"version", "published_at", "pinned_at", "index_url", "resolved_before", "wheel", "locks"})
_WHEEL_KEYS = frozenset({"file", "sha256", "publisher"})
_PUBLISHER_KEYS = frozenset({"repository", "workflow", "environment"})
_LOCK_KEYS = frozenset({"platform", "wheel_platform", "python_version", "file", "sha256"})


@dataclass(frozen=True)
class PythonPackageLock:
    """One hash lock of a scanner's packages: the platform it runs on, the wheel platform it was resolved for, the
    Python version as the interpreter tag it was locked for (``cp312``), its file and that file's digest."""

    platform: str
    wheel_platform: str
    python_version: str
    file: str
    sha256: str


@dataclass(frozen=True)
class PythonPackageRelease:
    """The pinned release of a scanner installed as Python packages: the wheel, the publisher its PyPI provenance names
    (the repository checked against the signed attestation, the workflow and environment as PyPI states them), the
    cut-off its packages were resolved before, when the pin was written (``pinned_at``), and its hash locks. The release
    and the cut-off always keep ``WAITING_PERIOD``."""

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
    locks: tuple[PythonPackageLock, ...]

    def digests(self, platform: str, python_version: str | None) -> frozenset[str]:
        """The digest of each lock for ``platform`` and ``python_version`` (glibc and musl share a platform word)."""
        return frozenset(
            lock.sha256 for lock in self.locks if lock.platform == platform and lock.python_version == python_version
        )


def _lock(tool: str, release: dict[str, Any], entry: Any, read: Callable[[str], bytes]) -> PythonPackageLock:
    where = f"python_packages.{tool}.locks"
    entry = pin_values.require_exact_keys(entry, _LOCK_KEYS, where)
    where = f"{where} {entry['file']}"
    version, wheel = release["version"], release["wheel"]
    platform, wheel_platform, python_version = entry["platform"], entry["wheel_platform"], entry["python_version"]
    if entry["file"] != f"locks/{tool}-{version}-{wheel_platform}-{python_version}.txt":
        raise ValueError(f"PIN.json: {where}: the file is named for its release, wheel platform and Python version")
    if not _INTERPRETER_TAG.fullmatch(python_version):
        raise ValueError(f"PIN.json: {where}: python_version is an interpreter tag, such as cp312")
    architecture = platform.rpartition("-")[2]
    if architecture not in _WHEEL_ARCHITECTURES or not wheel_platform.endswith(_WHEEL_ARCHITECTURES[architecture]):
        raise ValueError(f"PIN.json: {where}: the wheel platform is not one of its platform's architecture")
    data = read(entry["file"])
    if hashlib.sha256(data).hexdigest() != pin_values.require_sha256(entry["sha256"], f"{where} sha256"):
        raise ValueError(f"PIN.json: {where}: the file's digest is not the one the pin gives")
    lines = data.decode("utf-8").splitlines()
    if not lines or any(not _LOCK_LINE.fullmatch(line) for line in lines) or lines != sorted(lines):
        raise ValueError(f"PIN.json: {where}: a lock names one wheel per package, a line each, sorted")
    own_line = f"{tool}=={version} --hash=sha256:{wheel['sha256']}  # {wheel['file']}"
    if own_line not in lines:
        raise ValueError(f"PIN.json: {where}: a lock names {tool}=={version} with the release wheel's digest")
    return PythonPackageLock(
        platform=platform,
        wheel_platform=wheel_platform,
        python_version=python_version,
        file=entry["file"],
        sha256=entry["sha256"],
    )


def parse_python_package_release(tool: str, raw: Any, read: Callable[[str], bytes]) -> PythonPackageRelease:
    """The release of ``tool`` that ``raw`` holds, reading its lock files with ``read``; ``ValueError`` when it is not
    one."""
    where = f"python_packages.{tool}"
    raw = pin_values.require_exact_keys(raw, _RELEASE_KEYS, where)
    wheel = pin_values.require_exact_keys(raw["wheel"], _WHEEL_KEYS, f"{where}.wheel")
    pin_values.require_sha256(wheel["sha256"], f"{where}.wheel.sha256")
    publisher = pin_values.require_exact_keys(wheel["publisher"], _PUBLISHER_KEYS, f"{where}.wheel.publisher")
    if not isinstance(raw["locks"], list):
        raise ValueError(f"PIN.json: {where}.locks is a list")
    locks = tuple(_lock(tool, raw, entry, read) for entry in raw["locks"])
    targets = [(lock.platform, lock.wheel_platform, lock.python_version) for lock in locks]
    if not locks or len(set(targets)) != len(targets):
        raise ValueError(f"PIN.json: {where}.locks names each platform, wheel platform and Python version once")
    pinned_at = pin_values.pin_time(raw["pinned_at"], f"{where}.pinned_at")
    pin_values.check_waiting_period(raw["published_at"], pinned_at, None, f"{where}.published_at")
    pin_values.check_waiting_period(raw["resolved_before"], pinned_at, None, f"{where}.resolved_before")
    return PythonPackageRelease(
        version=pin_values.require_text(raw["version"], f"{where}.version"),
        published_at=raw["published_at"],
        pinned_at=raw["pinned_at"],
        index_url=pin_values.require_text(raw["index_url"], f"{where}.index_url"),
        resolved_before=raw["resolved_before"],
        wheel_file=pin_values.require_text(wheel["file"], f"{where}.wheel.file"),
        wheel_sha256=wheel["sha256"],
        publisher_repository=pin_values.require_text(publisher["repository"], f"{where}.wheel.publisher.repository"),
        publisher_workflow=pin_values.require_text(publisher["workflow"], f"{where}.wheel.publisher.workflow"),
        publisher_environment=pin_values.require_text(publisher["environment"], f"{where}.wheel.publisher.environment"),
        locks=locks,
    )
