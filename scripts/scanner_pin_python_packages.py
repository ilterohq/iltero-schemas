"""The part of the scanner pin's refresh that pins a scanner installed as Python packages: the publisher its PyPI
provenance names, the targets its packages are locked for, and one hash lock for each target. ``refresh_scanner_pin.py``
uses it; it reaches the network, so it never runs in tests or at evaluation time."""

from __future__ import annotations

import functools
import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from scanner_pin_signatures import waiting_period_problem
from scanner_pin_web import PYPI_INDEX, fetch, minimal_environment, pin_time, run, sha256
from scanner_pin_wheels import LockTarget, lock_lines, wheel_lines

from iltero_schemas.scanners.common.pin_values import WAITING_PERIOD

# Each lock of Checkov: the platform in the policy evaluator's words, the wheel platform it was resolved for, the
# interpreter. Linux on glibc uses the oldest floor each interpreter resolves on.
CHECKOV_TARGETS: tuple[LockTarget, ...] = tuple(
    [LockTarget("darwin-aarch64", "macosx_11_0_arm64", py) for py in ("cp311", "cp312", "cp313", "cp314")]
    + [LockTarget("darwin-x86_64", "macosx_10_15_x86_64", py) for py in ("cp311", "cp312", "cp313", "cp314")]
    + [
        LockTarget(f"linux-{arch}", f"manylinux_2_{floor}_{arch}", py)
        for arch in ("aarch64", "x86_64")
        for py, floor in (("cp311", 17), ("cp312", 17), ("cp313", 17), ("cp314", 28))
    ]
    + [
        LockTarget(f"linux-{arch}", f"musllinux_1_2_{arch}", py)
        for arch in ("aarch64", "x86_64")
        for py in ("cp311", "cp312", "cp313", "cp314")
    ]
    + [LockTarget("windows-x86_64", "win_amd64", py) for py in ("cp311", "cp312", "cp313", "cp314")]
)


@dataclass(frozen=True)
class PythonPackageSource:
    """A scanner installed as Python packages: the publisher its PyPI provenance must name (its GitHub repository,
    release workflow and environment) and the targets its packages are locked for."""

    publisher: dict[str, str]
    targets: tuple[LockTarget, ...]


PYTHON_PACKAGES: dict[str, PythonPackageSource] = {
    "checkov": PythonPackageSource(
        {"kind": "GitHub", "repository": "bridgecrewio/checkov", "workflow": "build.yml", "environment": "release"},
        CHECKOV_TARGETS,
    ),
}


def named_publisher(tool: str, version: str, filename: str, expected: dict[str, str]) -> dict[str, str]:
    """The publisher the wheel's PyPI provenance names, refused unless it is ``expected``. The repository is checked
    again against the signed attestation (``pypi-attestations verify``); the workflow and environment are PyPI's
    statement."""
    provenance = fetch(
        f"https://pypi.org/integrity/{tool}/{version}/{filename}/provenance", "application/vnd.pypi.integrity.v1+json"
    )
    bundles = json.loads(provenance)["attestation_bundles"]
    publishers = [bundle["publisher"] for bundle in bundles]
    if publishers != [expected]:
        raise SystemExit(f"the {tool} wheel's provenance names {publishers}, not {expected}")
    return {key: expected[key] for key in ("repository", "workflow", "environment")}


def publisher(tool: str, version: str, filename: str) -> dict[str, str]:
    """The publisher of ``tool``'s wheel, refused unless it is the one pinned for ``tool``."""
    return named_publisher(tool, version, filename, PYTHON_PACKAGES[tool].publisher)


@dataclass(frozen=True)
class PythonPackageRequest:
    """One scanner installed as Python packages to pin: its release, the cut-off its packages are resolved before, and
    when the pin is written."""

    tool: str
    version: str
    resolved_before: datetime
    pinned_at: datetime


def _resolve(tool: str, request: PythonPackageRequest, target: LockTarget, work: Path, uv: str) -> list[str]:
    """The lines of the lock of ``tool`` for ``target``."""
    resolved = work / f"{target.file_stem(tool, request.version)}.uv.txt"
    run(
        uv, "pip", "compile", "--no-config", "--no-cache", "--index-url", PYPI_INDEX,
        "--python-platform", target.uv_platform(), "--python-version", target.python_dotted(),
        "--only-binary", ":all:", "--exclude-newer", request.resolved_before.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "--generate-hashes", "--no-header", "--no-annotate", "-q", str(work / "requested.txt"), "-o", str(resolved),
        env=minimal_environment(str(work)),
    )  # fmt: skip
    return wheel_lines(lock_lines(resolved.read_text(encoding="utf-8")), target, request.resolved_before, project_files)


def python_package(request: PythonPackageRequest, out: Path, work: Path, tools: dict[str, str]) -> dict[str, object]:
    """The pin entry of one scanner installed as Python packages: its wheel and publisher checked, and a hash lock for
    each target it installs on. Refused when its release or the cut-off is younger than the waiting period."""
    tool, version, resolved_before = request.tool, request.version, request.resolved_before
    source = PYTHON_PACKAGES[tool]
    newest_allowed = request.pinned_at - WAITING_PERIOD
    if resolved_before > newest_allowed:
        raise SystemExit("the cut-off of the Python packages is within the waiting period")
    project = json.loads(fetch(f"https://pypi.org/pypi/{tool}/{version}/json"))
    wheels = [f for f in project["urls"] if f["filename"].endswith("-py3-none-any.whl")]
    if len(wheels) != 1:
        raise SystemExit(f"{tool} {version} has no single pure-Python wheel")
    wheel = wheels[0]
    problem = waiting_period_problem(
        datetime.fromisoformat(wheel["upload_time_iso_8601"].replace("Z", "+00:00")), request.pinned_at, None
    )
    if problem is not None:
        raise SystemExit(f"{tool} {version}: {problem}")
    data = fetch(wheel["url"])
    if sha256(data) != wheel["digests"]["sha256"]:
        raise SystemExit(f"the {tool} wheel's digest is not the one PyPI lists")
    (work / wheel["filename"]).write_bytes(data)
    named = publisher(tool, version, wheel["filename"])
    run(
        tools["pypi-attestations"], "verify", "pypi", "--repository", f"https://github.com/{named['repository']}",
        str(work / wheel["filename"]), env=minimal_environment(str(work)),
    )  # fmt: skip
    (work / "requested.txt").write_text(f"{tool}=={version}\n", encoding="utf-8")
    locks = []
    (out / "locks").mkdir(exist_ok=True)
    for target in source.targets:
        lines = _resolve(tool, request, target, work, tools["uv"])
        text = "".join(f"{line}\n" for line in lines)
        name = f"{target.file_stem(tool, version)}.txt"
        (out / "locks" / name).write_text(text, encoding="utf-8")
        locks.append(
            {
                "platform": target.platform,
                "wheel_platform": target.wheel_platform,
                "python_version": target.python_version,
                "file": f"locks/{name}",
                "sha256": sha256(text.encode("utf-8")),
            }
        )
    return {
        "version": version,
        "published_at": wheel["upload_time_iso_8601"],
        "pinned_at": pin_time(request.pinned_at),
        "index_url": PYPI_INDEX,
        "resolved_before": resolved_before.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "wheel": {
            "file": wheel["filename"],
            "sha256": wheel["digests"]["sha256"],
            "publisher": named,
        },
        "locks": locks,
    }


@functools.cache
def project_files(name: str, version: str) -> list[dict[str, object]]:
    files: list[dict[str, object]] = json.loads(fetch(f"https://pypi.org/pypi/{name}/{version}/json"))["urls"]
    return files
