"""Write the scanner pin from the upstream releases, checking each one, or check that it is up to date.

The scanner pin (``src/iltero_schemas/scanners/common/PIN.json``) names the scanner releases the Iltero CLI runs itself,
and what each one is: for a signed program, such as Trivy or Grype, each platform's release archive and the program
inside it; for a scanner installed as Python packages (Checkov), a hash lock of its packages for each platform and
Python version. A maintainer runs this script when the pin changes; it reaches the network, so it never runs in
tests or at evaluation time.

For each signed program it downloads the release's checksums file and its Sigstore bundle, reads the signer bindings
the bundle's certificate states and refuses any that differ from the ones ``scanner_pin_signatures.SIGNED_PROGRAMS``
gives (the workflow identity, issuer, repository and owner ids, ref, trigger, runner, token subject, and the commit the
release tag names), verifies the signature with cosign against the same identity, repository, ref, trigger and
commit, downloads each platform's archive, refuses one whose digest differs from the signed checksums, and hashes the
one program inside. For each Python package scanner it verifies the wheel's PyPI provenance against the pinned
publisher, resolves the packages for each target with a pinned uv, wheels only and nothing published after the cut-off,
and keeps one wheel per package.
A release, or a cut-off, younger than the 14-day waiting period is refused; a signed program's release younger than
that is pinned only with ``--pinned-early-reason TOOL=REASON``, and the pin records the reason. The pin records when it
was written (``pinned_at``); ``check`` measures the waiting period against that time again.

Usage:
  python scripts/refresh_scanner_pin.py write --program TOOL=VERSION [--program TOOL=VERSION ...]
      --python-package TOOL=VERSION@RESOLVED_BEFORE [--python-package ...] [--pinned-early-reason TOOL=REASON ...]
      [--pinned-at TOOL=TIME ...]
  python scripts/refresh_scanner_pin.py check
(``write`` replaces the pin and gives every entry the time it is written at, unless ``--pinned-at`` gives a release left
unchanged the time it was pinned at; ``check`` works it out again from the values the pin records and compares the
bytes.
Run it without ``-I``: it imports ``scanner_pin_wheels.py`` and ``scanner_pin_signatures.py`` from its own folder.)
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sys
import tempfile
from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from scanner_pin_python_packages import PYTHON_PACKAGES, PythonPackageRequest, python_package
from scanner_pin_signatures import (
    SIGNED_PROGRAMS,
    SignedProgramSource,
    binding_differences,
    certificate_bindings,
    waiting_period_problem,
)
from scanner_pin_web import fetch, minimal_environment, pin_time, run, sha256
from scanner_pin_wheels import checksums_of, extract_program

PIN_DIR = Path(__file__).resolve().parents[1] / "src" / "iltero_schemas" / "scanners" / "common"
# The tools the refresh uses, each at the exact version reviewed with it; another version is refused.
UV_VERSION = "0.13.7"
COSIGN_VERSION = "3.1.4"
PYPI_ATTESTATIONS_VERSION = "0.0.31"


def tag_commit(repository: str, tag: str, git: str, home: str) -> str:
    """The commit a tag of ``repository`` names: an annotated tag's target, or a lightweight tag's own commit."""
    lines = run(
        git, "ls-remote", f"https://github.com/{repository}", f"refs/tags/{tag}", f"refs/tags/{tag}^{{}}",
        env=minimal_environment(home),
    )  # fmt: skip
    refs: dict[str, str] = {}
    for line in lines.splitlines():
        commit_id, ref = line.split("\t")
        refs[ref] = commit_id
    commit = refs.get(f"refs/tags/{tag}^{{}}") or refs.get(f"refs/tags/{tag}")
    if not commit or len(commit) != 40:
        raise SystemExit(f"no commit for the tag {tag}")
    return commit


@dataclass(frozen=True)
class SignedProgramRequest:
    """One signed program to pin: its release, when the pin is written, and the reason it is pinned before its waiting
    period ended, if it is."""

    tool: str
    version: str
    pinned_at: datetime
    pinned_early_reason: str | None


def _signed_program(request: SignedProgramRequest, out: Path, tools: dict[str, str], home: str) -> dict[str, object]:
    """The pin entry of one signed program's release, refused when it is younger than the waiting period at the
    request's ``pinned_at`` and the request gives no reason."""
    source: SignedProgramSource = SIGNED_PROGRAMS[request.tool]
    version, tag = request.version, f"v{request.version}"
    release = json.loads(fetch(f"https://api.github.com/repos/{source.repository}/releases/tags/{tag}"))
    published = datetime.fromisoformat(release["published_at"].replace("Z", "+00:00"))
    problem = waiting_period_problem(published, request.pinned_at, request.pinned_early_reason)
    if problem is not None:
        raise SystemExit(f"{request.tool} {version}: {problem}")
    download = f"https://github.com/{source.repository}/releases/download/{tag}"
    checksums_file = source.checksums_file.format(version=version)
    bundle_file = f"{checksums_file}.sigstore.json"
    checksums, bundle = fetch(f"{download}/{checksums_file}"), fetch(f"{download}/{bundle_file}")
    (out / checksums_file).write_bytes(checksums)
    (out / bundle_file).write_bytes(bundle)
    commit = tag_commit(source.repository, tag, tools["git"], home)
    expected = source.bindings(tag, commit)
    stated = certificate_bindings(bundle)
    differences = binding_differences(stated, expected)
    if differences:
        raise SystemExit(f"{request.tool} {version}: " + "; ".join(differences))
    run(
        tools["cosign"], "verify-blob", "--bundle", str(out / bundle_file),
        "--certificate-identity", expected["certificate_identity"],
        "--certificate-oidc-issuer", expected["certificate_oidc_issuer"],
        "--certificate-github-workflow-repository", source.repository,
        "--certificate-github-workflow-ref", expected["source_repository_ref"],
        "--certificate-github-workflow-trigger", expected["workflow_trigger"],
        "--certificate-github-workflow-sha", commit,
        str(out / checksums_file), env=minimal_environment(home),
    )  # fmt: skip
    signed = checksums_of(checksums.decode("utf-8"))
    platforms: dict[str, object] = {}
    for asset in source.assets:
        name = asset.archive.format(version=version)
        archive = fetch(f"{download}/{name}")
        if sha256(archive) != signed.get(name):
            raise SystemExit(f"{name}: its digest is not the one the signed checksums give")
        program = extract_program(archive, asset.archive_format, asset.program)
        platforms[asset.platform] = {
            "archive": name,
            "archive_format": asset.archive_format,
            "archive_sha256": sha256(archive),
            "archive_size_bytes": len(archive),
            "program": asset.program,
            "program_sha256": sha256(program),
            "program_size_bytes": len(program),
        }
    return {
        "version": version,
        "release_tag": tag,
        "release_commit": commit,
        "published_at": release["published_at"],
        "pinned_at": pin_time(request.pinned_at),
        "pinned_early_reason": request.pinned_early_reason,
        "download_url": download,
        "checksums_file": checksums_file,
        "signature": {
            "bundle_file": bundle_file,
            **expected,
            "transparency_log_index": stated["transparency_log_index"],
        },
        "platforms": platforms,
    }


# How each tool prints its version, as a pattern whose group is the version.
_VERSION_OUTPUT = {
    "cosign": re.compile(r"^GitVersion:\s+v(\S+)$", re.MULTILINE),
    "pypi-attestations": re.compile(r"^pypi-attestations (\S+)$", re.MULTILINE),
    "uv": re.compile(r"^uv (\S+)", re.MULTILINE),
}


def _tool(name: str, version: str, *version_args: str) -> str:
    """The path of a tool the refresh uses, refused unless it is on PATH at exactly the version reviewed with it."""
    path = shutil.which(name)
    found = None if path is None else _VERSION_OUTPUT[name].search(run(path, *version_args))
    if path is None or found is None or found.group(1) != version:
        raise SystemExit(f"{name} {version} is needed on PATH")
    return path


def _build(
    programs: list[SignedProgramRequest],
    python_packages: list[PythonPackageRequest],
    out: Path,
) -> None:
    """Write the pin into ``out``; every release must be older than the waiting period at its ``pinned_at`` unless its
    request gives the reason it is not."""
    git = shutil.which("git")
    if git is None:
        raise SystemExit("git is needed on PATH")
    tools = {
        "cosign": _tool("cosign", COSIGN_VERSION, "version"),
        "pypi-attestations": _tool("pypi-attestations", PYPI_ATTESTATIONS_VERSION, "--version"),
        "uv": _tool("uv", UV_VERSION, "--version"),
        "git": git,
    }
    with tempfile.TemporaryDirectory() as scratch:
        pin = {
            "programs": {
                request.tool: _signed_program(request, out, tools, scratch)
                for request in sorted(programs, key=lambda request: request.tool)
            },
            "python_packages": {
                request.tool: python_package(request, out, Path(scratch), tools)
                for request in sorted(python_packages, key=lambda request: request.tool)
            },
        }
    (out / "PIN.json").write_text(json.dumps(pin, indent=2) + "\n", encoding="utf-8")


def _by_tool(values: list[str], option: str) -> dict[str, str]:
    """The ``TOOL=VALUE`` pairs an option gives, each tool once."""
    pairs = dict(value.split("=", 1) for value in values if "=" in value)
    if len(pairs) != len(values):
        raise SystemExit(f"each {option} is TOOL=VALUE, each tool once")
    return pairs


def early_reasons(given: list[str], named: list[str]) -> dict[str, str]:
    """The reasons ``--pinned-early-reason TOOL=REASON`` gives, each for a scanner among those ``named``
    (``TOOL=...``)."""
    reasons = _by_tool(given, "--pinned-early-reason")
    if not set(reasons) <= {value.split("=", 1)[0] for value in named}:
        raise SystemExit("each --pinned-early-reason is for a program named")
    return reasons


def pinned_times(given: list[str], now: datetime) -> Mapping[str, datetime]:
    """When each scanner is pinned: ``--pinned-at TOOL=TIME`` for a release left unchanged, so it keeps the time it was
    pinned at, and ``now`` for any other. A time names its time zone."""
    return defaultdict(
        lambda: now, {tool: _time_with_zone(value) for tool, value in _by_tool(given, "--pinned-at").items()}
    )


def program_requests(
    programs: list[str], reasons: dict[str, str], pinned_at: Mapping[str, datetime]
) -> list[SignedProgramRequest]:
    """The signed programs ``--program TOOL=VERSION`` names, each once and each one the refresh knows, with the
    reasons ``--pinned-early-reason TOOL=REASON`` gave for them."""
    versions = _by_tool(programs, "--program")
    if not set(versions) <= set(SIGNED_PROGRAMS):
        raise SystemExit(f"each --program is one of {sorted(SIGNED_PROGRAMS)}")
    return [SignedProgramRequest(tool, versions[tool], pinned_at[tool], reasons.get(tool)) for tool in sorted(versions)]


def python_package_requests(packages: list[str], pinned_at: Mapping[str, datetime]) -> list[PythonPackageRequest]:
    """The scanners installed as Python packages that ``--python-package TOOL=VERSION@RESOLVED_BEFORE`` names, each
    once and each one the refresh knows."""
    named = _by_tool(packages, "--python-package")
    if not set(named) <= set(PYTHON_PACKAGES):
        raise SystemExit(f"each --python-package is one of {sorted(PYTHON_PACKAGES)}")
    requests = []
    for tool in sorted(named):
        version, separator, cut_off = named[tool].partition("@")
        if not separator:
            raise SystemExit("each --python-package is TOOL=VERSION@RESOLVED_BEFORE")
        requests.append(PythonPackageRequest(tool, version, _time_with_zone(cut_off), pinned_at[tool]))
    return requests


def _tree(folder: Path) -> dict[str, bytes]:
    return {str(p.relative_to(folder)): p.read_bytes() for p in sorted(folder.rglob("*")) if p.is_file()}


def _pinned_files() -> dict[str, bytes]:
    return {k: v for k, v in _tree(PIN_DIR).items() if not k.endswith(".py") and "__pycache__" not in k}


def _time_with_zone(text: str) -> datetime:
    """A time given on the command line, refused unless it names its time zone."""
    moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
    if moment.tzinfo is None:
        raise argparse.ArgumentTypeError("the time must name its time zone, such as 2026-11-05T00:00:00Z")
    return moment.astimezone(UTC)


def _requests_of_the_pin() -> tuple[list[SignedProgramRequest], list[PythonPackageRequest]]:
    """The requests that give the pin as it was written: each release at its own ``pinned_at``, its waiting period
    measured against that time again."""
    pin = json.loads((PIN_DIR / "PIN.json").read_text(encoding="utf-8"))
    programs = [
        SignedProgramRequest(tool, entry["version"], _time_with_zone(entry["pinned_at"]), entry["pinned_early_reason"])
        for tool, entry in pin["programs"].items()
    ]
    packages = [
        PythonPackageRequest(
            tool, entry["version"], _time_with_zone(entry["resolved_before"]), _time_with_zone(entry["pinned_at"])
        )
        for tool, entry in pin["python_packages"].items()
    ]
    return programs, packages


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    write = commands.add_parser("write")
    write.add_argument("--program", action="append", required=True)
    write.add_argument("--python-package", action="append", required=True)
    write.add_argument("--pinned-early-reason", action="append", default=[])
    write.add_argument("--pinned-at", action="append", default=[])
    commands.add_parser("check")
    args = parser.parse_args(argv[1:])
    if args.command == "check":
        programs, packages = _requests_of_the_pin()
    else:
        pinned_at = pinned_times(args.pinned_at, datetime.now(UTC).replace(microsecond=0))
        reasons = early_reasons(args.pinned_early_reason, args.program)
        programs = program_requests(args.program, reasons, pinned_at)
        packages = python_package_requests(args.python_package, pinned_at)
    with tempfile.TemporaryDirectory() as built:
        _build(programs, packages, Path(built))
        fresh = _tree(Path(built))
        if args.command == "check":
            if fresh != _pinned_files():
                print("the scanner pin is not the one its releases give", file=sys.stderr)
                return 1
            print("the scanner pin is up to date")
            return 0
        for name in _pinned_files():
            (PIN_DIR / name).unlink()
        for name, data in fresh.items():
            (PIN_DIR / name).parent.mkdir(parents=True, exist_ok=True)
            (PIN_DIR / name).write_bytes(data)
    requests: list[SignedProgramRequest | PythonPackageRequest] = [*programs, *packages]
    written = ", ".join(f"{p.tool} {p.version}" for p in requests)
    print(f"wrote the scanner pin: {written}")
    return 0


if __name__ == "__main__":
    os.umask(0o022)
    sys.exit(main(sys.argv))
