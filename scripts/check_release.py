"""Refuse a release, or a change, that breaks the release rules.

For a release tag:

- the tag is on the main branch, is ``v`` and the version in ``pyproject.toml``
  at that commit, and ``CHANGELOG.md`` has a dated section for that version;
- the version is higher than every earlier release, and the newest earlier
  release is in the tag's history;
- no value of a closed list that an earlier release shipped is gone from ``tests/common/shipped_vocabularies.json``.
  One list holds the digest of each table of resource categories a reader accepts, so a release that replaces the
  table keeps the one it replaces;
- neither the scanner pin nor the Open Policy Agent (OPA) pin holds a release pinned before its waiting period (a
  ``pinned_early_reason``): once the period has passed, the pin is written again with no reason, or names an older
  release.

With ``--change BASE``, a change is checked before it merges: the version in ``pyproject.toml`` is never lower than on
``BASE``, and the shipped vocabularies keep every value of the newest release's.

Usage: python scripts/check_release.py TAG MAIN_REF
       python scripts/check_release.py --change BASE
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

from iltero_schemas.models.common.strict_json import strict_json

ROOT = Path(__file__).resolve().parent.parent
PIN_FILE = "src/iltero_schemas/scanners/common/PIN.json"
OPA_PIN_FILE = "src/iltero_schemas/opa/PIN.json"
VOCABULARIES_FILE = "tests/common/shipped_vocabularies.json"
_TAG = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")


class ReleaseError(Exception):
    """A rule this script cannot even check, such as a tag that is not a version; the release is refused."""


def version_of(tag: str) -> tuple[int, int, int]:
    match = _TAG.fullmatch(tag)
    if match is None:
        raise ReleaseError(f"{tag} is not a version tag such as v1.2.3")
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def version_problems(tag: str, pyproject: str, changelog: str) -> list[str]:
    """Whether ``tag`` names the version the package declares, with a dated changelog section."""
    version = tomllib.loads(pyproject)["project"]["version"]
    problems = []
    if tag != f"v{version}":
        problems.append(f"tag {tag} is not v{version}, the version in pyproject.toml")
    if not re.search(rf"^## \[{re.escape(version)}\] - [0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}}$", changelog, re.MULTILINE):
        problems.append(f"CHANGELOG.md has no dated section '## [{version}] - YYYY-MM-DD'")
    return problems


def vocabulary_problems(previous: bytes, new: bytes) -> list[str]:
    """A sentence for each value of a closed list in ``previous``, the shipped vocabularies of the newest earlier
    release, that ``new`` no longer holds. A list or value added is accepted."""
    try:
        old_lists = json.loads(previous)["vocabularies"]
        new_lists = json.loads(new)["vocabularies"]
        if not isinstance(old_lists, dict) or not isinstance(new_lists, dict):
            raise TypeError("a list of vocabularies is an object")
        for lists in (old_lists, new_lists):
            for values in lists.values():
                if not isinstance(values, list) or not all(isinstance(v, (str, int)) for v in values):
                    raise TypeError("a vocabulary is a list of strings or numbers")
    except (ValueError, KeyError, TypeError, AttributeError):
        raise ReleaseError(f"{VOCABULARIES_FILE} is not a document with a vocabularies list") from None
    return [
        f"a released value was removed from the shipped vocabularies: {key}: {value}"
        for key, values in old_lists.items()
        for value in values
        if value not in new_lists.get(key, [])
    ]


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[bytes]:
    git = shutil.which("git")
    if git is None:
        raise ReleaseError("git is not installed")
    return subprocess.run([git, "-C", str(repo), *args], capture_output=True, check=False)


def _show(repo: Path, ref: str, path: str) -> bytes:
    shown = _git(repo, "show", f"{ref}:{path}")
    if shown.returncode != 0:
        raise ReleaseError(f"{path} is missing at {ref}")
    return shown.stdout


def _ancestor(repo: Path, older: str, newer: str) -> bool:
    return _git(repo, "merge-base", "--is-ancestor", older, newer).returncode == 0


def newest_release(repo: Path, *, before: str | None, on: str) -> str | None:
    """The highest ``vX.Y.Z`` tag in the history of ``on``, other than ``before``, or ``None`` when there is none.

    A tag that never reached ``on`` was never released, so it is not a release to compare with.
    """
    listed = _git(repo, "tag", "--list", "v*").stdout.decode("utf-8").split()
    released = [tag for tag in listed if _TAG.fullmatch(tag) and tag != before and _ancestor(repo, tag, on)]
    return max(released, key=version_of, default=None)


def early_pin_problems(pin: bytes, opa_pin: bytes) -> list[str]:
    """A sentence for each release of the scanner pin document ``pin`` and of the OPA pin document ``opa_pin`` that was
    pinned before its waiting period, which a release does not accept."""
    problems = []
    opa = strict_json(opa_pin, "the OPA pin")
    if opa["pinned_early_reason"] is not None:
        problems.append(f"the OPA pin holds OPA {opa['version']} pinned early")
    for kind, releases in strict_json(pin, "the scanner pin").items():
        for tool, release in releases.items():
            if release.get("pinned_early_reason") is not None:
                problems.append(f"the scanner pin holds {tool} {release['version']} pinned early ({kind})")
    return problems


def release_problems(repo: Path, tag: str, main_ref: str) -> list[str]:
    """Every rule the release ``tag`` breaks, read from the repository at ``repo``."""
    version = version_of(tag)
    problems = version_problems(
        tag, _show(repo, tag, "pyproject.toml").decode(), _show(repo, tag, "CHANGELOG.md").decode()
    )
    problems += early_pin_problems(_show(repo, tag, PIN_FILE), _show(repo, tag, OPA_PIN_FILE))
    if not _ancestor(repo, tag, main_ref):
        problems.append(f"{tag} is not on {main_ref}")
    previous = newest_release(repo, before=tag, on=main_ref)
    print(f"comparing {tag} with {previous or 'no earlier release'}")
    if previous is None:
        return problems
    if version <= version_of(previous):
        problems.append(f"{tag} is not higher than the release {previous}")
    if not _ancestor(repo, previous, tag):
        problems.append(f"the release {previous} is not in the history of {tag}")
    if _git(repo, "cat-file", "-e", f"{previous}:{VOCABULARIES_FILE}").returncode == 0:
        problems += vocabulary_problems(_show(repo, previous, VOCABULARIES_FILE), _show(repo, tag, VOCABULARIES_FILE))
    return problems


def _declared_version(pyproject: bytes, where: str) -> tuple[int, int, int]:
    """The plain ``X.Y.Z`` version ``pyproject`` declares, the only form a release tag accepts."""
    try:
        declared = tomllib.loads(pyproject.decode("utf-8"))["project"]["version"]
        return version_of(f"v{declared}")
    except (UnicodeDecodeError, tomllib.TOMLDecodeError, KeyError, TypeError, ReleaseError):
        raise ReleaseError(f"pyproject.toml at {where} does not declare a plain X.Y.Z version") from None


def _dotted(version: tuple[int, int, int]) -> str:
    return ".".join(map(str, version))


def lower_version_problems(repo: Path, base: str) -> list[str]:
    """Whether the working tree's version is lower than ``base``'s, which a change to ``base`` may never make it."""
    before = _declared_version(_show(repo, base, "pyproject.toml"), base)
    after = _declared_version((repo / "pyproject.toml").read_bytes(), "the working tree")
    if after < before:
        return [f"the version {_dotted(after)} is lower than {_dotted(before)}, the version at {base}"]
    return []


def pending_vocabulary_problems(repo: Path) -> list[str]:
    """The working tree's shipped vocabularies against the newest release's, checked before a change merges."""
    previous = newest_release(repo, before=None, on="HEAD")
    if previous is None or _git(repo, "cat-file", "-e", f"{previous}:{VOCABULARIES_FILE}").returncode != 0:
        return []
    shipped = repo / VOCABULARIES_FILE
    if not shipped.is_file():
        raise ReleaseError(f"{VOCABULARIES_FILE} is missing from the working tree")
    return vocabulary_problems(_show(repo, previous, VOCABULARIES_FILE), shipped.read_bytes())


def main(argv: list[str]) -> int:
    try:
        if len(argv) == 3 and argv[1] == "--change" and not argv[2].startswith("-"):
            problems = pending_vocabulary_problems(ROOT) + lower_version_problems(ROOT, argv[2])
        elif len(argv) == 3 and not argv[1].startswith("-"):
            problems = release_problems(ROOT, argv[1], argv[2])
        else:
            print(__doc__, file=sys.stderr)
            return 2
    except ReleaseError as exc:
        problems = [str(exc)]
    for problem in problems:
        print(f"release refused: {problem}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
