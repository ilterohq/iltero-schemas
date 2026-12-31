"""Refuse a release, or a change, that breaks the release rules.

A version is ``X.Y.Z``, or ``X.Y.ZrcN`` for a release candidate: a trial version published before ``X.Y.Z``. What a
release shipped is never taken back. What only a candidate shipped may still change, so shipped values and documents
are compared with the newest earlier release that is not a candidate. A later version may therefore not read a record
written with a candidate, so candidates are for trials only.

For a release tag:

- the tag is on the main branch, and is ``v`` and the version in ``pyproject.toml`` at that commit;
- ``CHANGELOG.md`` has a dated section for a release, or an ``[Unreleased]`` section with an entry for a candidate;
- the version is higher than every earlier release and candidate, and the newest
  of them is in the tag's history;
- no value of a closed list that an earlier release shipped is gone from ``tests/common/shipped_vocabularies.json``.
  One list holds the digest of each table of resource categories a reader accepts, so a release that replaces the
  table keeps the one it replaces;
- every assertion and scanner check mapping the newest earlier release shipped is still there under its id, and one
  whose document changed has a higher version. Comments and layout are not part of a document;
- neither the scanner pin nor the Open Policy Agent (OPA) pin holds a release pinned before its waiting period (a
  ``pinned_early_reason``): once the period has passed, the pin is written again with no reason, or names an older
  release.

With ``--change BASE``, a change is checked before it merges: the version in ``pyproject.toml`` is never lower than on
``BASE``, and the shipped vocabularies, assertions and scanner check mappings are compared with the newest release's
in the same way.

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
from collections.abc import Mapping
from pathlib import Path, PurePosixPath
from typing import NamedTuple

from iltero_schemas.ast.document import DocumentError, load_document
from iltero_schemas.canonical.common.encoding import digest_of
from iltero_schemas.models.common.strict_json import strict_json

ROOT = Path(__file__).resolve().parent.parent
PIN_FILE = "src/iltero_schemas/scanners/common/PIN.json"
OPA_PIN_FILE = "src/iltero_schemas/opa/PIN.json"
VOCABULARIES_FILE = "tests/common/shipped_vocabularies.json"
# The documents the package ships that a record names by id, version and digest: what each kind is called in a refusal,
# and the folder that holds them, there or in a folder inside it, each named ``<id>.yaml``.
DOCUMENT_FOLDERS: Mapping[str, str] = {
    "assertion": "src/iltero_schemas/assertions",
    "scanner check mapping": "src/iltero_schemas/scanner_check_mappings",
}
_TAG = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:rc([1-9][0-9]*))?")
# The heading of the unreleased changes and an entry under it, before any other version's heading.
_UNRELEASED_ENTRY = re.compile(r"^## \[Unreleased\]$(?:\n(?!## ).*)*?\n- \S", re.MULTILINE)


class ReleaseError(Exception):
    """A rule this script cannot even check, such as a tag that is not a version; the release is refused."""


class Version(NamedTuple):
    """A version. Versions sort in the order they are released: 0.2.0rc1, 0.2.0rc2, 0.2.0."""

    numbers: tuple[int, int, int]
    is_final: bool
    candidate: int
    """The number of a release candidate; 0 for a version that is not one."""

    def __str__(self) -> str:
        return ".".join(map(str, self.numbers)) + ("" if self.is_final else f"rc{self.candidate}")


def version_of(tag: str) -> Version:
    match = _TAG.fullmatch(tag)
    if match is None:
        raise ReleaseError(f"{tag} is not a version tag such as v1.2.3 or v1.2.3rc1")
    major, minor, patch, candidate = match.groups()
    return Version((int(major), int(minor), int(patch)), candidate is None, int(candidate or 0))


def version_problems(tag: str, pyproject: str, changelog: str) -> list[str]:
    """What is wrong with ``tag``: it is not the version the package declares, or the changelog lacks its section, a
    dated one for a release or ``[Unreleased]`` with an entry for a candidate."""
    version = tomllib.loads(pyproject)["project"]["version"]
    problems = []
    if tag != f"v{version}":
        problems.append(f"tag {tag} is not v{version}, the version in pyproject.toml")
    if not version_of(tag).is_final:
        if not _UNRELEASED_ENTRY.search(changelog):
            problems.append("CHANGELOG.md lists no change under '## [Unreleased]' for the release candidate")
    elif not re.search(rf"^## \[{re.escape(version)}\] - [0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}}$", changelog, re.MULTILINE):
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


def _version_and_digest(document: str, which: str) -> tuple[Version, str]:
    """The version a document declares, and the digest of its content. ``which`` names the document in a refusal."""
    try:
        loaded = load_document(document)
    except DocumentError as exc:
        raise ReleaseError(f"{which} cannot be read: {exc}") from None
    try:
        version = version_of(f"v{loaded['metadata']['version']}")
        found = version, digest_of(loaded)
    except (ValueError, KeyError, TypeError, ReleaseError):
        raise ReleaseError(f"{which} does not declare a plain X.Y.Z version") from None
    if not version.is_final:
        raise ReleaseError(f"{which} does not declare a plain X.Y.Z version")
    return found


def document_problems(kind: str, release: str, previous: Mapping[str, str], new: Mapping[str, str]) -> list[str]:
    """A sentence for each document of ``previous``, those of ``kind`` that ``release`` shipped by id, that ``new`` no
    longer holds, or holds changed without a higher version. A document added is accepted."""
    problems = []
    for document_id, document in sorted(previous.items()):
        if document_id not in new:
            problems.append(f"the released {kind} {document_id} was renamed or removed")
            continue
        if new[document_id] == document:
            continue
        old_version, old_digest = _version_and_digest(document, f"the document of {document_id} at {release}")
        version, digest = _version_and_digest(new[document_id], f"the changed document of {document_id}")
        if digest != old_digest and version <= old_version:
            problems.append(
                f"the released {kind} {document_id} changed, so its version must be higher than {old_version}"
            )
    return problems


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


def _documents_at(repo: Path, ref: str, kind: str) -> dict[str, str]:
    """The text of each document of ``kind`` at ``ref``, by the id its file name gives."""
    folder = DOCUMENT_FOLDERS[kind]
    listed = _git(repo, "ls-tree", "-r", "-z", "--name-only", ref, "--", folder)
    if listed.returncode != 0:
        raise ReleaseError(f"the files of {folder} at {ref} could not be listed")
    paths = [path for path in listed.stdout.decode("utf-8").split("\0") if path.endswith(".yaml")]
    if not paths:
        raise ReleaseError(f"no {kind} was found at {ref} in {folder}")
    return {PurePosixPath(path).stem: _show(repo, ref, path).decode("utf-8") for path in paths}


def _ancestor(repo: Path, older: str, newer: str) -> bool:
    compared = _git(repo, "merge-base", "--is-ancestor", older, newer)
    if compared.returncode not in (0, 1):
        raise ReleaseError(f"git could not tell whether {older} is in the history of {newer}")
    return compared.returncode == 0


def newest_release(repo: Path, *, before: str | None, on: str, include_candidates: bool) -> str | None:
    """The highest release tag in the history of ``on``, other than ``before``, or ``None`` when there is none. Release
    candidates count only when ``include_candidates`` is true.

    A tag that never reached ``on`` was never released, so it is not a release to compare with.
    """
    listed = _git(repo, "tag", "--list", "v*")
    if listed.returncode != 0:
        raise ReleaseError("git could not list the release tags")
    tags = listed.stdout.decode("utf-8").split()
    released = [
        tag
        for tag in tags
        if _TAG.fullmatch(tag)
        and tag != before
        and (include_candidates or version_of(tag).is_final)
        and _ancestor(repo, tag, on)
    ]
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
    newest = newest_release(repo, before=tag, on=main_ref, include_candidates=True)
    if newest is not None and version <= version_of(newest):
        problems.append(f"{tag} is not higher than {newest}, which is already published")
    if newest is not None and not _ancestor(repo, newest, tag):
        problems.append(f"{newest}, which is already published, is not in the history of {tag}")
    previous = newest_release(repo, before=tag, on=main_ref, include_candidates=False)
    print(f"comparing {tag} with {previous or 'no earlier release'}")
    if previous is None:
        return problems
    problems += vocabulary_problems(_show(repo, previous, VOCABULARIES_FILE), _show(repo, tag, VOCABULARIES_FILE))
    for kind in DOCUMENT_FOLDERS:
        released, new = _documents_at(repo, previous, kind), _documents_at(repo, tag, kind)
        problems += document_problems(kind, previous, released, new)
    return problems


def _declared_version(pyproject: bytes, where: str) -> Version:
    """The version ``pyproject`` declares, in one of the two forms a release tag accepts."""
    try:
        declared = tomllib.loads(pyproject.decode("utf-8"))["project"]["version"]
        return version_of(f"v{declared}")
    except (UnicodeDecodeError, tomllib.TOMLDecodeError, KeyError, TypeError, ReleaseError):
        raise ReleaseError(f"pyproject.toml at {where} does not declare a version X.Y.Z or X.Y.ZrcN") from None


def lower_version_problems(repo: Path, base: str) -> list[str]:
    """Whether the working tree's version is lower than ``base``'s, which a change to ``base`` may never make it."""
    before = _declared_version(_show(repo, base, "pyproject.toml"), base)
    after = _declared_version((repo / "pyproject.toml").read_bytes(), "the working tree")
    if after < before:
        return [f"the version {after} is lower than {before}, the version at {base}"]
    return []


def released_before_the_change(repo: Path) -> str:
    """The newest release in the history of the checkout. One always exists, so finding none means that the checkout
    lacks the tags or the history, and a comparison with nothing would accept anything."""
    previous = newest_release(repo, before=None, on="HEAD", include_candidates=False)
    if previous is None:
        raise ReleaseError("no release tag was found in this history: fetch the tags and the full history")
    return previous


def pending_vocabulary_problems(repo: Path, previous: str) -> list[str]:
    """The working tree's shipped vocabularies against those of the release ``previous``, checked before a change
    merges."""
    shipped = repo / VOCABULARIES_FILE
    if not shipped.is_file():
        raise ReleaseError(f"{VOCABULARIES_FILE} is missing from the working tree")
    return vocabulary_problems(_show(repo, previous, VOCABULARIES_FILE), shipped.read_bytes())


def pending_document_problems(repo: Path, previous: str) -> list[str]:
    """The working tree's assertions and scanner check mappings against those of the release ``previous``, checked
    before a change merges."""
    problems = []
    for kind, folder in DOCUMENT_FOLDERS.items():
        documents = {path.stem: path.read_bytes().decode("utf-8") for path in (repo / folder).rglob("*.yaml")}
        problems += document_problems(kind, previous, _documents_at(repo, previous, kind), documents)
    return problems


def main(argv: list[str]) -> int:
    try:
        if len(argv) == 3 and argv[1] == "--change" and not argv[2].startswith("-"):
            previous = released_before_the_change(ROOT)
            print(f"comparing the working tree with {previous}")
            problems = (
                pending_vocabulary_problems(ROOT, previous)
                + pending_document_problems(ROOT, previous)
                + lower_version_problems(ROOT, argv[2])
            )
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
