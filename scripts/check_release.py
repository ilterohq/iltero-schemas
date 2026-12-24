"""Refuse a release, or a change, that breaks the release rules.

For a release tag:

- the tag is on the main branch, is ``v`` and the version in ``pyproject.toml``
  at that commit, and ``CHANGELOG.md`` has a dated section for that version;
- the version is higher than every earlier release, and the newest earlier
  release is in the tag's history;
- against that release's trusted signing keys: no key is removed; a key's
  algorithm, public key, purpose, server and ``valid_from`` never change; a status only moves forward
  (active to retired or revoked, retired to revoked); a status date or reason,
  once written, never changes; and a release that changes the key file raises
  the major or minor version;
- each server's keys list, for each purpose, the key in use and a standby: at least two active keys. A release
  whose only key changes are keys moving to retired or revoked may fall below two, so a revocation never waits for a
  new key; the next release that adds a key lists two again. A server whose keys are all retired or revoked is not
  asked for more;
- no value of a closed list that an earlier release shipped is gone from ``tests/common/shipped_vocabularies.json``;
- neither the scanner pin nor the Open Policy Agent (OPA) pin holds a release pinned before its waiting period (a
  ``pinned_early_reason``): once the period has passed, the pin is written again with no reason, or names an older
  release.

With ``--keys BASE``, a change is checked before it merges. The working tree's
keys must keep the history of the newest release, and a key change must raise
the major or minor version over it, as the release will require. The version in
``pyproject.toml`` may never be lower than on ``BASE``. When the tree's key file lists any key, each server's keys
must list a standby too, as a release requires, and the shipped vocabularies must keep every value of the newest
release's. Once a release exists,
a change that edits anything under ``trust/`` must also make the version higher
than on ``BASE``; before the first release no version moves.

Usage: python scripts/check_release.py TAG MAIN_REF
       python scripts/check_release.py --keys BASE
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import tomllib
from collections.abc import Mapping
from pathlib import Path
from typing import get_args

from iltero_schemas.models.common.strict_json import strict_json
from iltero_schemas.trust import KeyPurpose, SigningKey, TrustFileError, key_history_problems, parse_signing_keys

ROOT = Path(__file__).resolve().parent.parent
TRUST_DIR = "src/iltero_schemas/trust"
TRUST_FILE = f"{TRUST_DIR}/signing-keys.json"
PIN_FILE = "src/iltero_schemas/scanners/common/PIN.json"
OPA_PIN_FILE = "src/iltero_schemas/opa/PIN.json"
VOCABULARIES_FILE = "tests/common/shipped_vocabularies.json"
# How many active keys each server lists for each purpose: the key in use and a standby.
ACTIVE_KEYS_PER_PURPOSE = 2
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


def history_problems(
    old: Mapping[str, SigningKey], new: Mapping[str, SigningKey], *, changed: bool, old_tag: str, new_tag: str | None
) -> list[str]:
    """Every way ``new`` breaks the history of ``old``, the keys of the newest earlier release.

    ``new_tag`` is the release being made, or ``None`` for a change not yet released.
    """
    problems = []
    for key_id, before in old.items():
        after = new.get(key_id)
        if after is None:
            problems.append(f"key {key_id} was removed")
            continue
        problems.extend(f"key {key_id}: {problem}" for problem in key_history_problems(before, after))
    if new_tag is not None and changed and version_of(new_tag)[:2] <= version_of(old_tag)[:2]:
        problems.append(f"the trusted keys changed, so {new_tag} must raise the major or minor version of {old_tag}")
    return problems


def standby_problems(keys: Mapping[str, SigningKey], previous_keys: Mapping[str, SigningKey] | None) -> list[str]:
    """Where ``keys``, the keys of a release or of a change not yet released, list fewer than
    ``ACTIVE_KEYS_PER_PURPOSE`` active keys for a purpose of a server that still has an active key: the key in use and
    a standby. A server whose keys are all retired or revoked is not asked for more.

    ``previous_keys`` are the keys of the newest earlier release, or ``None`` when there is none. A release that adds
    no key to them, so changes only a key's status, may list fewer: a revocation never waits for a new key. A release
    that adds a key lists the full number again.
    """
    if not keys:
        return ["the trusted signing keys name no server: a release lists Iltero's keys"]
    if previous_keys is not None and keys.keys() <= previous_keys.keys():
        return []
    problems = []
    for server in sorted({key.server for key in keys.values() if key.status == "active"}):
        for purpose in get_args(KeyPurpose):
            active = [
                key
                for key in keys.values()
                if key.server == server and key.purpose == purpose and key.status == "active"
            ]
            if len(active) < ACTIVE_KEYS_PER_PURPOSE:
                problems.append(
                    f"server {server} has fewer than {ACTIVE_KEYS_PER_PURPOSE} active keys of purpose {purpose}: "
                    "each purpose lists the key in use and a standby"
                )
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
    releases = [tag for tag in listed if _TAG.fullmatch(tag) and tag != before and _ancestor(repo, tag, on)]
    return max(releases, key=version_of, default=None)


def _key_problems(repo: Path, previous: str | None, new: bytes, new_tag: str | None, *, release: bool) -> list[str]:
    """The key rules ``new``, the key file of a release (``release``) or of the working tree, breaks against the keys of
    the release ``previous`` (``None`` when there is none). A release always lists keys; a working tree is checked for
    a standby only once it lists any."""
    try:
        keys = parse_signing_keys(new, development=False)
        problems: list[str] = []
        old_keys = None
        if previous is not None:
            old = _show(repo, previous, TRUST_FILE)
            old_keys = parse_signing_keys(old, development=False)
            problems = history_problems(old_keys, keys, changed=old != new, old_tag=previous, new_tag=new_tag)
        if release or keys:
            problems += standby_problems(keys, old_keys)
        return problems
    except TrustFileError as exc:
        return [str(exc)]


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
        return problems + _key_problems(repo, None, _show(repo, tag, TRUST_FILE), tag, release=True)
    if version <= version_of(previous):
        problems.append(f"{tag} is not higher than the release {previous}")
    if not _ancestor(repo, previous, tag):
        problems.append(f"the release {previous} is not in the history of {tag}")
    problems += _key_problems(repo, previous, _show(repo, tag, TRUST_FILE), tag, release=True)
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


def version_bump_problems(repo: Path, base: str) -> list[str]:
    """Whether the working tree's version is right for a change to ``base``.

    It may never be lower than ``base``'s. Once a release exists, it must be
    higher when the change edits anything under ``trust/``; before the first
    release no version moves, and no published version trusted any key. The trust folder is compared with the commit
    where the change left ``base``, so a key change already on ``base`` is not
    counted. In CI this commit is ``base`` itself; the difference matters only
    when the check runs locally on a branch.
    """
    merge_base = _git(repo, "merge-base", base, "HEAD")
    if merge_base.returncode != 0:
        raise ReleaseError(f"cannot find where HEAD left {base}")
    before = _declared_version(_show(repo, base, "pyproject.toml"), base)
    after = _declared_version((repo / "pyproject.toml").read_bytes(), "the working tree")
    if after < before:
        return [f"the version {_dotted(after)} is lower than {_dotted(before)}, the version at {base}"]
    if newest_release(repo, before=None, on=base) is None:
        return []
    diff = _git(repo, "diff", "--quiet", merge_base.stdout.decode("utf-8").strip(), "--", TRUST_DIR)
    if diff.returncode not in (0, 1):
        raise ReleaseError(f"cannot compare {TRUST_DIR} with {base}")
    if diff.returncode == 1 and after == before:
        return [
            f"the trusted keys changed, so the version must be higher than {_dotted(before)}, the version at {base}"
        ]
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


def pending_key_problems(repo: Path) -> list[str]:
    """The working tree's keys and version against the newest release, checked before a change merges."""
    previous = newest_release(repo, before=None, on="HEAD")
    print(f"comparing the working tree with {previous or 'no earlier release'}")
    new = (repo / TRUST_FILE).read_bytes()
    if previous is None:
        return _key_problems(repo, None, new, None, release=False)
    version = _declared_version((repo / "pyproject.toml").read_bytes(), "the working tree")
    return _key_problems(repo, previous, new, f"v{_dotted(version)}", release=False)


def main(argv: list[str]) -> int:
    try:
        if len(argv) == 3 and argv[1] == "--keys" and not argv[2].startswith("-"):
            problems = (
                pending_key_problems(ROOT) + pending_vocabulary_problems(ROOT) + version_bump_problems(ROOT, argv[2])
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
