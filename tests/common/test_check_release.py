"""The release check: the tag is the declared, dated, highest version on main, and trusted keys only move forward."""

from __future__ import annotations

import base64
import importlib.util
import json
import os
import shutil
import subprocess
import sys
from collections.abc import Mapping
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from iltero_schemas.canonical import digest
from iltero_schemas.signing.signature import P256_ORDER
from iltero_schemas.trust import SigningKey, parse_signing_keys
from tests.conftest import ROOT

SCRIPT = ROOT / "scripts" / "check_release.py"
PUBLIC_KEY = (
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEi9AB0NG9vP6rFJMlTsN6H0ZeJoH8"
    "DTPKYdVyHrQ0mqH66RJe6qQPNTR14YFUEbJN+4UHNlNB3evM08/IBp7wJg=="
)
OTHER_KEY = (
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAELYdhqTRItDY+Uel9sFQ4vedNPgv7"
    "03TXMI8P8lDpf7t8+Uo/jqFJwrTpSwcxNu39IUjNXu/7Z7PgZZJQhV7/Ug=="
)
RETIRED = {"status": "retired", "retired_at": "2026-10-01T00:00:00Z"}
REVOKED = {"status": "revoked", "revoked_at": "2026-11-01T00:00:00Z", "revocation_reason": "compromised"}


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check_release", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


RELEASE = _load()


def _key(public_key: str = PUBLIC_KEY, **fields: Any) -> dict[str, Any]:
    entry = {
        "key_id": "k1",
        "algorithm": "ES256",
        "public_key": public_key,
        "spki_sha256": digest(base64.b64decode(public_key)),
        "purpose": "check_definitions",
        "server": "iltero.example",
        "status": "active",
        "valid_from": "2026-09-01T00:00:00Z",
        "retired_at": None,
        "revoked_at": None,
        "revocation_reason": None,
    }
    return {**entry, **fields}


PURPOSES = ("audit_package", "check_definitions", "run_list", "run_statement")


def _generated_key(key_id: str) -> str:
    """A public key derived from ``key_id``: the same each time, and another for every key id."""
    secret = int(digest(key_id.encode()).removeprefix("sha256:"), 16) % (P256_ORDER - 1) + 1
    public = ec.derive_private_key(secret, ec.SECP256R1()).public_key()
    der = public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return base64.b64encode(der).decode()


def _standby_keys(
    server: str = "iltero.example", purposes: tuple[str, ...] = PURPOSES, **fields: Any
) -> list[dict[str, Any]]:
    """The key in use and a standby, active, for each of ``purposes`` of ``server``."""
    return [
        _key(
            _generated_key(f"{server}-{purpose}-{number}"),
            key_id=f"{server}-{purpose}-{number}",
            purpose=purpose,
            server=server,
            **fields,
        )
        for purpose in purposes
        for number in (1, 2)
    ]


def _file(*entries: dict[str, Any]) -> bytes:
    ordered = sorted(entries, key=lambda entry: str(entry["key_id"]))
    return json.dumps({"apiVersion": "iltero.com/v1", "kind": "SigningKeys", "keys": ordered}).encode()


def _keys(*entries: dict[str, Any]) -> Mapping[str, SigningKey]:
    return parse_signing_keys(_file(*entries), development=False)


def _problems(
    old: tuple[dict[str, Any], ...], new: tuple[dict[str, Any], ...], new_tag: str | None = "v0.3.0"
) -> list[str]:
    problems: list[str] = RELEASE.history_problems(
        _keys(*old), _keys(*new), changed=old != new, old_tag="v0.2.0", new_tag=new_tag
    )
    return problems


# --- the key history --------------------------------------------------------


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ((), ()),
        ((), (_key(),)),
        ((_key(),), (_key(**RETIRED),)),
        ((_key(),), (_key(**REVOKED),)),
        ((_key(**RETIRED),), (_key(**{**RETIRED, **REVOKED}),)),
        ((_key(),), (_key(), _key(OTHER_KEY, key_id="k2"))),
    ],
    ids=["nothing", "a first key", "retired", "revoked", "retired then revoked", "another key added"],
)
def test_a_forward_change_is_accepted(old: tuple[dict[str, Any], ...], new: tuple[dict[str, Any], ...]) -> None:
    assert _problems(old, new) == []


def _retired_then_revoked(**fields: Any) -> dict[str, Any]:
    return _key(**{**RETIRED, **REVOKED, **fields})


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ((_key(),), (), "k1 was removed"),
        ((_key(),), (_key(OTHER_KEY),), "public_key_der changed"),
        ((_key(),), (_key(valid_from="2026-08-01T00:00:00Z"),), "valid_from changed"),
        ((_key(),), (_key(purpose="run_statement"),), "purpose changed"),
        ((_key(),), (_key(server="another.example"),), "server changed"),
        ((_key(**RETIRED),), (_key(),), "status moved from retired to active"),
        ((_key(**REVOKED),), (_key(),), "status moved from revoked to active"),
        ((_key(**REVOKED),), (_key(**RETIRED),), "status moved from revoked to retired"),
        ((_key(**RETIRED),), (_key(status="retired", retired_at="2026-10-02T00:00:00Z"),), "retired_at changed"),
        ((_retired_then_revoked(),), (_retired_then_revoked(revoked_at="2026-11-02T00:00:00Z"),), "revoked_at changed"),
        ((_retired_then_revoked(),), (_retired_then_revoked(revocation_reason="lost"),), "revocation_reason changed"),
    ],
    ids=[
        "a key removed",
        "a key's public key swapped",
        "valid_from moved",
        "a key's purpose changed",
        "a key's server changed",
        "retired back to active",
        "revoked back to active",
        "revoked back to retired",
        "a retirement date rewritten",
        "a revocation date rewritten",
        "a revocation reason rewritten",
    ],
)
def test_a_change_that_rewrites_history_is_refused(
    old: tuple[dict[str, Any], ...], new: tuple[dict[str, Any], ...], message: str
) -> None:
    assert any(message in problem for problem in _problems(old, new))


@pytest.mark.parametrize(("new_tag", "refused"), [("v0.2.1", True), ("v0.3.0", False), ("v1.0.0", False)])
def test_a_change_to_the_keys_raises_the_minor_version(new_tag: str, refused: bool) -> None:
    problems = _problems((_key(),), (_key(**RETIRED),), new_tag=new_tag)
    assert any("must raise the major or minor version" in problem for problem in problems) == refused


def test_an_unreleased_change_is_checked_for_history_only() -> None:
    assert _problems((_key(),), (_key(**RETIRED),), new_tag=None) == []
    assert _problems((_key(**RETIRED),), (_key(),), new_tag=None) != []


def test_the_changelog_section_is_dated() -> None:
    pyproject = '[project]\nversion = "0.2.0"\n'
    assert RELEASE.version_problems("v0.2.0", pyproject, "# Changelog\n\n## [0.2.0] - 2026-10-01\n") == []
    assert RELEASE.version_problems("v0.2.0", pyproject, "## [0.2.0] - unreleased\n") == [
        "CHANGELOG.md has no dated section '## [0.2.0] - YYYY-MM-DD'"
    ]
    assert RELEASE.version_problems("v0.2.1", pyproject, "## [0.2.0] - 2026-10-01\n") == [
        "tag v0.2.1 is not v0.2.0, the version in pyproject.toml"
    ]


@pytest.mark.parametrize("tag", ["0.2.0", "v0.2", "v0.2.0-rc1", "release"])
def test_only_a_version_tag_can_be_released(tag: str) -> None:
    with pytest.raises(RELEASE.ReleaseError, match="not a version tag"):
        RELEASE.version_of(tag)


# --- against a repository ---------------------------------------------------------


# A scanner pin that holds no release.
NO_RELEASES = b'{"programs": {}, "python_packages": {}}'
OPA_PINNED_IN_TIME = b'{"version": "1.23.1", "pinned_early_reason": null}'


class Repo:
    """A throwaway git repository holding just what the release check reads."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.git("init", "-q", "-b", "main")

    def git(self, *args: str) -> str:
        env = {
            **os.environ,
            "GIT_AUTHOR_NAME": "t",
            "GIT_AUTHOR_EMAIL": "t@example.invalid",
            "GIT_COMMITTER_NAME": "t",
            "GIT_COMMITTER_EMAIL": "t@example.invalid",
        }
        git = shutil.which("git")
        assert git is not None
        return subprocess.run(
            [git, "-C", str(self.path), "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", *args],
            capture_output=True,
            text=True,
            check=True,
            env=env,
        ).stdout

    # The standby every release lists, so a test of another rule needs none of its own.
    standbys = tuple(_standby_keys())

    def commit(
        self,
        version: str,
        *keys: dict[str, Any],
        dated: bool = True,
        pin: bytes = NO_RELEASES,
        opa_pin: bytes = OPA_PINNED_IN_TIME,
        standby: bool = True,
        vocabularies: dict[str, list[str]] | None = None,
    ) -> None:
        (self.path / "pyproject.toml").write_text(f'[project]\nversion = "{version}"\n', encoding="utf-8")
        heading = f"## [{version}] - 2026-10-01" if dated else f"## [{version}] - unreleased"
        (self.path / "CHANGELOG.md").write_text(f"# Changelog\n\n{heading}\n", encoding="utf-8")
        scanner_pin = self.path / RELEASE.PIN_FILE
        scanner_pin.parent.mkdir(parents=True, exist_ok=True)
        scanner_pin.write_bytes(pin)
        evaluator_pin = self.path / RELEASE.OPA_PIN_FILE
        evaluator_pin.parent.mkdir(parents=True, exist_ok=True)
        evaluator_pin.write_bytes(opa_pin)
        trust = self.path / RELEASE.TRUST_FILE
        trust.parent.mkdir(parents=True, exist_ok=True)
        trust.write_bytes(_file(*keys, *(self.standbys if standby else ())))
        if vocabularies is not None:
            shipped = self.path / RELEASE.VOCABULARIES_FILE
            shipped.parent.mkdir(parents=True, exist_ok=True)
            shipped.write_text(json.dumps({"vocabularies": vocabularies}), encoding="utf-8")
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", version)


@pytest.fixture
def repo(tmp_path: Path) -> Repo:
    return Repo(tmp_path)


def _release(repo: Repo, tag: str) -> list[str]:
    problems: list[str] = RELEASE.release_problems(repo.path, tag, "main")
    return problems


def test_a_first_release_needs_only_its_version(repo: Repo) -> None:
    repo.commit("0.2.0", _key())
    repo.git("tag", "v0.2.0")
    assert _release(repo, "v0.2.0") == []


def test_a_release_whose_scanner_pin_holds_a_release_pinned_early_is_refused(repo: Repo) -> None:
    program = '{"grype": {"version": "0.122.1", "pinned_early_reason": "a fix"}}'
    early = f'{{"programs": {program}, "python_packages": {{}}}}'.encode()
    repo.commit("0.2.0", _key(), pin=early)
    repo.git("tag", "v0.2.0")
    assert _release(repo, "v0.2.0") == ["the scanner pin holds grype 0.122.1 pinned early (programs)"]
    repo.commit("0.3.0", _key(), pin=NO_RELEASES)
    repo.git("tag", "v0.3.0")
    assert _release(repo, "v0.3.0") == []


def test_a_release_whose_opa_pin_holds_a_release_pinned_early_is_refused(repo: Repo) -> None:
    repo.commit("0.2.0", _key(), opa_pin=b'{"version": "1.23.1", "pinned_early_reason": "a fix"}')
    repo.git("tag", "v0.2.0")
    assert _release(repo, "v0.2.0") == ["the OPA pin holds OPA 1.23.1 pinned early"]
    repo.commit("0.3.0", _key())
    repo.git("tag", "v0.3.0")
    assert _release(repo, "v0.3.0") == []


def test_a_pin_that_names_its_early_reason_twice_is_refused() -> None:
    """The second, null reason must not hide the first."""
    twice = b'{"version": "1.23.1", "pinned_early_reason": "a fix", "pinned_early_reason": null}'
    with pytest.raises(ValueError, match="the OPA pin names each key once"):
        RELEASE.early_pin_problems(NO_RELEASES, twice)


def test_an_undated_release_is_refused(repo: Repo) -> None:
    repo.commit("0.2.0", _key(), dated=False)
    repo.git("tag", "v0.2.0")
    assert _release(repo, "v0.2.0") == ["CHANGELOG.md has no dated section '## [0.2.0] - YYYY-MM-DD'"]


def test_a_forward_release_after_another_passes(repo: Repo) -> None:
    repo.commit("0.2.0", _key())
    repo.git("tag", "v0.2.0")
    repo.commit("0.3.0", _key(**RETIRED))
    repo.git("tag", "v0.3.0")
    assert _release(repo, "v0.3.0") == []


def test_a_release_off_main_is_refused(repo: Repo) -> None:
    repo.commit("0.2.0", _key())
    repo.git("tag", "v0.2.0")
    repo.git("checkout", "-q", "-b", "side", "v0.2.0")
    repo.commit("0.3.0", _key(**RETIRED))
    repo.git("tag", "v0.3.0")
    assert "v0.3.0 is not on main" in _release(repo, "v0.3.0")


def test_a_release_is_compared_with_the_highest_earlier_release_not_the_nearest(repo: Repo) -> None:
    repo.commit("0.2.0", _key())
    repo.git("tag", "v0.2.0")
    repo.commit("0.3.0", _key(**REVOKED))
    repo.git("tag", "v0.3.0")
    repo.git("checkout", "-q", "-b", "hotfix", "v0.2.0")
    repo.commit("0.3.1", _key())
    repo.git("tag", "v0.3.1")
    problems = _release(repo, "v0.3.1")
    assert "the release v0.3.0 is not in the history of v0.3.1" in problems
    assert "key k1: status moved from revoked to active" in problems


def test_a_lower_version_is_refused_even_with_the_same_keys(repo: Repo) -> None:
    repo.commit("0.3.0", _key())
    repo.git("tag", "v0.3.0")
    repo.commit("0.2.9", _key())
    repo.git("tag", "v0.2.9")
    assert "v0.2.9 is not higher than the release v0.3.0" in _release(repo, "v0.2.9")


def test_a_tag_that_is_not_a_plain_version_is_never_the_earlier_release(repo: Repo) -> None:
    repo.commit("0.2.0", _key())
    repo.git("tag", "v0.2.0")
    repo.git("tag", "v9.0.0-rc1")
    repo.commit("0.3.0", _key())
    repo.git("tag", "v0.3.0")
    assert _release(repo, "v0.3.0") == []


def test_a_tag_that_never_reached_main_is_not_an_earlier_release(repo: Repo) -> None:
    repo.commit("0.2.0", _key())
    repo.git("tag", "v0.2.0")
    repo.git("checkout", "-q", "-b", "pull-request", "v0.2.0")
    repo.commit("0.3.0", _key(**REVOKED))
    repo.git("tag", "v0.3.0")
    repo.git("checkout", "-q", "main")
    repo.commit("0.3.1", _key(**RETIRED))
    repo.git("tag", "v0.3.1")
    assert _release(repo, "v0.3.1") == []


def test_a_missing_key_file_at_the_earlier_release_refuses_rather_than_skips(repo: Repo) -> None:
    (repo.path / "pyproject.toml").write_text('[project]\nversion = "0.1.0"\n', encoding="utf-8")
    repo.git("add", "-A")
    repo.git("commit", "-q", "-m", "no keys yet")
    repo.git("tag", "v0.1.0")
    repo.commit("0.2.0", _key())
    repo.git("tag", "v0.2.0")
    with pytest.raises(RELEASE.ReleaseError, match="missing at v0.1.0"):
        _release(repo, "v0.2.0")


def test_a_pending_change_is_checked_against_the_newest_release(repo: Repo) -> None:
    repo.commit("0.2.0", _key(**RETIRED))
    repo.git("tag", "v0.2.0")
    assert RELEASE.pending_key_problems(repo.path) == []
    (repo.path / RELEASE.TRUST_FILE).write_bytes(_file(_key()))
    assert "key k1: status moved from retired to active" in RELEASE.pending_key_problems(repo.path)


def _change(repo: Repo, version: str, *keys: dict[str, Any]) -> None:
    """A change on a branch off ``main``, left in the working tree as a pull request's checkout would be."""
    repo.git("checkout", "-q", "-b", "change")
    repo.commit(version, *keys)


def test_a_key_change_without_a_higher_version_is_refused(repo: Repo) -> None:
    repo.commit("0.1.0", _key())
    repo.git("tag", "v0.1.0")
    _change(repo, "0.1.0", _key(**RETIRED))
    assert RELEASE.version_bump_problems(repo.path, "main") == [
        "the trusted keys changed, so the version must be higher than 0.1.0, the version at main"
    ]


def test_before_the_first_release_a_key_change_needs_no_new_version(repo: Repo) -> None:
    repo.commit("0.1.0", _key())
    _change(repo, "0.1.0", _key(**RETIRED))
    assert RELEASE.version_bump_problems(repo.path, "main") == []


def test_a_key_change_with_a_higher_version_passes(repo: Repo) -> None:
    repo.commit("0.1.0", _key())
    repo.git("tag", "v0.1.0")
    _change(repo, "0.2.0", _key(**RETIRED))
    assert RELEASE.version_bump_problems(repo.path, "main") == []


def test_a_change_that_leaves_the_keys_alone_needs_no_new_version(repo: Repo) -> None:
    repo.commit("0.1.0", _key())
    repo.git("tag", "v0.1.0")
    _change(repo, "0.1.0", _key())
    assert RELEASE.version_bump_problems(repo.path, "main") == []


def test_a_change_may_never_lower_the_version(repo: Repo) -> None:
    repo.commit("0.3.0", _key())
    _change(repo, "0.2.0", _key())
    assert RELEASE.version_bump_problems(repo.path, "main") == [
        "the version 0.2.0 is lower than 0.3.0, the version at main"
    ]


def test_an_uncommitted_key_change_counts(repo: Repo) -> None:
    repo.commit("0.1.0", _key())
    repo.git("tag", "v0.1.0")
    (repo.path / RELEASE.TRUST_FILE).write_bytes(_file(_key(**RETIRED)))
    assert RELEASE.version_bump_problems(repo.path, "main") == [
        "the trusted keys changed, so the version must be higher than 0.1.0, the version at main"
    ]


def test_any_change_in_the_trust_folder_counts_as_a_key_change(repo: Repo) -> None:
    repo.commit("0.1.0", _key())
    repo.git("tag", "v0.1.0")
    repo.git("checkout", "-q", "-b", "change")
    (repo.path / RELEASE.TRUST_DIR / "other-keys.json").write_text("{}", encoding="utf-8")
    repo.git("add", "-A")
    repo.git("commit", "-q", "-m", "another key file")
    assert RELEASE.version_bump_problems(repo.path, "main") == [
        "the trusted keys changed, so the version must be higher than 0.1.0, the version at main"
    ]


def test_adding_the_key_file_counts_as_a_key_change(repo: Repo) -> None:
    (repo.path / "pyproject.toml").write_text('[project]\nversion = "0.1.0"\n', encoding="utf-8")
    repo.git("add", "-A")
    repo.git("commit", "-q", "-m", "no keys yet")
    repo.git("tag", "v0.1.0")
    _change(repo, "0.1.0", _key())
    assert RELEASE.version_bump_problems(repo.path, "main") == [
        "the trusted keys changed, so the version must be higher than 0.1.0, the version at main"
    ]


def test_a_key_change_already_on_the_base_is_not_counted(repo: Repo) -> None:
    repo.commit("0.1.0", _key())
    repo.git("tag", "v0.1.0")
    _change(repo, "0.2.0", _key())
    repo.git("checkout", "-q", "main")
    repo.commit("0.2.0", _key(**RETIRED))
    repo.git("checkout", "-q", "change")
    assert RELEASE.version_bump_problems(repo.path, "main") == []


def test_the_version_must_beat_the_base_not_where_the_change_began(repo: Repo) -> None:
    repo.commit("0.1.0", _key())
    repo.git("tag", "v0.1.0")
    _change(repo, "0.2.0", _key(**RETIRED))
    repo.git("checkout", "-q", "main")
    repo.commit("0.2.0", _key())
    repo.git("checkout", "-q", "change")
    assert RELEASE.version_bump_problems(repo.path, "main") == [
        "the trusted keys changed, so the version must be higher than 0.2.0, the version at main"
    ]


@pytest.mark.parametrize("version", ["not a version", "0.2.0.post1", "0.2.0rc1", "0.2.0+local", "1!0.2.0"])
def test_only_a_plain_version_is_accepted(repo: Repo, version: str) -> None:
    repo.commit("0.1.0", _key())
    _change(repo, version, _key(**RETIRED))
    with pytest.raises(RELEASE.ReleaseError, match="does not declare a plain X.Y.Z version"):
        RELEASE.version_bump_problems(repo.path, "main")


def test_a_base_with_no_shared_history_refuses(repo: Repo) -> None:
    repo.commit("0.1.0", _key())
    with pytest.raises(RELEASE.ReleaseError, match="cannot find where HEAD left no-such-branch"):
        RELEASE.version_bump_problems(repo.path, "no-such-branch")


def test_a_pending_key_change_must_raise_the_minor_version_over_the_release(repo: Repo) -> None:
    repo.commit("0.1.0", _key())
    repo.git("tag", "v0.1.0")
    _change(repo, "0.1.1", _key(**RETIRED))
    assert RELEASE.pending_key_problems(repo.path) == [
        "the trusted keys changed, so v0.1.1 must raise the major or minor version of v0.1.0"
    ]
    assert RELEASE.version_bump_problems(repo.path, "main") == []


def test_the_script_rejects_the_wrong_arguments() -> None:
    for args in ((), ("v0.2.0",), ("--keys",), ("--keys", "--x"), ("--keys", "main", "x"), ("--other", "main")):
        run = subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)
        assert run.returncode == 2


# --- the key in use and a standby ---------------------------------------------------


def _standby(*entries: dict[str, Any], previous: tuple[dict[str, Any], ...] | None = None) -> list[str]:
    problems: list[str] = RELEASE.standby_problems(_keys(*entries), None if previous is None else _keys(*previous))
    return problems


def _without(entries: list[dict[str, Any]], key_id: str) -> tuple[dict[str, Any], ...]:
    return tuple(entry for entry in entries if entry["key_id"] != key_id)


def _moved(entries: list[dict[str, Any]], key_id: str, **status: Any) -> tuple[dict[str, Any], ...]:
    return tuple({**entry, **status} if entry["key_id"] == key_id else entry for entry in entries)


IN_USE = "iltero.example-run_statement-1"
FULL = _standby_keys()


def test_two_active_keys_for_each_purpose_pass() -> None:
    assert _standby(*FULL) == []
    assert _standby(*FULL, previous=tuple(FULL)) == []


def test_one_active_key_for_a_purpose_fails() -> None:
    assert _standby(*_without(FULL, IN_USE)) == [
        "server iltero.example has fewer than 2 active keys of purpose run_statement: "
        "each purpose lists the key in use and a standby"
    ]


def test_a_first_release_below_two_fails_even_after_a_revocation() -> None:
    assert _standby(*_moved(FULL, IN_USE, **REVOKED)) != []


@pytest.mark.parametrize("status", [RETIRED, REVOKED], ids=["retired", "revoked"])
def test_a_retired_or_revoked_key_does_not_count(status: dict[str, Any]) -> None:
    extra = _key(_generated_key("third"), key_id="iltero.example-run_statement-3", purpose="run_statement", **status)
    assert _standby(*FULL, extra) == []
    assert any("run_statement" in problem for problem in _standby(*_moved(FULL, IN_USE, **status)))


def test_a_second_server_is_checked_on_its_own() -> None:
    other = _standby_keys("other.example", ("run_statement",))
    problems = _standby(*FULL, *other)
    assert [problem.split(" has")[0] for problem in problems] == ["server other.example"] * 3
    assert _standby(*FULL, *_standby_keys("other.example")) == []


def test_a_revocation_only_release_below_two_passes() -> None:
    assert _standby(*_moved(FULL, IN_USE, **REVOKED), previous=tuple(FULL)) == []


def test_a_retirement_only_release_below_two_passes() -> None:
    assert _standby(*_moved(FULL, IN_USE, **RETIRED), previous=tuple(FULL)) == []


def test_a_release_that_adds_a_key_while_a_purpose_is_below_two_fails() -> None:
    below = _moved(FULL, IN_USE, **REVOKED)
    extra = _key(_generated_key("new"), key_id="iltero.example-run_list-3", purpose="run_list")
    problems = _standby(*below, extra, previous=below)
    assert problems == [
        "server iltero.example has fewer than 2 active keys of purpose run_statement: "
        "each purpose lists the key in use and a standby"
    ]


def test_a_release_that_adds_the_replacement_and_restores_two_passes() -> None:
    below = _moved(FULL, IN_USE, **REVOKED)
    replacement = _key(_generated_key("replacement"), key_id="iltero.example-run_statement-3", purpose="run_statement")
    assert _standby(*below, replacement, previous=below) == []


def test_an_empty_key_file_fails_in_a_release_and_passes_before_a_change_merges(repo: Repo) -> None:
    message = "the trusted signing keys name no server: a release lists Iltero's keys"
    repo.commit("0.2.0", standby=False)
    repo.git("tag", "v0.2.0")
    assert _release(repo, "v0.2.0") == [message]
    assert RELEASE.pending_key_problems(repo.path) == []


def test_a_working_tree_that_lists_a_key_is_checked_for_a_standby_before_it_merges(repo: Repo) -> None:
    repo.commit("0.2.0")
    repo.git("tag", "v0.2.0")
    assert RELEASE.pending_key_problems(repo.path) == []
    below = _moved(FULL, "iltero.example-run_list-1", **REVOKED)
    extra = _key(_generated_key("new"), key_id="iltero.example-run_statement-3", purpose="run_statement")
    (repo.path / RELEASE.TRUST_FILE).write_bytes(_file(*below, extra))
    problems = RELEASE.pending_key_problems(repo.path)
    assert any("purpose run_list" in problem and "fewer than 2 active keys" in problem for problem in problems)


# --- the closed lists a release shipped ---------------------------------------------


def test_a_release_that_removes_a_released_value_is_refused(repo: Repo) -> None:
    repo.commit("0.2.0", _key(), vocabularies={"a.Status": ["fail", "pass"], "a.Kind": ["x"]})
    repo.git("tag", "v0.2.0")
    repo.commit("0.3.0", _key(), vocabularies={"a.Status": ["pass"]})
    repo.git("tag", "v0.3.0")
    assert _release(repo, "v0.3.0") == [
        "a released value was removed from the shipped vocabularies: a.Status: fail",
        "a released value was removed from the shipped vocabularies: a.Kind: x",
    ]


def test_a_release_that_adds_a_value_or_a_list_is_accepted(repo: Repo) -> None:
    repo.commit("0.2.0", _key(), vocabularies={"a.Status": ["pass"]})
    repo.git("tag", "v0.2.0")
    repo.commit("0.3.0", _key(), vocabularies={"a.Status": ["fail", "pass"], "a.Kind": ["x"]})
    repo.git("tag", "v0.3.0")
    assert _release(repo, "v0.3.0") == []


def test_a_first_release_is_not_compared_with_the_shipped_vocabularies(repo: Repo) -> None:
    repo.commit("0.2.0", _key(), vocabularies={"a.Status": ["pass"]})
    repo.git("tag", "v0.2.0")
    assert _release(repo, "v0.2.0") == []


def test_a_release_without_the_shipped_vocabularies_file_is_refused_once_an_earlier_one_had_it(repo: Repo) -> None:
    repo.commit("0.2.0", _key(), vocabularies={"a.Status": ["pass"]})
    repo.git("tag", "v0.2.0")
    (repo.path / RELEASE.VOCABULARIES_FILE).unlink()
    repo.commit("0.3.0", _key())
    repo.git("tag", "v0.3.0")
    with pytest.raises(RELEASE.ReleaseError, match="missing at v0.3.0"):
        _release(repo, "v0.3.0")


def test_the_pin_file_the_release_check_compares_is_the_one_the_tests_read() -> None:
    assert (ROOT / RELEASE.VOCABULARIES_FILE).is_file()


def test_a_server_whose_keys_are_all_retired_is_not_asked_for_a_standby() -> None:
    old = _standby_keys("old.example")
    retired = tuple({**key, **RETIRED} for key in old)
    new_server = _standby_keys("new.example")
    assert _standby(*retired, *new_server, previous=tuple(retired)) == []


def test_a_change_that_removes_a_shipped_value_is_refused_before_it_merges(repo: Repo) -> None:
    repo.commit("0.2.0", _key(), vocabularies={"a.Status": ["fail", "pass"]})
    repo.git("tag", "v0.2.0")
    assert RELEASE.pending_vocabulary_problems(repo.path) == []
    (repo.path / RELEASE.VOCABULARIES_FILE).write_text('{"vocabularies": {"a.Status": ["pass"]}}', encoding="utf-8")
    assert RELEASE.pending_vocabulary_problems(repo.path) == [
        "a released value was removed from the shipped vocabularies: a.Status: fail"
    ]


@pytest.mark.parametrize(
    "text",
    [
        "not json",
        "{}",
        '{"vocabularies": 3}',
        '{"vocabularies": {"a.Status": null}}',
        '{"vocabularies": {"a.Status": "fail pass"}}',
    ],
)
def test_a_shipped_vocabularies_file_that_is_not_one_is_refused_plainly(repo: Repo, text: str) -> None:
    repo.commit("0.2.0", _key(), vocabularies={"a.Status": ["pass"]})
    repo.git("tag", "v0.2.0")
    (repo.path / RELEASE.VOCABULARIES_FILE).write_text(text, encoding="utf-8")
    with pytest.raises(RELEASE.ReleaseError, match="is not a document with a vocabularies list"):
        RELEASE.pending_vocabulary_problems(repo.path)
