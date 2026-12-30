"""The release check: the tag is the declared, dated, highest version on main, and no
value an earlier release shipped is gone."""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

from tests.conftest import ROOT
from tests.shipped_vocabularies import CATEGORY_TABLES_KEY

SCRIPT = ROOT / "scripts" / "check_release.py"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check_release", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


RELEASE = _load()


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

    def commit(
        self,
        version: str,
        *,
        dated: bool = True,
        pin: bytes = NO_RELEASES,
        opa_pin: bytes = OPA_PINNED_IN_TIME,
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
    repo.commit("0.2.0")
    repo.git("tag", "v0.2.0")
    assert _release(repo, "v0.2.0") == []


def test_a_release_whose_scanner_pin_holds_a_release_pinned_early_is_refused(repo: Repo) -> None:
    program = '{"grype": {"version": "0.122.1", "pinned_early_reason": "a fix"}}'
    early = f'{{"programs": {program}, "python_packages": {{}}}}'.encode()
    repo.commit("0.2.0", pin=early)
    repo.git("tag", "v0.2.0")
    assert _release(repo, "v0.2.0") == ["the scanner pin holds grype 0.122.1 pinned early (programs)"]
    repo.commit("0.3.0", pin=NO_RELEASES)
    repo.git("tag", "v0.3.0")
    assert _release(repo, "v0.3.0") == []


def test_a_release_whose_opa_pin_holds_a_release_pinned_early_is_refused(repo: Repo) -> None:
    repo.commit("0.2.0", opa_pin=b'{"version": "1.23.1", "pinned_early_reason": "a fix"}')
    repo.git("tag", "v0.2.0")
    assert _release(repo, "v0.2.0") == ["the OPA pin holds OPA 1.23.1 pinned early"]
    repo.commit("0.3.0")
    repo.git("tag", "v0.3.0")
    assert _release(repo, "v0.3.0") == []


def test_a_pin_that_names_its_early_reason_twice_is_refused() -> None:
    """The second, null reason must not hide the first."""
    twice = b'{"version": "1.23.1", "pinned_early_reason": "a fix", "pinned_early_reason": null}'
    with pytest.raises(ValueError, match="the OPA pin names each key once"):
        RELEASE.early_pin_problems(NO_RELEASES, twice)


def test_an_undated_release_is_refused(repo: Repo) -> None:
    repo.commit("0.2.0", dated=False)
    repo.git("tag", "v0.2.0")
    assert _release(repo, "v0.2.0") == ["CHANGELOG.md has no dated section '## [0.2.0] - YYYY-MM-DD'"]


def test_a_forward_release_after_another_passes(repo: Repo) -> None:
    repo.commit("0.2.0")
    repo.git("tag", "v0.2.0")
    repo.commit("0.3.0")
    repo.git("tag", "v0.3.0")
    assert _release(repo, "v0.3.0") == []


def test_a_release_off_main_is_refused(repo: Repo) -> None:
    repo.commit("0.2.0")
    repo.git("tag", "v0.2.0")
    repo.git("checkout", "-q", "-b", "side", "v0.2.0")
    repo.commit("0.3.0")
    repo.git("tag", "v0.3.0")
    assert "v0.3.0 is not on main" in _release(repo, "v0.3.0")


def test_a_release_is_compared_with_the_highest_earlier_release_not_the_nearest(repo: Repo) -> None:
    repo.commit("0.2.0")
    repo.git("tag", "v0.2.0")
    repo.commit("0.3.0")
    repo.git("tag", "v0.3.0")
    repo.git("checkout", "-q", "-b", "hotfix", "v0.2.0")
    repo.commit("0.3.1")
    repo.git("tag", "v0.3.1")
    problems = _release(repo, "v0.3.1")
    assert "the release v0.3.0 is not in the history of v0.3.1" in problems


def test_a_lower_version_is_refused(repo: Repo) -> None:
    repo.commit("0.3.0")
    repo.git("tag", "v0.3.0")
    repo.commit("0.2.9")
    repo.git("tag", "v0.2.9")
    assert "v0.2.9 is not higher than the release v0.3.0" in _release(repo, "v0.2.9")


def test_a_tag_that_is_not_a_plain_version_is_never_the_earlier_release(repo: Repo) -> None:
    repo.commit("0.2.0")
    repo.git("tag", "v0.2.0")
    repo.git("tag", "v9.0.0-rc1")
    repo.commit("0.3.0")
    repo.git("tag", "v0.3.0")
    assert _release(repo, "v0.3.0") == []


def test_a_tag_that_never_reached_main_is_not_an_earlier_release(repo: Repo) -> None:
    repo.commit("0.2.0")
    repo.git("tag", "v0.2.0")
    repo.git("checkout", "-q", "-b", "pull-request", "v0.2.0")
    repo.commit("0.3.0")
    repo.git("tag", "v0.3.0")
    repo.git("checkout", "-q", "main")
    repo.commit("0.3.1")
    repo.git("tag", "v0.3.1")
    assert _release(repo, "v0.3.1") == []


def _change(repo: Repo, version: str) -> None:
    """A change on a branch off ``main``, left in the working tree as a pull request's checkout would be."""
    repo.git("checkout", "-q", "-b", "change")
    repo.commit(version)


def test_a_change_that_keeps_or_raises_the_version_is_accepted(repo: Repo) -> None:
    repo.commit("0.1.0")
    repo.git("tag", "v0.1.0")
    _change(repo, "0.1.0")
    assert RELEASE.lower_version_problems(repo.path, "main") == []
    repo.commit("0.2.0")
    assert RELEASE.lower_version_problems(repo.path, "main") == []


def test_a_base_that_is_not_there_refuses(repo: Repo) -> None:
    repo.commit("0.1.0")
    with pytest.raises(RELEASE.ReleaseError, match="missing at no-such-branch"):
        RELEASE.lower_version_problems(repo.path, "no-such-branch")


def test_a_change_may_never_lower_the_version(repo: Repo) -> None:
    repo.commit("0.3.0")
    _change(repo, "0.2.0")
    assert RELEASE.lower_version_problems(repo.path, "main") == [
        "the version 0.2.0 is lower than 0.3.0, the version at main"
    ]


@pytest.mark.parametrize("version", ["not a version", "0.2.0.post1", "0.2.0rc1", "0.2.0+local", "1!0.2.0"])
def test_only_a_plain_version_is_accepted(repo: Repo, version: str) -> None:
    repo.commit("0.1.0")
    _change(repo, version)
    with pytest.raises(RELEASE.ReleaseError, match="does not declare a plain X.Y.Z version"):
        RELEASE.lower_version_problems(repo.path, "main")


def test_the_script_rejects_the_wrong_arguments() -> None:
    for args in ((), ("v0.2.0",), ("--change",), ("--change", "--x"), ("--change", "main", "x"), ("--other", "main")):
        run = subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)
        assert run.returncode == 2


# --- the closed lists a release shipped ---------------------------------------------


def test_a_release_that_removes_a_released_value_is_refused(repo: Repo) -> None:
    repo.commit("0.2.0", vocabularies={"a.Status": ["fail", "pass"], "a.Kind": ["x"]})
    repo.git("tag", "v0.2.0")
    repo.commit("0.3.0", vocabularies={"a.Status": ["pass"]})
    repo.git("tag", "v0.3.0")
    assert _release(repo, "v0.3.0") == [
        "a released value was removed from the shipped vocabularies: a.Status: fail",
        "a released value was removed from the shipped vocabularies: a.Kind: x",
    ]


def test_a_release_that_adds_a_value_or_a_list_is_accepted(repo: Repo) -> None:
    repo.commit("0.2.0", vocabularies={"a.Status": ["pass"]})
    repo.git("tag", "v0.2.0")
    repo.commit("0.3.0", vocabularies={"a.Status": ["fail", "pass"], "a.Kind": ["x"]})
    repo.git("tag", "v0.3.0")
    assert _release(repo, "v0.3.0") == []


def test_a_release_that_drops_the_table_of_resource_categories_it_replaces_is_refused(repo: Repo) -> None:
    replaced, replacing = "sha256:" + "1" * 64, "sha256:" + "2" * 64
    repo.commit("0.2.0", vocabularies={CATEGORY_TABLES_KEY: [replaced]})
    repo.git("tag", "v0.2.0")
    repo.commit("0.3.0", vocabularies={CATEGORY_TABLES_KEY: [replacing]})
    repo.git("tag", "v0.3.0")
    assert _release(repo, "v0.3.0") == [
        f"a released value was removed from the shipped vocabularies: {CATEGORY_TABLES_KEY}: {replaced}"
    ]
    repo.commit("0.3.1", vocabularies={CATEGORY_TABLES_KEY: [replaced, replacing]})
    assert RELEASE.pending_vocabulary_problems(repo.path) == []


def test_a_first_release_is_not_compared_with_the_shipped_vocabularies(repo: Repo) -> None:
    repo.commit("0.2.0", vocabularies={"a.Status": ["pass"]})
    repo.git("tag", "v0.2.0")
    assert _release(repo, "v0.2.0") == []


def test_a_release_without_the_shipped_vocabularies_file_is_refused_once_an_earlier_one_had_it(repo: Repo) -> None:
    repo.commit("0.2.0", vocabularies={"a.Status": ["pass"]})
    repo.git("tag", "v0.2.0")
    (repo.path / RELEASE.VOCABULARIES_FILE).unlink()
    repo.commit("0.3.0")
    repo.git("tag", "v0.3.0")
    with pytest.raises(RELEASE.ReleaseError, match="missing at v0.3.0"):
        _release(repo, "v0.3.0")


def test_the_pin_file_the_release_check_compares_is_the_one_the_tests_read() -> None:
    assert (ROOT / RELEASE.VOCABULARIES_FILE).is_file()


def test_a_change_that_removes_a_shipped_value_is_refused_before_it_merges(repo: Repo) -> None:
    repo.commit("0.2.0", vocabularies={"a.Status": ["fail", "pass"]})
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
    repo.commit("0.2.0", vocabularies={"a.Status": ["pass"]})
    repo.git("tag", "v0.2.0")
    (repo.path / RELEASE.VOCABULARIES_FILE).write_text(text, encoding="utf-8")
    with pytest.raises(RELEASE.ReleaseError, match="is not a document with a vocabularies list"):
        RELEASE.pending_vocabulary_problems(repo.path)
