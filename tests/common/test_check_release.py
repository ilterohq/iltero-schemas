"""The release check: the tag is the declared, dated, highest version on main, and no
value or document an earlier release shipped is gone, and no such document changed under the same version."""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from iltero_schemas.assertions.paths import SHIPPED_IDS
from iltero_schemas.scanner_check_mappings.iac.paths import STARTER_MAPPING_ID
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


@pytest.mark.parametrize(
    "tag", ["0.2.0", "v0.2", "v0.2.0-rc1", "v0.2.0rc", "v0.2.0rc0", "v0.2.0rc01", "v0.2.0b1", "release"]
)
def test_only_a_version_tag_can_be_released(tag: str) -> None:
    with pytest.raises(RELEASE.ReleaseError, match="not a version tag"):
        RELEASE.version_of(tag)


# --- against a repository ---------------------------------------------------------


# A scanner pin that holds no release.
NO_RELEASES = b'{"programs": {}, "python_packages": {}}'
OPA_PINNED_IN_TIME = b'{"version": "1.23.1", "pinned_early_reason": null}'


def _document(version: str = "1.0.0", equal: str = "false", comment: str = "") -> str:
    return f'{comment}metadata:\n  version: "{version}"\nspec:\n  equal: {equal}\n'


class Repo:
    """A throwaway git repository holding just what the release check reads."""

    def __init__(self, path: Path) -> None:
        """A repository whose releases ship one document of each kind and an empty list of vocabularies, unless a test
        says otherwise."""
        self.path = path
        self.git("init", "-q", "-b", "main")
        for kind in RELEASE.DOCUMENT_FOLDERS:
            self.write_documents(kind, {"ILT.FIRST": _document()})
        shipped = path / RELEASE.VOCABULARIES_FILE
        shipped.parent.mkdir(parents=True)
        shipped.write_text('{"vocabularies": {}}', encoding="utf-8")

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
        documents: dict[str, dict[str, str]] | None = None,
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
        for kind, texts in (documents or {}).items():
            self.write_documents(kind, texts)
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", version)

    def write_documents(self, kind: str, texts: dict[str, str]) -> None:
        """Replace every document of ``kind`` with ``texts``, each by its id."""
        folder = self.path / RELEASE.DOCUMENT_FOLDERS[kind]
        shutil.rmtree(folder, ignore_errors=True)
        for document_id, text in texts.items():
            document = folder / "iac" / f"{document_id}.yaml"
            document.parent.mkdir(parents=True, exist_ok=True)
            # The same line endings on every system, so an unchanged document equals the committed one.
            document.write_text(text, encoding="utf-8", newline="\n")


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
    assert "v0.3.0, which is already published, is not in the history of v0.3.1" in problems


def test_a_lower_version_is_refused(repo: Repo) -> None:
    repo.commit("0.3.0")
    repo.git("tag", "v0.3.0")
    repo.commit("0.2.9")
    repo.git("tag", "v0.2.9")
    assert "v0.2.9 is not higher than v0.3.0, which is already published" in _release(repo, "v0.2.9")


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


@pytest.mark.parametrize("version", ["not a version", "0.2.0.post1", "0.2.0-rc1", "0.2.0b1", "0.2.0+local", "1!0.2.0"])
def test_only_a_version_or_a_release_candidate_is_accepted(repo: Repo, version: str) -> None:
    repo.commit("0.1.0")
    _change(repo, version)
    with pytest.raises(RELEASE.ReleaseError, match="does not declare a version X.Y.Z or X.Y.ZrcN"):
        RELEASE.lower_version_problems(repo.path, "main")


# --- release candidates -------------------------------------------------------------


def _candidate(repo: Repo, version: str, **shipped: Any) -> None:
    """Commit and tag a release candidate, whose changes the changelog lists as unreleased."""
    (repo.path / "CHANGELOG.md").write_text("# Changelog\n", encoding="utf-8")
    repo.commit(version, **shipped)
    (repo.path / "CHANGELOG.md").write_text("# Changelog\n\n## [Unreleased]\n\n- A change.\n", encoding="utf-8")
    repo.git("commit", "-q", "-a", "-m", "changelog")
    repo.git("tag", f"v{version}")


def test_versions_are_in_the_order_they_are_released() -> None:
    tags = ["v0.1.9", "v0.2.0rc1", "v0.2.0rc2", "v0.2.0rc10", "v0.2.0", "v0.2.1rc1", "v0.2.1"]
    assert sorted(reversed(tags), key=RELEASE.version_of) == tags
    assert [f"v{RELEASE.version_of(tag)}" for tag in tags] == tags


def test_candidates_and_then_their_release_are_accepted_in_order(repo: Repo) -> None:
    repo.commit("0.1.0")
    repo.git("tag", "v0.1.0")
    for version in ("0.2.0rc1", "0.2.0rc2"):
        _candidate(repo, version)
        assert _release(repo, f"v{version}") == []
    repo.commit("0.2.0")
    repo.git("tag", "v0.2.0")
    assert _release(repo, "v0.2.0") == []


def test_a_candidate_after_its_release_is_refused(repo: Repo) -> None:
    repo.commit("0.2.0")
    repo.git("tag", "v0.2.0")
    _candidate(repo, "0.2.0rc1")
    assert _release(repo, "v0.2.0rc1") == ["v0.2.0rc1 is not higher than v0.2.0, which is already published"]


@pytest.mark.parametrize("version", ["0.2.0rc1", "0.1.1"])
def test_a_version_lower_than_a_published_candidate_is_refused(repo: Repo, version: str) -> None:
    repo.commit("0.1.0")
    repo.git("tag", "v0.1.0")
    _candidate(repo, "0.2.0rc2")
    repo.commit(version)
    repo.git("tag", f"v{version}")
    assert f"v{version} is not higher than v0.2.0rc2, which is already published" in _release(repo, f"v{version}")


def test_a_version_without_a_published_candidate_in_its_history_is_refused(repo: Repo) -> None:
    repo.commit("0.1.0")
    repo.git("tag", "v0.1.0")
    _candidate(repo, "0.2.0rc1")
    repo.git("checkout", "-q", "-b", "side", "v0.1.0")
    repo.commit("0.2.0")
    repo.git("tag", "v0.2.0")
    problems = _release(repo, "v0.2.0")
    assert "v0.2.0rc1, which is already published, is not in the history of v0.2.0" in problems


@pytest.mark.parametrize(
    ("changelog", "listed"),
    [
        ("## [Unreleased]\n\n- A change.\n", True),
        ("## [Unreleased]\n\n### Changed\n\n- A change.\n\n## [0.1.0] - 2026-10-01\n", True),
        ("## [Unreleased]\n", False),
        ("## [Unreleased]\n\n## [0.1.0] - 2026-10-01\n\n- An earlier change.\n", False),
        ("## [0.1.0] - 2026-10-01\n\n- An earlier change.\n", False),
    ],
)
def test_a_candidate_lists_its_changes_as_unreleased(changelog: str, listed: bool) -> None:
    problems = RELEASE.version_problems("v0.2.0rc1", '[project]\nversion = "0.2.0rc1"\n', changelog)
    refusal = "CHANGELOG.md lists no change under '## [Unreleased]' for the release candidate"
    assert problems == ([] if listed else [refusal])


def test_what_only_a_candidate_shipped_may_change_but_not_what_a_release_did(repo: Repo) -> None:
    repo.commit("0.1.0", vocabularies={"a.Status": ["pass"]})
    repo.git("tag", "v0.1.0")
    _candidate(repo, "0.2.0rc1", vocabularies={"a.Status": ["pass", "tried"]})
    _candidate(repo, "0.2.0rc2", vocabularies={"a.Status": ["pass"]})
    assert _release(repo, "v0.2.0rc2") == []
    assert RELEASE.released_before_the_change(repo.path) == "v0.1.0"
    _candidate(repo, "0.2.0rc3", vocabularies={"a.Status": []})
    assert _release(repo, "v0.2.0rc3") == ["a released value was removed from the shipped vocabularies: a.Status: pass"]


def test_a_shipped_document_never_declares_a_candidate_version(repo: Repo) -> None:
    changed = {"ILT.FIRST": _document("1.1.0rc1", equal="true")}
    with pytest.raises(RELEASE.ReleaseError, match="does not declare a plain X.Y.Z version"):
        RELEASE.document_problems("assertion", "v0.1.0", {"ILT.FIRST": _document()}, changed)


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
    assert RELEASE.pending_vocabulary_problems(repo.path, RELEASE.released_before_the_change(repo.path)) == []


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
    assert RELEASE.pending_vocabulary_problems(repo.path, RELEASE.released_before_the_change(repo.path)) == []
    (repo.path / RELEASE.VOCABULARIES_FILE).write_text('{"vocabularies": {"a.Status": ["pass"]}}', encoding="utf-8")
    assert RELEASE.pending_vocabulary_problems(repo.path, RELEASE.released_before_the_change(repo.path)) == [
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
        RELEASE.pending_vocabulary_problems(repo.path, RELEASE.released_before_the_change(repo.path))


# --- the assertions and scanner check mappings a release shipped ----------------------


KINDS = ("assertion", "scanner check mapping")


@pytest.fixture(params=KINDS)
def kind(request: pytest.FixtureRequest) -> str:
    return str(request.param)


def test_every_kind_of_document_the_release_check_compares_is_tested() -> None:
    assert tuple(RELEASE.DOCUMENT_FOLDERS) == KINDS


def _pending(repo: Repo, kind: str, new: dict[str, str]) -> list[str]:
    """What the check says of a working tree holding ``new``, after a release that shipped ``ILT.A`` and ``ILT.B``."""
    repo.commit("0.2.0", documents={kind: {"ILT.A": _document("1.2.0"), "ILT.B": _document()}})
    repo.git("tag", "v0.2.0")
    repo.write_documents(kind, new)
    problems: list[str] = RELEASE.pending_document_problems(repo.path, "v0.2.0")
    return problems


def test_unchanged_and_added_documents_are_accepted(repo: Repo, kind: str) -> None:
    kept = {"ILT.A": _document("1.2.0", comment="# a note\n"), "ILT.B": _document()}
    assert _pending(repo, kind, {**kept, "ILT.C": _document()}) == []


def test_a_renamed_document_is_refused(repo: Repo, kind: str) -> None:
    assert _pending(repo, kind, {"ILT.A": _document("1.2.0"), "ILT.B2": _document()}) == [
        f"the released {kind} ILT.B was renamed or removed"
    ]


@pytest.mark.parametrize("version", ["1.2.0", "1.1.9"])
def test_a_changed_document_without_a_higher_version_is_refused(repo: Repo, kind: str, version: str) -> None:
    assert _pending(repo, kind, {"ILT.A": _document(version, equal="true"), "ILT.B": _document()}) == [
        f"the released {kind} ILT.A changed, so its version must be higher than 1.2.0"
    ]


def test_a_changed_document_with_a_higher_version_is_accepted(repo: Repo, kind: str) -> None:
    assert _pending(repo, kind, {"ILT.A": _document("1.10.0", equal="true"), "ILT.B": _document()}) == []


@pytest.mark.parametrize("text", ["metadata: {}\n", _document("1.3")])
def test_a_changed_document_that_declares_no_plain_version_is_refused(repo: Repo, kind: str, text: str) -> None:
    said = "the changed document of ILT.A does not declare a plain X.Y.Z version"
    with pytest.raises(RELEASE.ReleaseError, match=said):
        _pending(repo, kind, {"ILT.A": text, "ILT.B": _document()})


def test_a_changed_document_that_cannot_be_read_is_refused_with_the_reason(repo: Repo, kind: str) -> None:
    with pytest.raises(RELEASE.ReleaseError, match="the changed document of ILT.A cannot be read: .+"):
        _pending(repo, kind, {"ILT.A": "a: 1\na: 2\n", "ILT.B": _document()})


def test_a_released_document_that_can_no_longer_be_read_matters_only_once_it_changes(repo: Repo, kind: str) -> None:
    """A reader that grew stricter must not refuse every change because of a document no change can repair."""
    unreadable = "a: 1\na: 2\n"
    repo.commit("0.2.0", documents={kind: {"ILT.A": unreadable}})
    repo.git("tag", "v0.2.0")
    assert RELEASE.pending_document_problems(repo.path, "v0.2.0") == []
    repo.write_documents(kind, {"ILT.A": _document()})
    with pytest.raises(RELEASE.ReleaseError, match="the document of ILT.A at v0.2.0 cannot be read: .+"):
        RELEASE.pending_document_problems(repo.path, "v0.2.0")


def test_an_earlier_release_without_a_document_in_the_folder_is_refused(repo: Repo, kind: str) -> None:
    """Were the folder to move, the earlier release would hold nothing at its new place to compare with."""
    repo.commit("0.2.0", documents={kind: {}})
    repo.git("tag", "v0.2.0")
    said = f"no {kind} was found at v0.2.0 in {RELEASE.DOCUMENT_FOLDERS[kind]}"
    with pytest.raises(RELEASE.ReleaseError, match=said):
        RELEASE.pending_document_problems(repo.path, "v0.2.0")


def test_a_change_is_refused_when_no_release_is_found_to_compare_with(repo: Repo) -> None:
    repo.commit("0.1.0")
    with pytest.raises(RELEASE.ReleaseError, match="no release tag was found in this history"):
        RELEASE.released_before_the_change(repo.path)
    repo.git("tag", "v0.1.0")
    assert RELEASE.released_before_the_change(repo.path) == "v0.1.0"


def test_a_git_error_is_never_read_as_no_earlier_release(repo: Repo, tmp_path_factory: pytest.TempPathFactory) -> None:
    repo.commit("0.1.0")
    repo.git("tag", "v0.1.0")
    with pytest.raises(RELEASE.ReleaseError, match="whether v0.1.0 is in the history of no-such-ref"):
        RELEASE.newest_release(repo.path, before=None, on="no-such-ref", include_candidates=True)
    with pytest.raises(RELEASE.ReleaseError, match="could not list the release tags"):
        RELEASE.newest_release(
            tmp_path_factory.mktemp("no_repository"), before=None, on="HEAD", include_candidates=True
        )


def test_a_release_is_compared_with_the_documents_of_the_one_before(repo: Repo, kind: str) -> None:
    repo.commit("0.2.0", documents={kind: {"ILT.A": _document(), "ILT.B": _document()}})
    repo.git("tag", "v0.2.0")
    repo.commit("0.3.0", documents={kind: {"ILT.A": _document(equal="true")}})
    repo.git("tag", "v0.3.0")
    assert _release(repo, "v0.3.0") == [
        f"the released {kind} ILT.A changed, so its version must be higher than 1.0.0",
        f"the released {kind} ILT.B was renamed or removed",
    ]


def test_the_documents_the_release_check_compares_are_the_ones_the_package_ships() -> None:
    found = {
        kind: {path.stem for path in (ROOT / folder).rglob("*.yaml")}
        for kind, folder in RELEASE.DOCUMENT_FOLDERS.items()
    }
    assert found == {"assertion": SHIPPED_IDS, "scanner check mapping": {STARTER_MAPPING_ID}}
