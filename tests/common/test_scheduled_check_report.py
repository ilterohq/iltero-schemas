"""The issue of the scheduled check: what its text holds, and when the workflow opens, comments on or closes it. The
audit and issue steps of the workflow are run as they are, with stand-ins for the programs that reach the network."""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import yaml

from tests.conftest import ROOT

SCRIPT = ROOT / "scripts" / "scheduled_check_report.py"
WORKFLOW = ROOT / ".github" / "workflows" / "scheduled-checks.yml"
RUN_URL = "https://github.com/ilterohq/iltero-schemas/actions/runs/1"


def _found(*rows: tuple[str, str, str]) -> str:
    """What pip-audit writes as JSON for one clean package and a package for each of ``rows``."""
    packages = [{"name": "clean", "version": "1.0", "vulns": []}]
    packages += [{"name": name, "version": version, "vulns": [{"id": found}]} for name, version, found in rows]  # type: ignore[list-item]
    return json.dumps({"dependencies": packages, "fixes": []})


CLEAN = _found()
AUDIT = _found(("orjson", "3.13.0", "PYSEC-2026-4404"), ("asteval", "1.0.6", "GHSA-9w56-46f6-3qhx"))
NOT_FINISHED = "Part of the dependency audit did not finish"
linux_step = pytest.mark.skipif(sys.platform == "win32", reason="the workflow's steps run on Linux only")


@pytest.fixture(name="releases_script")
def _releases_script(monkeypatch: pytest.MonkeyPatch) -> Iterator[ModuleType]:
    monkeypatch.syspath_prepend(str(ROOT / "scripts"))
    spec = importlib.util.spec_from_file_location("releases_for_report", ROOT / "scripts" / "check_pinned_releases.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, "releases_for_report", module)
    spec.loader.exec_module(module)
    yield module


def _table(script: ModuleType, *, newest: str = "0.77.0", day: int = 1, passed: bool = True) -> str:
    """The table the release comparison writes for one tool that is behind."""
    tool = script.PinnedTool("trivy", "0.76.2", "github", "aquasecurity/trivy")
    release = script.PublishedRelease(newest, datetime(2026, 12, day, tzinfo=UTC))
    return str(script.report([script.Comparison(tool, release, passed)]))


def _text(tmp_path: Path, audits: dict[str, str], *, releases: str = "", code: int = 0, finished: bool = True) -> str:
    folder = tmp_path / "audits"
    shutil.rmtree(folder, ignore_errors=True)
    folder.mkdir()
    for name, found in audits.items():
        (folder / f"{name}.json").write_text(found, encoding="utf-8")
        (folder / f"{name}.code").write_text("0\n" if found == CLEAN else "1\n", encoding="utf-8")
    if finished:
        (folder / "finished").touch()
    return _report(tmp_path, folder, releases=releases, code=code)


def _report(tmp_path: Path, folder: Path, *, releases: str = "", code: int = 0) -> str:
    table, output = tmp_path / "releases.md", tmp_path / "issue.md"
    table.write_text(releases, encoding="utf-8")
    arguments = ["--releases", str(table), "--releases-code", str(code), "--audits", str(folder)]
    arguments += ["--run-url", RUN_URL, "--output", str(output)]
    subprocess.run([sys.executable, "-I", str(SCRIPT), *arguments], check=True)  # noqa: S603
    return output.read_text(encoding="utf-8")


def _marker(text: str) -> str:
    return text.strip().splitlines()[-1]


def test_nothing_is_written_when_nothing_is_found(tmp_path: Path) -> None:
    assert _text(tmp_path, {"one": CLEAN, "two": CLEAN}) == ""


def test_the_issue_lists_each_vulnerability_once_and_the_newer_releases(
    tmp_path: Path, releases_script: ModuleType
) -> None:
    text = _text(tmp_path, {"one": AUDIT, "two": AUDIT}, releases=_table(releases_script), code=3)
    assert text.count("| asteval | 1.0.6 | GHSA-9w56-46f6-3qhx |") == 1
    assert "| orjson | 3.13.0 | PYSEC-2026-4404 |" in text and NOT_FINISHED not in text
    assert "| trivy | 0.76.2 | 0.77.0 |" in text and f"Run: {RUN_URL}" in text


def test_a_vulnerability_is_listed_whatever_database_names_it(tmp_path: Path) -> None:
    assert "| a | 1.0 | MAL-2026-12 |" in _text(tmp_path, {"one": _found(("a", "1.0", "MAL-2026-12"))})


@pytest.mark.parametrize("code", [1, 2])
def test_a_release_comparison_that_failed_does_not_hide_the_vulnerabilities(tmp_path: Path, code: int) -> None:
    text = _text(tmp_path, {"one": AUDIT}, code=code)
    assert "could not be compared with their newest releases" in text and "PYSEC-2026-4404" in text


def test_the_table_is_shown_when_one_tool_could_not_be_compared(tmp_path: Path, releases_script: ModuleType) -> None:
    text = _text(tmp_path, {"one": CLEAN}, releases=_table(releases_script), code=4)
    assert "| trivy | 0.76.2 | 0.77.0 |" in text


@pytest.mark.parametrize(
    "unexpected",
    [
        "",
        "[]",
        '{"dependencies": [{"name": "a", "skip_reason": "not on PyPI"}]}',
        _found(("a", "1.0", "@someone [x](https://example.com)")),
    ],
)
def test_an_audit_with_an_unexpected_result_is_said_beside_the_vulnerabilities_of_another(
    tmp_path: Path, unexpected: str
) -> None:
    text = _text(tmp_path, {"one": AUDIT, "two": unexpected})
    assert NOT_FINISHED in text and "PYSEC-2026-4404" in text
    assert "someone" not in text and "example.com" not in text


def test_an_unexpected_value_never_hides_the_other_vulnerabilities_of_its_list(tmp_path: Path) -> None:
    text = _text(tmp_path, {"one": _found(("a", "1.0", "PYSEC-1"), ("@someone", "1.0", "PYSEC-2"))})
    assert "| a | 1.0 | PYSEC-1 |" in text and NOT_FINISHED in text and "someone" not in text


@pytest.mark.parametrize(("found", "code"), [('{"dependencies": []}', "0"), (CLEAN, "1"), (AUDIT, "0")])
def test_an_audit_of_nothing_or_with_an_exit_code_that_does_not_fit_did_not_finish(
    tmp_path: Path, found: str, code: str
) -> None:
    (tmp_path / "one.json").write_text(found, encoding="utf-8")
    (tmp_path / "one.code").write_text(code, encoding="utf-8")
    (tmp_path / "finished").touch()
    text = _report(tmp_path, tmp_path)
    assert NOT_FINISHED in text and ("PYSEC-2026-4404" in text) == (found == AUDIT)


def test_an_audit_that_stopped_before_its_last_list_is_said(tmp_path: Path) -> None:
    assert NOT_FINISHED in _text(tmp_path, {"one": CLEAN}, finished=False)
    assert NOT_FINISHED in _report(tmp_path, tmp_path / "a folder that was never made")


def test_the_marker_changes_only_when_a_finding_does(tmp_path: Path, releases_script: ModuleType) -> None:
    def marker(releases: str, audit: str = AUDIT) -> str:
        return _marker(_text(tmp_path, {"one": audit}, releases=releases, code=3))

    first = marker(_table(releases_script))
    assert marker(_table(releases_script, newest="0.78.0", day=20)) == first
    assert marker(_table(releases_script, passed=False)) != first
    assert marker(_table(releases_script), _found(("ecdsa", "0.19.2", "PYSEC-2026-1325"))) != first


def _step(job: str, name: str) -> str:
    steps: list[dict[str, Any]] = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"][job]["steps"]
    (step,) = [step for step in steps if name in (step.get("id"), step.get("name"))]
    return str(step["run"])


def _run_step(tmp_path: Path, step: str, programs: dict[str, str], environment: dict[str, str]) -> None:
    """Run a step of the workflow the way GitHub does, with ``programs`` (Python source) before the real ones."""
    folder = tmp_path / "bin"
    folder.mkdir(exist_ok=True)
    for name, source in programs.items():
        (folder / name).write_text(f"#!{sys.executable}\nimport json, os, sys\n{source}", encoding="utf-8")
        (folder / name).chmod(0o755)
    bash = shutil.which("bash")
    assert bash is not None
    command = [bash, "--noprofile", "--norc", "-eo", "pipefail", "-c", step]
    path = f"{folder}{os.pathsep}{os.environ['PATH']}"
    subprocess.run(command, check=True, env={"PATH": path, **environment})  # noqa: S603


@linux_step
def test_the_audit_step_audits_every_list_and_keeps_what_each_one_gave(tmp_path: Path) -> None:
    locks = tmp_path / "locks"
    locks.mkdir()
    (locks / "a.txt").write_text("asteval==1.0.6 --hash=sha256:00\norjson==3.13.0 --hash=sha256:01\n", encoding="utf-8")
    (locks / "b.txt").write_text("asteval==1.0.6 --hash=sha256:02\norjson==3.14.0 --hash=sha256:03\n", encoding="utf-8")
    programs = {
        "pdm": "open(sys.argv[sys.argv.index('--output') + 1], 'w').write('broken==1.0\\n')\n",
        "pip-audit": "text = open(sys.argv[-1]).read()\n"
        "output = sys.argv.index('--output') + 1\n"
        "name = os.path.basename(sys.argv[output])\n"
        "options = [*sys.argv[1:output - 1], name]\n"
        "open(os.environ['RUNNER_TEMP'] + '/options', 'a').write(' '.join(options) + '\\n')\n"
        "if 'broken' in text: sys.exit(1)\n"
        "found = 'asteval' in text\n"
        "open(sys.argv[output], 'w').write(os.environ['FOUND' if found else 'CLEAN'])\n"
        "sys.exit(int(found))\n",
    }
    environment = {"RUNNER_TEMP": str(tmp_path), "LOCKS": str(locks), "FOUND": AUDIT, "CLEAN": CLEAN}
    _run_step(tmp_path, _step("check", "audit"), programs, environment)
    kept = {path.name: path.read_text(encoding="utf-8") for path in (tmp_path / "audits").iterdir()}
    assert kept == {
        "pdm-lock.code": "1\n",
        "checkov-1.json": AUDIT,
        "checkov-1.code": "1\n",
        "checkov-2.json": CLEAN,
        "checkov-2.code": "0\n",
        "finished": "",
    }
    assert (tmp_path / "options").read_text(encoding="utf-8").splitlines() == [
        "--strict --disable-pip --no-deps --format json --desc off checkov-1.json",
        "--strict --disable-pip --no-deps --format json --desc off checkov-2.json",
        "--strict --disable-pip --require-hashes --format json --desc off pdm-lock.json",
    ]
    text = _report(tmp_path, tmp_path / "audits")
    assert NOT_FINISHED in text and "| asteval | 1.0.6 |" in text


class Issue:
    """The one issue of the scheduled check, changed by the workflow's step through a stand-in for ``gh``."""

    def __init__(self, tmp_path: Path) -> None:
        self.tmp_path = tmp_path
        self.body: str | None = None

    def after(self, report: str, check: str = "success", result: str | None = None) -> list[str]:
        """The commands the step runs for ``report``; ``body`` is then the text of the open issue. ``result`` is what
        the report step gives for this report, unless a test names another one."""
        calls = self.tmp_path / "calls"
        calls.write_text("", encoding="utf-8")
        gh = (
            "name = sys.argv[2]\n"
            "text = sys.stdin.read() if name in ('edit', 'create') else ''\n"
            "open(os.environ['CALLS'], 'a').write(json.dumps([name, text]) + '\\n')\n"
            "if name == 'list' and os.environ['OPEN'] == 'yes': print(7)\n"
            "if name == 'view': print(os.environ['BODY'])\n"
        )
        environment = {
            "CALLS": str(calls),
            "OPEN": "no" if self.body is None else "yes",
            "BODY": self.body or "",
            "CHECK_RESULT": check,
            "RESULT": result if result is not None else "findings" if report else "clean",
            "REPORT": report.strip(),
            "RUN_URL": RUN_URL,
            "TITLE": "title",
        }
        _run_step(self.tmp_path, _step("issue", "Write the issue"), {"gh": gh}, environment)
        made = [json.loads(line) for line in calls.read_text(encoding="utf-8").splitlines()]
        for name, text in made:
            if name in ("edit", "create"):
                self.body = text
            elif name == "close":
                self.body = None
        return [name for name, _ in made if name not in ("list", "view")]


@linux_step
def test_the_workflow_comments_on_the_open_issue_only_when_the_findings_changed(
    tmp_path: Path, releases_script: ModuleType
) -> None:
    issue = Issue(tmp_path)
    first = _text(tmp_path, {"one": AUDIT})
    changed = _text(tmp_path, {"one": AUDIT}, releases=_table(releases_script), code=3)
    assert issue.after(first) == ["create"]
    assert issue.body is not None and issue.body.strip() == first.strip()
    assert issue.after(first) == ["edit"]
    assert issue.after(changed) == ["comment", "edit"]
    assert issue.body.strip() == changed.strip()


@linux_step
def test_the_workflow_closes_the_issue_when_nothing_is_found_and_opens_a_new_one_later(tmp_path: Path) -> None:
    issue = Issue(tmp_path)
    found = _text(tmp_path, {"one": AUDIT})
    assert issue.after("") == []
    assert issue.after(found) == ["create"]
    assert issue.after("") == ["close"]
    assert issue.after(found) == ["create"]


UNFINISHED = [("", "failure", ""), ("", "cancelled", ""), ("", "success", ""), ("", "success", "findings")]


@linux_step
@pytest.mark.parametrize(("report", "check", "result"), UNFINISHED)
def test_a_check_that_did_not_finish_keeps_the_findings_and_is_said_once(
    tmp_path: Path, report: str, check: str, result: str
) -> None:
    issue = Issue(tmp_path)
    found = _text(tmp_path, {"one": AUDIT})
    assert issue.after(found) == ["create"]
    assert issue.after(report, check, result) == ["comment", "edit"]
    assert issue.body is not None and found.strip() in issue.body
    assert issue.after(report, check, result) == []
    assert issue.after(found) == ["edit"]
    assert issue.body.strip() == found.strip()


@linux_step
@pytest.mark.parametrize(("report", "check", "result"), UNFINISHED)
def test_a_check_that_did_not_finish_opens_an_issue_when_none_is_open(
    tmp_path: Path, report: str, check: str, result: str
) -> None:
    issue = Issue(tmp_path)
    assert issue.after(report, check, result) == ["create"]
    assert issue.body is not None and "could not run to the end" in issue.body
    assert issue.after(report, check, result) == []


@linux_step
@pytest.mark.parametrize(("audit", "result"), [(CLEAN, "clean"), (AUDIT, "findings")])
def test_the_report_step_names_its_result_and_the_issue_job_reads_it(tmp_path: Path, audit: str, result: str) -> None:
    text = _text(tmp_path, {"one": audit})
    output = tmp_path / "output"
    programs = {"python": "os.execv(sys.executable, [sys.executable, *sys.argv[1:]])\n"}
    environment = {"RUNNER_TEMP": str(tmp_path), "GITHUB_OUTPUT": str(output), "RELEASES_RC": "0", "RUN_URL": RUN_URL}
    _run_step(tmp_path, _step("check", "report"), programs, environment)
    first, opening, *rest = output.read_text(encoding="utf-8").splitlines()
    assert first == f"result={result}" and opening.startswith("report<<")
    assert "\n".join(rest[:-1]).strip() == text.strip() and rest[-1] == opening.removeprefix("report<<")
    jobs = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]
    read = jobs["issue"]["steps"][0]["env"]
    for name in ("report", "result"):
        assert jobs["check"]["outputs"][name] == f"${{{{ steps.report.outputs.{name} }}}}"
        assert read[name.upper()] == f"${{{{ needs.check.outputs.{name} }}}}"


def test_the_issue_job_runs_after_every_check_but_a_skipped_one() -> None:
    condition = str(yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]["issue"]["if"])
    assert condition.startswith("always() && needs.check.result != 'skipped' &&")
