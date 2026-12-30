"""The pinned release watch: each pinned tool is compared with the newest release its maker published, the answers are
checked before they are used, and no test reaches the network."""

from __future__ import annotations

import copy
import http.client
import importlib.util
import io
import json
import sys
import urllib.error
import urllib.request
from collections.abc import Iterator
from contextlib import AbstractContextManager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import ModuleType
from typing import IO, Any

import pytest

from tests.conftest import ROOT

SCRIPT = ROOT / "scripts" / "check_pinned_releases.py"
NOW = datetime(2026, 12, 7, 6, 17, tzinfo=UTC)
LONG_AGO = "2026-01-01T00:00:00Z"
TOKEN = "token-for-the-tests"  # noqa: S105 - a value the tests make up


@pytest.fixture(name="script")
def _script(monkeypatch: pytest.MonkeyPatch) -> Iterator[ModuleType]:
    monkeypatch.syspath_prepend(str(ROOT / "scripts"))
    spec = importlib.util.spec_from_file_location("check_pinned_releases", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["check_pinned_releases"] = module
    spec.loader.exec_module(module)
    yield module
    del sys.modules["check_pinned_releases"]


def _pins(script: ModuleType) -> tuple[dict[str, Any], dict[str, Any]]:
    return json.loads(script.OPA_PIN_FILE.read_bytes()), json.loads(script.SCANNER_PIN_FILE.read_bytes())


class Upstream:
    """Answers the requests of the script from what a test says each maker published, and keeps the requests."""

    def __init__(self, script: ModuleType, newest: dict[str, str] | None = None, published: str = LONG_AGO) -> None:
        opa, scanner = _pins(script)
        self.versions = {tool.name: tool.version for tool in script.pinned_tools(opa, scanner)} | (newest or {})
        self.published = published
        self.requests: list[urllib.request.Request] = []
        self.override: dict[str, bytes] = {}

    def _answer(self, url: str) -> bytes:
        if url in self.override:
            return self.override[url]
        repositories = {
            "open-policy-agent/opa": "opa",
            "anchore/grype": "grype",
            "aquasecurity/trivy": "trivy",
        }
        for repository, name in repositories.items():
            if url == f"https://api.github.com/repos/{repository}/releases/latest":
                return json.dumps({"tag_name": f"v{self.versions[name]}", "published_at": self.published}).encode()
        if url == "https://pypi.org/pypi/checkov/json":
            return json.dumps(
                {
                    "releases": {
                        self.versions["checkov"]: [{"yanked": False, "upload_time_iso_8601": "2026-01-01T00:00:00.5Z"}],
                        "1.0.0": [{"yanked": False, "upload_time_iso_8601": "2020-01-01T00:00:00Z"}],
                    }
                }
            ).encode()
        raise AssertionError(f"unexpected request: {url}")

    def __call__(self, request: urllib.request.Request) -> AbstractContextManager[IO[bytes]]:
        self.requests.append(request)
        return io.BytesIO(self._answer(request.full_url))


def _run(script: ModuleType, upstream: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[int, str]:
    monkeypatch.setenv("GITHUB_TOKEN", TOKEN)
    target = tmp_path / "report.md"
    code = script.main(["check_pinned_releases.py", "--report", str(target)], open_url=upstream, now=NOW)
    return code, target.read_text(encoding="utf-8") if target.exists() else ""


def test_every_pinned_tool_has_an_upstream_to_compare_with(script: ModuleType) -> None:
    opa, scanner = _pins(script)
    assert {(tool.name, tool.source) for tool in script.pinned_tools(opa, scanner)} == {
        ("opa", "github"),
        ("grype", "github"),
        ("trivy", "github"),
        ("checkov", "pypi"),
    }
    package = copy.deepcopy(scanner)
    package["python_packages"]["another"] = package["python_packages"]["checkov"]
    with pytest.raises(script.ReleaseCheckError, match="no upstream is known"):
        script.pinned_tools(opa, package)
    program = copy.deepcopy(scanner)
    program["programs"]["another"] = {"version": "1.0.0", "signature": {"source_repository": "https://example.com/a/b"}}
    with pytest.raises(script.ReleaseCheckError, match="no GitHub repository"):
        script.pinned_tools(opa, program)


def test_a_pin_at_the_newest_release_reports_nothing_and_exits_zero(
    script: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    code, written = _run(script, Upstream(script), tmp_path, monkeypatch)
    assert code == 0
    assert "newer release" not in written and "older than the pin" not in written
    assert written.startswith("| Tool | Pinned | Newest release | Published (UTC) | Waiting period passed |")


def test_a_pin_older_than_the_newest_release_is_reported_and_exits_three(
    script: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    code, written = _run(script, Upstream(script, {"trivy": "99.0.0"}), tmp_path, monkeypatch)
    assert code == 3
    assert "trivy: a newer release exists than the pin." in written
    assert "| trivy |" in written and "| 99.0.0 |" in written


def test_an_upstream_latest_older_than_the_pin_is_reported_and_never_as_up_to_date(
    script: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    code, written = _run(script, Upstream(script, {"grype": "0.0.1"}), tmp_path, monkeypatch)
    assert code == 3
    assert "grype: the newest release is older than the pin." in written
    assert "up to date" not in written


def test_versions_compare_as_numbers_not_as_text(script: ModuleType) -> None:
    assert script.version_tuple("1.10.0") > script.version_tuple("1.9.0")
    assert script.version_tuple("0.122.1") < script.version_tuple("0.200.0")


def test_a_newest_release_inside_the_waiting_period_is_reported_as_not_yet_past_it(
    script: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    recent = (NOW - timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ")
    _, written = _run(script, Upstream(script, published=recent), tmp_path, monkeypatch)
    row = next(line for line in written.splitlines() if line.startswith("| opa |"))
    assert row.endswith("| no |")
    _, written = _run(script, Upstream(script), tmp_path, monkeypatch)
    row = next(line for line in written.splitlines() if line.startswith("| opa |"))
    assert row.endswith("| yes |")


@pytest.mark.parametrize(
    "version", ["1.2.3\n", "1" * 100 + ".0", "v1", "1.2.3-rc1", "latest", "1.2.3.4.5", "", None, 3]
)
def test_an_upstream_version_that_is_not_a_plain_version_is_refused(script: ModuleType, version: Any) -> None:
    with pytest.raises(script.ReleaseCheckError):
        script.checked_version(version, "the answer")


@pytest.mark.parametrize(
    "value",
    ["2026-12-01T00:00:00+00:00", "2026-12-01 00:00:00Z", "2026-12-01T00:00:00Z\n", "2026-13-01T00:00:00Z", None],
)
def test_an_upstream_time_that_is_not_a_utc_time_is_refused(script: ModuleType, value: Any) -> None:
    with pytest.raises(script.ReleaseCheckError):
        script.checked_time(value, script._GITHUB_TIME, "the answer")


def test_a_yanked_or_prerelease_package_version_is_not_the_newest(script: ModuleType) -> None:
    upstream = Upstream(script)
    files = [{"yanked": False, "upload_time_iso_8601": "2026-01-01T00:00:00Z"}]
    upstream.override["https://pypi.org/pypi/checkov/json"] = json.dumps(
        {
            "releases": {
                "3.4.3": files,
                "3.4.4": [{"yanked": True, "upload_time_iso_8601": "2026-01-02T00:00:00Z"}],
                "3.5.0rc1": files,
                "3.5.0.dev1": files,
                "3.4.10": files,
            }
        }
    ).encode()
    newest = script.pypi_newest("checkov", TOKEN, open_url=upstream)
    assert newest.version == "3.4.10"


def test_the_token_goes_only_to_the_github_api_and_is_not_kept_on_a_redirect(script: ModuleType) -> None:
    github = script.release_request("https://api.github.com/repos/anchore/grype/releases/latest", TOKEN)
    assert "Authorization" not in github.headers
    assert dict(github.unredirected_hdrs) == {"Authorization": f"Bearer {TOKEN}"}
    pypi = script.release_request("https://pypi.org/pypi/checkov/json", TOKEN)
    assert pypi.unredirected_hdrs == {} and TOKEN not in str(pypi.header_items())
    followed = script.SameHostRedirects().redirect_request(
        github, io.BytesIO(), 302, "Found", {}, "https://api.github.com/other"
    )
    assert followed is not None and followed.unredirected_hdrs == {} and followed.get_header("Authorization") is None
    with pytest.raises(script.ReleaseCheckError):
        script.release_request("https://example.com/", TOKEN)
    with pytest.raises(script.ReleaseCheckError):
        script.release_request("http://api.github.com/", TOKEN)


@pytest.mark.parametrize(
    "target",
    ["https://evil.example/x", "http://api.github.com/x", "https://api.github.com:8443/x", "https://github.com/x"],
)
def test_a_redirect_to_another_host_is_refused(script: ModuleType, target: str) -> None:
    request = script.release_request("https://api.github.com/repos/anchore/grype/releases/latest", TOKEN)
    with pytest.raises(script.ReleaseCheckError, match="redirected to another host"):
        script.SameHostRedirects().redirect_request(request, io.BytesIO(), 302, "Found", {}, target)


def test_an_answer_larger_than_the_cap_is_refused(script: ModuleType) -> None:
    upstream = Upstream(script)
    url = "https://api.github.com/repos/anchore/grype/releases/latest"
    answer = upstream._answer(url)
    assert script.fetch_json(url, TOKEN, open_url=upstream, limit=len(answer))
    with pytest.raises(script.ReleaseCheckError, match="larger than"):
        script.fetch_json(url, TOKEN, open_url=upstream, limit=len(answer) - 1)
    assert script.MAX_RELEASE_ANSWER_BYTES >= 1024 * 1024


def test_the_report_holds_only_checked_versions_and_times(
    script: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    upstream = Upstream(script)
    upstream.override["https://api.github.com/repos/anchore/grype/releases/latest"] = json.dumps(
        {"tag_name": "v9.9.9\n[click here](https://example.com)", "published_at": LONG_AGO}
    ).encode()
    code, written = _run(script, upstream, tmp_path, monkeypatch)
    assert code == 4 and "example.com" not in written and "| grype |" not in written
    clean, text = _run(script, Upstream(script), tmp_path, monkeypatch)
    assert clean == 0 and "example.com" not in text


@pytest.mark.parametrize("token", [None, "", " padded "])
def test_a_missing_token_is_an_error_and_nothing_is_requested(
    script: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, token: str | None
) -> None:
    upstream = Upstream(script)
    if token is None:
        monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    else:
        monkeypatch.setenv("GITHUB_TOKEN", token)
    target = tmp_path / "report.md"
    code = script.main(["check_pinned_releases.py", "--report", str(target)], open_url=upstream, now=NOW)
    assert code == 1 and upstream.requests == [] and not target.exists()


@pytest.mark.parametrize("error", [OSError("no route"), http.client.IncompleteRead(b"")])
def test_a_failed_request_is_named_for_each_tool_and_exits_four(
    script: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    def failing(request: urllib.request.Request) -> AbstractContextManager[IO[bytes]]:
        raise error

    monkeypatch.setenv("GITHUB_TOKEN", TOKEN)
    target = tmp_path / "report.md"
    code = script.main(["check_pinned_releases.py", "--report", str(target)], open_url=failing, now=NOW)
    written = target.read_text(encoding="utf-8")
    assert code == 4
    for name in ("opa", "grype", "trivy", "checkov"):
        assert f"{name}: its newest release could not be read, see the run." in written


def _refusing(upstream: Upstream, refused: str, code: int, *, without_a_token_too: bool = False) -> Any:
    def open_url(request: urllib.request.Request) -> AbstractContextManager[IO[bytes]]:
        if refused in request.full_url and (without_a_token_too or request.unredirected_hdrs):
            upstream.requests.append(request)
            raise urllib.error.HTTPError(request.full_url, code, "refused", request.headers, None)  # type: ignore[arg-type]
        return upstream(request)

    return open_url


def test_a_request_github_refuses_with_its_token_is_made_once_more_without_it(
    script: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    upstream = Upstream(script)
    code, _ = _run(script, _refusing(upstream, "aquasecurity/trivy", 403), tmp_path, monkeypatch)
    assert code == 0
    trivy = [request for request in upstream.requests if "aquasecurity/trivy" in request.full_url]
    assert [bool(request.unredirected_hdrs) for request in trivy] == [True, False]
    assert TOKEN not in str(trivy[1].header_items())


@pytest.mark.parametrize(("status", "requests"), [(403, 2), (404, 1), (500, 1)])
def test_a_refused_request_names_its_http_status(
    script: ModuleType,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    status: int,
    requests: int,
) -> None:
    upstream = Upstream(script)
    refusing = _refusing(upstream, "aquasecurity/trivy", status, without_a_token_too=True)
    code, _ = _run(script, refusing, tmp_path, monkeypatch)
    assert code == 4
    assert f"the request failed with HTTP status {status}" in capsys.readouterr().err
    assert sum("aquasecurity/trivy" in request.full_url for request in upstream.requests) == requests


def test_a_tool_whose_release_cannot_be_read_does_not_hide_the_others(
    script: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    refusing = _refusing(Upstream(script, {"grype": "99.0.0"}), "aquasecurity/trivy", 500)
    code, written = _run(script, refusing, tmp_path, monkeypatch)
    assert code == 4
    assert "grype: a newer release exists than the pin." in written and "| checkov |" in written
    assert "| trivy |" not in written and "trivy: its newest release could not be read" in written


def test_only_a_request_to_github_is_made_again_without_the_token(
    script: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    upstream = Upstream(script)
    code, _ = _run(script, _refusing(upstream, "pypi.org", 403, without_a_token_too=True), tmp_path, monkeypatch)
    assert code == 4
    assert sum("pypi.org" in request.full_url for request in upstream.requests) == 1


def test_a_usage_error_exits_two(script: ModuleType, tmp_path: Path) -> None:
    with pytest.raises(SystemExit) as raised:
        script.main(["check_pinned_releases.py"], open_url=Upstream(script), now=NOW)
    assert raised.value.code == 2


def test_a_pin_file_that_lacks_a_section_is_an_error_and_never_skipped(
    script: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    upstream = Upstream(script)
    _, scanner = _pins(script)
    del scanner["programs"]
    pin = tmp_path / "PIN.json"
    pin.write_text(json.dumps(scanner), encoding="utf-8")
    monkeypatch.setattr(script, "SCANNER_PIN_FILE", pin)
    code, written = _run(script, upstream, tmp_path, monkeypatch)
    assert code == 1 and written == "" and upstream.requests == []


def _check_opa_time(
    script: ModuleType, monkeypatch: pytest.MonkeyPatch, answer: dict[str, Any] | None = None
) -> tuple[int, Upstream]:
    """The exit code of ``--opa-published-at`` when GitHub gives the pin's own values, changed by ``answer``."""
    pin = _pins(script)[0]
    upstream = Upstream(script)
    given = {"tag_name": pin["release_tag"], "published_at": pin["published_at"], **(answer or {})}
    url = f"https://api.github.com/repos/open-policy-agent/opa/releases/tags/{pin['release_tag']}"
    upstream.override[url] = json.dumps(given).encode()
    monkeypatch.setenv("GITHUB_TOKEN", TOKEN)
    code = script.main(["check_pinned_releases.py", "--opa-published-at"], open_url=upstream, now=NOW)
    return code, upstream


def test_an_opa_pin_with_the_time_github_gives_passes_after_one_request(
    script: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    code, upstream = _check_opa_time(script, monkeypatch)
    assert (code, len(upstream.requests)) == (0, 1)


@pytest.mark.parametrize(
    ("answer", "message"),
    [
        ({"published_at": "2026-12-20T00:00:00Z"}, "but GitHub says 2026-12-20T00:00:00Z"),
        ({"tag_name": "v9.9.9"}, "GitHub answered with OPA 9.9.9, not the pinned"),
        ({"published_at": None}, "published_at: not a UTC time"),
    ],
    ids=["another time", "another release", "no time"],
)
def test_an_opa_pin_github_does_not_confirm_is_an_error(
    script: ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    answer: dict[str, Any],
    message: str,
) -> None:
    code, _ = _check_opa_time(script, monkeypatch, answer)
    assert code == 1
    assert message in capsys.readouterr().err


def test_an_opa_pin_whose_release_tag_is_not_its_version_is_refused(script: ModuleType) -> None:
    pin = {**_pins(script)[0], "release_tag": "v0.0.1"}
    with pytest.raises(script.ReleaseCheckError, match="release_tag is not the letter v followed by its version"):
        script.check_opa_published_at(pin, TOKEN, open_url=Upstream(script))


def test_a_report_and_the_opa_time_are_not_asked_for_together(script: ModuleType, tmp_path: Path) -> None:
    arguments = ["check_pinned_releases.py", "--opa-published-at", "--report", str(tmp_path / "report.md")]
    with pytest.raises(SystemExit) as refused:
        script.main(arguments, open_url=Upstream(script), now=NOW)
    assert refused.value.code == 2
