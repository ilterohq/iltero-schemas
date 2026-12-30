"""Compare each pinned tool with the newest release its maker published, and write a Markdown table of the result. Or
check that the OPA pin gives the time GitHub says its release was published.

Usage: python scripts/check_pinned_releases.py --report PATH
       python scripts/check_pinned_releases.py --opa-published-at

The pins are read from ``opa/PIN.json`` (OPA) and ``scanners/common/PIN.json`` (Grype, Trivy and Checkov); no version is
written here. Grype's, Trivy's and OPA's newest release is the one their GitHub repository marks as the latest. Those
calls require the environment variable ``GITHUB_TOKEN``, which is sent to ``api.github.com`` only. A call GitHub refuses
with 403 is made once more without the token. Checkov's newest release is the highest plain version on PyPI that is not
withdrawn. A tool whose newest release cannot be read is named below the table, and the other tools are still compared.

The waiting period before a release may be pinned counts from ``published_at`` in the pin, so ``--opa-published-at``
compares it with the time GitHub gives for the release the pin names. It writes no report.

Exit codes: 0 when every pin is the newest release, or the time is GitHub's; 3 when a pin is not the newest release; 4
when the newest release of a tool could not be read (the report is written in all three cases); 1 on any other error,
such as a pin file this script refuses or a time that is not GitHub's; 2 on a usage error.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable, Mapping, Sequence
from contextlib import AbstractContextManager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any, Final, Literal

from fetch_opa import OPA_REPOSITORY

from iltero_schemas.pin_values import WAITING_PERIOD

SOURCE_ROOT: Final = Path(__file__).resolve().parent.parent / "src" / "iltero_schemas"
OPA_PIN_FILE: Final = SOURCE_ROOT / "opa" / "PIN.json"
SCANNER_PIN_FILE: Final = SOURCE_ROOT / "scanners" / "common" / "PIN.json"
GITHUB_API_HOST: Final = "api.github.com"
PYPI_HOST: Final = "pypi.org"
# The one Python package the scanner pin names whose newest release is read from PyPI.
PYPI_PACKAGE: Final = "checkov"
# The largest answer this script reads. PyPI's answer for Checkov lists every release, so it is the largest; the limit
# leaves room for it to grow.
MAX_RELEASE_ANSWER_BYTES: Final = 32 * 1024 * 1024
REQUEST_TIMEOUT_SECONDS: Final = 60
HTTP_FORBIDDEN: Final = 403
EXIT_NOT_THE_NEWEST: Final = 3
EXIT_NOT_EVERY_TOOL_COMPARED: Final = 4
# A version is plain numbers separated by dots, with at most four parts and an optional leading "v".
_VERSION = re.compile(r"v?[0-9]{1,9}(\.[0-9]{1,9}){1,3}")
_GITHUB_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
_PYPI_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z")
_REPOSITORY = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,99}/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}")
_GITHUB_URL = re.compile(r"https://github\.com/(?P<repository>[^/]+/[^/]+)")

OpenUrl = Callable[[urllib.request.Request], AbstractContextManager[IO[bytes]]]


class ReleaseCheckError(Exception):
    """An answer or a pin this script refuses, or a request that failed."""


@dataclass(frozen=True)
class PinnedTool:
    """A pinned tool, its pinned version and where its newest release is read from."""

    name: str
    version: str
    source: Literal["github", "pypi"]
    # The GitHub repository (``owner/name``) for a ``github`` source, the package name for a ``pypi`` source.
    origin: str


@dataclass(frozen=True)
class PublishedRelease:
    """A release of a tool, as checked: its version and when it was published."""

    version: str
    published_at: datetime


@dataclass(frozen=True)
class Comparison:
    """One pinned tool beside the newest release its maker published."""

    tool: PinnedTool
    newest: PublishedRelease
    waiting_period_passed: bool

    @property
    def is_newer(self) -> bool:
        return version_tuple(self.newest.version) > version_tuple(self.tool.version)

    @property
    def is_older_than_the_pin(self) -> bool:
        return version_tuple(self.newest.version) < version_tuple(self.tool.version)


def checked_version(value: object, where: str) -> str:
    """``value`` as a plain version without a leading "v"; raises ``ReleaseCheckError`` for anything else."""
    if not isinstance(value, str) or _VERSION.fullmatch(value) is None:
        raise ReleaseCheckError(f"{where}: not a plain version")
    return value.removeprefix("v")


def version_tuple(version: str) -> tuple[int, ...]:
    """The numbers of a checked version, to compare as numbers and never as text."""
    return tuple(int(part) for part in version.split("."))


def checked_time(value: object, pattern: re.Pattern[str], where: str) -> datetime:
    """``value`` as a UTC time written in the form ``pattern`` allows; raises ``ReleaseCheckError`` otherwise."""
    if not isinstance(value, str) or pattern.fullmatch(value) is None:
        raise ReleaseCheckError(f"{where}: not a UTC time")
    form = "%Y-%m-%dT%H:%M:%S.%fZ" if "." in value else "%Y-%m-%dT%H:%M:%SZ"
    try:
        return datetime.strptime(value, form).replace(tzinfo=UTC)
    except ValueError as error:
        raise ReleaseCheckError(f"{where}: not a UTC time") from error


class SameHostRedirects(urllib.request.HTTPRedirectHandler):
    """Follow a redirect only to an https address on the same host and port as the request."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        first, new = urllib.parse.urlsplit(req.full_url), urllib.parse.urlsplit(newurl)
        if new.scheme != "https" or (new.hostname, new.port or 443) != (first.hostname, first.port or 443):
            raise ReleaseCheckError("an upstream answer redirected to another host")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def release_request(url: str, token: str | None) -> urllib.request.Request:
    """The request for ``url``, https only. A token is added, unredirected, to ``api.github.com`` and nowhere else."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" or parts.hostname not in {GITHUB_API_HOST, PYPI_HOST}:
        raise ReleaseCheckError(f"{url}: not an address this script reads")
    request = urllib.request.Request(url, headers={"Accept": "application/json"})  # noqa: S310 - https, checked above
    if parts.hostname == GITHUB_API_HOST and token is not None:
        request.add_unredirected_header("Authorization", f"Bearer {token}")
    return request


def open_with_same_host_redirects() -> OpenUrl:
    """The opener used for real requests."""
    opener = urllib.request.build_opener(SameHostRedirects)

    def open_url(request: urllib.request.Request) -> AbstractContextManager[IO[bytes]]:
        return opener.open(request, timeout=REQUEST_TIMEOUT_SECONDS)  # type: ignore[no-any-return]

    return open_url


def _read(url: str, token: str | None, *, open_url: OpenUrl, limit: int) -> bytes:
    with open_url(release_request(url, token)) as response:
        return response.read(limit + 1)


def fetch_json(url: str, token: str, *, open_url: OpenUrl, limit: int) -> dict[str, Any]:
    """The JSON object ``url`` answers, at most ``limit`` bytes of it.

    Some GitHub organizations refuse a request that carries a token, although anyone may read the same release without
    one. A request GitHub refuses with 403 is therefore made once more without the token."""
    try:
        try:
            data = _read(url, token, open_url=open_url, limit=limit)
        except urllib.error.HTTPError as refused:
            if refused.code != HTTP_FORBIDDEN or urllib.parse.urlsplit(url).hostname != GITHUB_API_HOST:
                raise
            data = _read(url, None, open_url=open_url, limit=limit)
    except urllib.error.HTTPError as error:
        raise ReleaseCheckError(f"{url}: the request failed with HTTP status {error.code}") from error
    except (OSError, http.client.HTTPException) as error:
        raise ReleaseCheckError(f"{url}: the request failed") from error
    if len(data) > limit:
        raise ReleaseCheckError(f"{url}: the answer is larger than {limit} bytes")
    try:
        document = json.loads(data)
    except ValueError as error:
        raise ReleaseCheckError(f"{url}: the answer is not JSON") from error
    if not isinstance(document, dict):
        raise ReleaseCheckError(f"{url}: the answer is not a JSON object")
    return document


def github_newest(repository: str, token: str, *, open_url: OpenUrl) -> PublishedRelease:
    """The release ``repository`` marks as its latest."""
    return github_release(repository, "latest", token, open_url=open_url)


def github_release(repository: str, which: str, token: str, *, open_url: OpenUrl) -> PublishedRelease:
    """The release of ``repository`` at ``which``: ``latest``, or ``tags/`` and the tag of one release."""
    if _REPOSITORY.fullmatch(repository) is None:
        raise ReleaseCheckError("a GitHub repository name is not of the form owner/name")
    url = f"https://{GITHUB_API_HOST}/repos/{repository}/releases/{which}"
    answer = fetch_json(url, token, open_url=open_url, limit=MAX_RELEASE_ANSWER_BYTES)
    return PublishedRelease(
        version=checked_version(answer.get("tag_name"), f"{repository}: tag_name"),
        published_at=checked_time(answer.get("published_at"), _GITHUB_TIME, f"{repository}: published_at"),
    )


def check_opa_published_at(opa_pin: Mapping[str, Any], token: str, *, open_url: OpenUrl) -> None:
    """Raise ``ReleaseCheckError`` unless ``published_at`` in the OPA pin is the time GitHub gives for the release the
    pin names."""
    version = checked_version(_entry(opa_pin, "version", "the OPA pin"), "opa pin")
    if _entry(opa_pin, "release_tag", "the OPA pin") != f"v{version}":
        raise ReleaseCheckError("the OPA pin's release_tag is not the letter v followed by its version")
    pinned = checked_time(_entry(opa_pin, "published_at", "the OPA pin"), _GITHUB_TIME, "the OPA pin: published_at")
    release = github_release(OPA_REPOSITORY, f"tags/v{version}", token, open_url=open_url)
    if release.version != version:
        raise ReleaseCheckError(f"GitHub answered with OPA {release.version}, not the pinned {version}")
    if release.published_at != pinned:
        raise ReleaseCheckError(
            f"the OPA pin says OPA {version} was published at {pinned:%Y-%m-%dT%H:%M:%SZ}, but GitHub says "
            f"{release.published_at:%Y-%m-%dT%H:%M:%SZ}"
        )


def pypi_newest(package: str, token: str, *, open_url: OpenUrl) -> PublishedRelease:
    """The highest plain version of ``package`` on PyPI that is not withdrawn, published when its first file was."""
    answer = fetch_json(
        f"https://{PYPI_HOST}/pypi/{package}/json", token, open_url=open_url, limit=MAX_RELEASE_ANSWER_BYTES
    )
    releases = answer.get("releases")
    if not isinstance(releases, dict):
        raise ReleaseCheckError(f"{package}: the answer lists no releases")
    best: tuple[tuple[int, ...], str, list[Any]] | None = None
    for name, files in releases.items():
        if _VERSION.fullmatch(name) is None or name.startswith("v") or not isinstance(files, list) or not files:
            continue
        if not all(isinstance(file, dict) and file.get("yanked") is False for file in files):
            continue
        if best is None or version_tuple(name) > best[0]:
            best = (version_tuple(name), name, files)
    if best is None:
        raise ReleaseCheckError(f"{package}: the answer lists no plain version that is not withdrawn")
    published = min(
        checked_time(file.get("upload_time_iso_8601"), _PYPI_TIME, f"{package} {best[1]}: upload time")
        for file in best[2]
    )
    return PublishedRelease(version=best[1], published_at=published)


def _entry(pin: Mapping[str, Any], key: str, where: str) -> Any:
    """``pin[key]``; raises ``ReleaseCheckError`` when the key is missing, so a restructured pin is never skipped."""
    try:
        return pin[key]
    except (KeyError, TypeError) as error:
        raise ReleaseCheckError(f"{where}: no {key}") from error


def pinned_tools(opa_pin: Mapping[str, Any], scanner_pin: Mapping[str, Any]) -> list[PinnedTool]:
    """Every tool the two pin files name, with where its newest release is read from. A tool with no source this
    script knows, or a pin file that lacks a section, is refused, so a pin is never left unwatched."""
    tools = [
        PinnedTool(
            "opa", checked_version(_entry(opa_pin, "version", "the OPA pin"), "opa pin"), "github", OPA_REPOSITORY
        )
    ]
    for name, program in sorted(_entry(scanner_pin, "programs", "the scanner pin").items()):
        signature = _entry(program, "signature", f"{name} pin")
        match = _GITHUB_URL.fullmatch(str(_entry(signature, "source_repository", f"{name} pin")))
        if match is None:
            raise ReleaseCheckError(f"{name}: the pin names no GitHub repository, so no upstream is known")
        version = checked_version(_entry(program, "version", f"{name} pin"), f"{name} pin")
        tools.append(PinnedTool(name, version, "github", match["repository"]))
    for name, package in sorted(_entry(scanner_pin, "python_packages", "the scanner pin").items()):
        if name != PYPI_PACKAGE:
            raise ReleaseCheckError(f"{name}: no upstream is known for this Python package")
        version = checked_version(_entry(package, "version", f"{name} pin"), f"{name} pin")
        tools.append(PinnedTool(name, version, "pypi", name))
    return tools


def compare(
    tools: Sequence[PinnedTool], token: str, now: datetime, *, open_url: OpenUrl
) -> tuple[list[Comparison], dict[str, ReleaseCheckError]]:
    """Each tool of ``tools`` beside its newest release, with whether the release is older than the waiting period at
    ``now``; and the error of each tool whose newest release could not be read, by the tool's name."""
    found: list[Comparison] = []
    errors: dict[str, ReleaseCheckError] = {}
    for tool in tools:
        try:
            if tool.source == "github":
                newest = github_newest(tool.origin, token, open_url=open_url)
            else:
                newest = pypi_newest(tool.origin, token, open_url=open_url)
        except ReleaseCheckError as error:
            errors[tool.name] = error
            continue
        found.append(Comparison(tool, newest, now - newest.published_at >= WAITING_PERIOD))
    return found, errors


def report(comparisons: Sequence[Comparison], not_read: Iterable[str] = ()) -> str:
    """The Markdown table of ``comparisons``, a line for each tool that is not at its newest release and one for each
    tool of ``not_read``. It holds only checked versions and times, and the names of the tools."""
    lines = [
        "| Tool | Pinned | Newest release | Published (UTC) | Waiting period passed |",
        "| --- | --- | --- | --- | --- |",
    ]
    for each in comparisons:
        lines.append(
            f"| {each.tool.name} | {each.tool.version} | {each.newest.version} | "
            f"{each.newest.published_at:%Y-%m-%d %H:%M:%S} | {'yes' if each.waiting_period_passed else 'no'} |"
        )
    for each in comparisons:
        if each.is_newer:
            lines.append(f"\n{each.tool.name}: a newer release exists than the pin.")
        elif each.is_older_than_the_pin:
            lines.append(f"\n{each.tool.name}: the newest release is older than the pin.")
    lines += [f"\n{name}: its newest release could not be read, see the run." for name in not_read]
    return "\n".join(lines) + "\n"


def _read_pin(path: Path) -> Any:
    try:
        return json.loads(path.read_bytes())
    except (OSError, ValueError) as error:
        raise ReleaseCheckError(f"{path.name}: cannot be read as JSON") from error


def main(argv: Sequence[str], *, open_url: OpenUrl, now: datetime) -> int:
    parser = argparse.ArgumentParser(
        description="Compare each pinned tool with its newest release, or check the publication time in the OPA pin."
    )
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--report", type=Path, help="where to write the Markdown table")
    action.add_argument(
        "--opa-published-at", action="store_true", help="check the OPA pin's publication time against GitHub"
    )
    arguments = parser.parse_args(argv[1:])
    token = os.environ.get("GITHUB_TOKEN", "")
    try:
        if not token or not token.isprintable() or token != token.strip():
            raise ReleaseCheckError("GITHUB_TOKEN is not set to a token")
        if arguments.opa_published_at:
            check_opa_published_at(_read_pin(OPA_PIN_FILE), token, open_url=open_url)
            return 0
        tools = pinned_tools(_read_pin(OPA_PIN_FILE), _read_pin(SCANNER_PIN_FILE))
        comparisons, errors = compare(tools, token, now, open_url=open_url)
    except ReleaseCheckError as error:
        print(f"check_pinned_releases: {error}", file=sys.stderr)
        return 1
    for problem in errors.values():
        print(f"check_pinned_releases: {problem}", file=sys.stderr)
    arguments.report.write_text(report(comparisons, errors), encoding="utf-8")
    if errors:
        return EXIT_NOT_EVERY_TOOL_COMPARED
    return EXIT_NOT_THE_NEWEST if any(each.is_newer or each.is_older_than_the_pin for each in comparisons) else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv, open_url=open_with_same_host_redirects(), now=datetime.now(UTC)))
