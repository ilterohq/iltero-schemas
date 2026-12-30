"""Write the text of the issue the scheduled check opens: the pinned releases, the known vulnerabilities and the run.

Usage: python scripts/scheduled_check_report.py --releases PATH --releases-code N --audits FOLDER --run-url URL
           --output PATH --result PATH

``--releases`` is the table ``check_pinned_releases.py`` wrote and ``--releases-code`` is its exit code. ``--audits`` is
a folder with two files for each audited list: ``NAME.json``, what ``pip-audit --format json`` found, and ``NAME.code``,
its exit code. The folder also holds an empty file ``finished`` when every list was audited. Anything unexpected in
these files counts as an audit that did not finish. The output file is empty when there is nothing to report.

The ``--result`` file holds one word. ``clean`` means that the whole check finished and found nothing. ``findings``
means that the whole check finished and found something. ``unfinished`` means that a tool could not be compared or an
audit did not finish; the text then holds what the rest of the check found.

The last line of the text is a hidden marker, a digest of the findings. It stays the same from week to week until a
finding changes, so the workflow comments on the open issue only when there is something new. The marker leaves out the
newest version of a tool and its publication time, because some tools publish a release almost every day. It covers
whether a newer release exists and whether its waiting period has passed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Final

# The exit codes of check_pinned_releases.py: every pin is the newest release, and the two with a table to show.
EVERY_PIN_IS_THE_NEWEST: Final = 0
NOT_THE_NEWEST: Final = 3
NOT_EVERY_TOOL_COMPARED: Final = 4
CODES_WITH_A_TABLE: Final = frozenset({NOT_THE_NEWEST, NOT_EVERY_TOOL_COMPARED})
# The exit codes with which every tool was compared.
CODES_WITH_EVERY_TOOL_COMPARED: Final = frozenset({EVERY_PIN_IS_THE_NEWEST, NOT_THE_NEWEST})
FINISHED_FILE: Final = "finished"
CLEAN: Final = "clean"
FINDINGS: Final = "findings"
UNFINISHED: Final = "unfinished"
# What a package, its version and the id of a known vulnerability may look like. No other text is copied.
_PACKAGE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}")
_LOCKED_VERSION = re.compile(r"[0-9][A-Za-z0-9.+!_-]{0,49}")
_VULNERABILITY_ID = re.compile(r"[A-Z][A-Z0-9]{1,15}-[A-Za-z0-9-]{1,40}")
_NEWEST_AND_TIME = re.compile(r"^(\| [a-z0-9_-]+ \| [0-9.]+ \|) [0-9.]+ \| [0-9: -]+ \|", re.MULTILINE)
RELEASES_INTRO: Final = (
    "The version this repository pins of each tool, beside the newest release its maker published. Pin a newer "
    "release only after its waiting period has passed."
)
RELEASES_NOT_COMPARED: Final = "The pinned tools could not be compared with their newest releases: see the run."
AUDIT_INTRO: Final = "Locked packages with a known vulnerability."
AUDIT_NOT_FINISHED: Final = (
    "Part of the dependency audit did not finish, so some vulnerabilities may not be listed: see the run."
)


def vulnerabilities(result: Path, code: str) -> tuple[set[str], bool]:
    """One table row for each vulnerability in the JSON file ``result``, and whether the audit finished: every value is
    what ``pip-audit`` writes, at least one package was audited, and the exit code ``code`` is 1 when a vulnerability
    was found and 0 when none was. A value that is not as expected is left out and never hides the others."""
    try:
        packages = json.loads(result.read_bytes())["dependencies"]
        found = [(package["name"], package["version"], each["id"]) for package in packages for each in package["vulns"]]
    except (OSError, ValueError, KeyError, TypeError):
        return set(), False
    rows = {" | ".join(values) for values in found if _is_expected(values)}
    complete = bool(packages) and all(_is_expected(values) for values in found) and code == ("1" if found else "0")
    return {f"| {row} |" for row in rows}, complete


def _is_expected(values: tuple[object, object, object]) -> bool:
    patterns = (_PACKAGE, _LOCKED_VERSION, _VULNERABILITY_ID)
    return all(isinstance(v, str) and p.fullmatch(v) is not None for v, p in zip(values, patterns, strict=True))


def audit_text(audits: Path) -> tuple[str, bool]:
    """The vulnerabilities of every audited list, each once, as Markdown, and whether every audit finished."""
    rows: set[str] = set()
    finished = (audits / FINISHED_FILE).is_file()
    for code in sorted(audits.glob("*.code")):
        found, complete = vulnerabilities(code.with_suffix(".json"), code.read_text(encoding="utf-8").strip())
        rows |= found
        finished = finished and complete
    parts: list[str] = []
    if rows:
        table = "\n".join(["| Package | Version | Known vulnerability |", "| --- | --- | --- |", *sorted(rows)])
        parts.append(f"{AUDIT_INTRO}\n\n{table}")
    if not finished:
        parts.append(AUDIT_NOT_FINISHED)
    return "\n\n".join(parts), finished


def findings_text(releases: str, releases_code: int, audit: str) -> str:
    """The findings as Markdown, or an empty text when there are none."""
    parts: list[str] = []
    if releases_code in CODES_WITH_A_TABLE:
        parts.append(f"## Pinned releases\n\n{RELEASES_INTRO}\n\n{releases.strip()}")
    elif releases_code != EVERY_PIN_IS_THE_NEWEST:
        parts.append(f"## Pinned releases\n\n{RELEASES_NOT_COMPARED}")
    if audit:
        parts.append(f"## Locked dependencies\n\n{audit}")
    return "\n\n".join(parts)


def result_name(findings: str, releases_code: int, audits_finished: bool) -> str:
    """The word for the ``--result`` file."""
    if not audits_finished or releases_code not in CODES_WITH_EVERY_TOOL_COMPARED:
        return UNFINISHED
    return FINDINGS if findings else CLEAN


def marker(findings: str) -> str:
    """The hidden line that names these findings, without the newest versions and their publication times."""
    kept = _NEWEST_AND_TIME.sub(r"\1", findings)
    return f"<!-- findings {hashlib.sha256(kept.encode()).hexdigest()} -->"


def main(argv: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(description="Write the text of the issue the scheduled check opens.")
    parser.add_argument("--releases", type=Path, required=True, help="the table of pinned releases, if it was written")
    parser.add_argument("--releases-code", type=int, required=True, help="the exit code of the release comparison")
    parser.add_argument("--audits", type=Path, required=True, help="the folder with what pip-audit found")
    parser.add_argument("--run-url", required=True, help="the address of the workflow run")
    parser.add_argument("--output", type=Path, required=True, help="where to write the text")
    parser.add_argument("--result", type=Path, required=True, help="where to write clean, findings or unfinished")
    given = parser.parse_args(argv[1:])
    releases = given.releases.read_text(encoding="utf-8") if given.releases_code in CODES_WITH_A_TABLE else ""
    audit, audits_finished = audit_text(given.audits)
    findings = findings_text(releases, given.releases_code, audit)
    text = f"{findings}\n\nRun: {given.run_url}\n\n{marker(findings)}\n" if findings else ""
    given.output.write_text(text, encoding="utf-8")
    given.result.write_text(f"{result_name(findings, given.releases_code, audits_finished)}\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
