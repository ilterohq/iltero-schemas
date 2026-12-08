"""The network, process and digest helpers the scanner pin's refresh shares: a download with a size cap, the minimal
environment of a tool it runs, and a time as the pin writes it."""

from __future__ import annotations

import hashlib
import os
import subprocess
import urllib.parse
import urllib.request
from datetime import UTC, datetime
from typing import Any

from scanner_pin_wheels import MAX_BYTES

PYPI_INDEX = "https://pypi.org/simple"


class HttpsRedirects(urllib.request.HTTPRedirectHandler):
    """Follow a redirect only to an https address."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        if urllib.parse.urlsplit(newurl).scheme != "https":
            raise SystemExit("a server redirected to an address that is not https")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(url: str, accept: str | None = None) -> bytes:
    request = urllib.request.Request(url, headers={} if accept is None else {"Accept": accept})  # noqa: S310
    with urllib.request.build_opener(HttpsRedirects).open(request, timeout=300) as response:  # noqa: S310
        data: bytes = response.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise SystemExit(f"{url}: larger than {MAX_BYTES} bytes")
    return data


def minimal_environment(home: str) -> dict[str, str]:
    """The environment a tool the refresh runs gets: a fixed search path, an empty home, and no system or user git
    configuration, so nothing on the maintainer's machine changes what is checked."""
    return {
        "PATH": "/usr/bin:/bin",
        "HOME": home,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
    }


def run(*command: str, env: dict[str, str] | None = None) -> str:
    result = subprocess.run(command, capture_output=True, text=True, check=False, env=env)  # noqa: S603
    if result.returncode != 0:
        raise SystemExit(f"{command[0]} failed: {result.stderr.strip() or result.stdout.strip()}")
    return result.stdout


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def pin_time(moment: datetime) -> str:
    """``moment`` in UTC to the second, as the pin writes a time."""
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
