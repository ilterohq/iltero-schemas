"""The checks on a value a pin records, shared by the pinned Open Policy Agent release (``opa.pin``) and the scanner
pin's signed programs and Python packages (``scanners.common``): the keys of an entry, a digest, a text, a count, a
time, and the waiting period before a release may be pinned."""

from __future__ import annotations

import re
from datetime import datetime, timedelta
from typing import Any

__all__ = [
    "SHA256_HEX",
    "WAITING_PERIOD",
    "check_waiting_period",
    "pin_time",
    "require_count",
    "require_exact_keys",
    "require_sha256",
    "require_text",
]

SHA256_HEX = re.compile(r"[0-9a-f]{64}")
# How long a release must have been published before it is pinned, to the second: a release that is broken or
# compromised has time to be found first. A release of the Open Policy Agent or of a signed program that is pinned
# sooner records the reason (``pinned_early_reason``); a Python package's release and the cut-off its packages were
# resolved before never are.
WAITING_PERIOD = timedelta(days=14)
# A time the pin records: UTC, such as ``2026-11-19T14:59:52Z``, with the fraction of a second PyPI gives, if any.
_PIN_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z")


def require_exact_keys(raw: Any, expected: frozenset[str], where: str) -> dict[str, Any]:
    """``raw`` as an object that holds exactly the keys ``expected``; ``ValueError`` otherwise."""
    if not isinstance(raw, dict) or set(raw) != expected:
        raise ValueError(f"PIN.json: {where} holds exactly {sorted(expected)}")
    return raw


def require_sha256(value: str, where: str) -> str:
    """``value`` when it is 64 lowercase hex characters."""
    if not isinstance(value, str) or not SHA256_HEX.fullmatch(value):
        raise ValueError(f"PIN.json: {where} is not 64 lowercase hex characters")
    return value


def require_text(value: Any, where: str) -> str:
    """``value`` when it is a string that is not empty."""
    if not isinstance(value, str) or not value:
        raise ValueError(f"PIN.json: {where} is a string, not empty")
    return value


def require_count(value: Any, where: str) -> int:
    """``value`` when it is a whole number that is not negative."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"PIN.json: {where} is a whole number, not negative")
    return value


def pin_time(value: Any, where: str) -> datetime:
    """The UTC time ``value`` records, such as ``2026-11-19T14:59:52Z``."""
    if not isinstance(value, str) or not _PIN_TIME.fullmatch(value):
        raise ValueError(f"PIN.json: {where} is a UTC time, such as 2026-11-19T14:59:52Z")
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def check_waiting_period(earliest: Any, pinned_at: datetime, reason: str | None, where: str) -> None:
    """Refuse a time ``earliest`` less than ``WAITING_PERIOD`` before ``pinned_at``, unless a reason is recorded."""
    published = pin_time(earliest, where)
    if reason is None and published + WAITING_PERIOD > pinned_at:
        raise ValueError(
            f"PIN.json: {where} is less than {WAITING_PERIOD.days} days before pinned_at, and no reason is recorded"
        )
