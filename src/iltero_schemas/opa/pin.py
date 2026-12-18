"""The pinned Open Policy Agent (OPA) release.

Every Iltero component evaluates assertions with the same OPA release. ``OPA_RELEASE_PIN``
names that release and the SHA-256 digest of its published binary for each
supported platform. A consumer must verify the binary it is about to execute
against the digest for its platform before every invocation, and refuse to run
on a mismatch.

The pin is data, reviewed like code: ``PIN.json`` next to this module is the
only place it is written down.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from importlib import resources
from types import MappingProxyType
from typing import Any

from iltero_schemas import pin_values
from iltero_schemas.models.common.strict_json import strict_json

__all__ = ["OPA_RELEASE_PIN", "OpaBinary", "OpaPin", "parse_opa_pin", "platform_key"]

_PIN_KEYS = frozenset({"version", "release_tag", "published_at", "pinned_at", "pinned_early_reason", "binaries"})
_BINARY_KEYS = frozenset({"asset", "sha256"})

# ``platform.machine()`` spellings that mean the same architecture.
_MACHINE_ALIASES: Mapping[str, str] = MappingProxyType(
    {"x86_64": "x86_64", "amd64": "x86_64", "aarch64": "aarch64", "arm64": "aarch64"}
)


@dataclass(frozen=True)
class OpaBinary:
    """One platform's release asset and its digest."""

    platform: str
    asset: str
    sha256: str


@dataclass(frozen=True)
class OpaPin:
    """The pinned release and its binaries, keyed by platform.

    ``published_at`` is when the release was published and ``pinned_at`` when the pin was written, both in UTC.
    ``pinned_early_reason`` is null, or the reason a maintainer pinned the release before
    ``pin_values.WAITING_PERIOD`` had passed since ``published_at``.
    """

    version: str
    release_tag: str
    published_at: str
    pinned_at: str
    pinned_early_reason: str | None
    binaries: Mapping[str, OpaBinary]


def platform_key(system: str, machine: str) -> str:
    """Return the ``OPA_RELEASE_PIN.binaries`` key for a host, e.g. ``linux-x86_64``.

    ``system`` is ``platform.system()`` and ``machine`` is
    ``platform.machine()``. Raises ``KeyError`` for an unsupported host.
    """
    normalized_system = system.lower()
    normalized_machine = _MACHINE_ALIASES[machine.lower()]
    key = f"{normalized_system}-{normalized_machine}"
    if key not in OPA_RELEASE_PIN.binaries:
        raise KeyError(key)
    return key


def parse_opa_pin(raw: Any) -> OpaPin:
    """The pin the document ``raw`` gives; ``ValueError`` when it does not hold exactly the pin's fields, or names a
    release younger than the waiting period with no reason."""
    raw = pin_values.require_exact_keys(raw, _PIN_KEYS, "the OPA pin")
    if not isinstance(raw["binaries"], dict) or not raw["binaries"]:
        raise ValueError("PIN.json: binaries names the binary of at least one platform")
    binaries = {}
    for key, entry in raw["binaries"].items():
        where = f"binaries.{key}"
        entry = pin_values.require_exact_keys(entry, _BINARY_KEYS, where)
        binaries[key] = OpaBinary(
            platform=key,
            asset=pin_values.require_text(entry["asset"], f"{where}.asset"),
            sha256=pin_values.require_sha256(entry["sha256"], f"{where}.sha256"),
        )
    reason = raw["pinned_early_reason"]
    if reason is not None:
        reason = pin_values.require_text(reason, "pinned_early_reason")
    pin_values.check_waiting_period(
        raw["published_at"], pin_values.pin_time(raw["pinned_at"], "pinned_at"), reason, "published_at"
    )
    return OpaPin(
        version=pin_values.require_text(raw["version"], "version"),
        release_tag=pin_values.require_text(raw["release_tag"], "release_tag"),
        published_at=raw["published_at"],
        pinned_at=raw["pinned_at"],
        pinned_early_reason=reason,
        binaries=MappingProxyType(binaries),
    )


def _load() -> OpaPin:
    return parse_opa_pin(
        strict_json(resources.files("iltero_schemas.opa").joinpath("PIN.json").read_bytes(), "PIN.json")
    )


OPA_RELEASE_PIN: OpaPin = _load()
